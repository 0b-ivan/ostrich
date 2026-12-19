//! ACME (Let's Encrypt) mit DNS-01 über Cloudflare: ein Zertifikat für `domain` und `*.domain`.
use crate::cloudflare::Cloudflare;
use crate::config::Config;
use crate::querylog::now_secs;
use crate::tls::{cert_not_after, TlsSet};
use crate::upstream::{request, HttpsClient};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const RENEW_BEFORE_SECS: u64 = 30 * 86400;

pub struct Paths {
    pub cert: PathBuf,
    pub key: PathBuf,
    account: PathBuf,
}

pub fn paths(cfg: &Config) -> Paths {
    let dir = cfg.data_dir.join("tls");
    Paths {
        cert: dir.join("fullchain.pem"),
        key: dir.join("privkey.pem"),
        account: dir.join("acme-account.json"),
    }
}

fn write_private(path: &Path, data: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{tmp:?}: {e}"))?;
    f.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

pub fn needs_issue(p: &Paths, now: u64) -> bool {
    match cert_not_after(&p.cert) {
        Ok(exp) => exp < now + RENEW_BEFORE_SECS,
        Err(_) => true,
    }
}

/// Wartet, bis der TXT-Wert über Cloudflares DoH-JSON-API sichtbar ist (max. ca. 2 Minuten).
async fn wait_visible(client: &HttpsClient, name: &str, value: &str) {
    for _ in 0..24 {
        if let Ok((_, body)) = request(
            client,
            "GET",
            &format!("https://cloudflare-dns.com/dns-query?name={name}&type=TXT"),
            &[("accept", "application/dns-json")],
            None,
        )
        .await
        {
            if body.contains(value) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    eprintln!("acme: TXT-Record noch nicht sichtbar, versuche es trotzdem");
}

pub async fn issue(cfg: &Config, client: &HttpsClient) -> Result<(), String> {
    let token = std::env::var("CLOUDFLARE_API_TOKEN")
        .map_err(|_| "CLOUDFLARE_API_TOKEN fehlt (Umgebungsvariable)".to_string())?;
    let p = paths(cfg);
    std::fs::create_dir_all(p.cert.parent().unwrap()).map_err(|e| e.to_string())?;
    let dir_url = match cfg.acme_directory.as_str() {
        "" | "production" => LetsEncrypt::Production.url().to_owned(),
        "staging" => LetsEncrypt::Staging.url().to_owned(),
        other => other.to_owned(),
    };
    let e = |x: instant_acme::Error| format!("acme: {x}");

    let builder = Account::builder().map_err(e)?;
    let account = match std::fs::read_to_string(&p.account)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
    {
        Some(creds) => builder.from_credentials(creds).await.map_err(e)?,
        None => {
            let contact = if cfg.acme_email.is_empty() {
                vec![]
            } else {
                vec![format!("mailto:{}", cfg.acme_email)]
            };
            let contact_refs: Vec<&str> = contact.iter().map(String::as_str).collect();
            let (acc, creds) = builder
                .create(
                    &NewAccount {
                        contact: &contact_refs,
                        terms_of_service_agreed: true,
                        only_return_existing: false,
                    },
                    dir_url,
                    None,
                )
                .await
                .map_err(e)?;
            write_private(
                &p.account,
                &serde_json::to_string(&creds).map_err(|e| e.to_string())?,
            )?;
            acc
        }
    };

    let domain = cfg.acme_domain.trim_matches('.').to_string();
    let ids = [
        Identifier::Dns(domain.clone()),
        Identifier::Dns(format!("*.{domain}")),
    ];
    let mut order = account.new_order(&NewOrder::new(&ids)).await.map_err(e)?;

    let cf = Cloudflare::new(client, token);
    let zone = cf.zone_id(&domain).await?;
    let txt_name = format!("_acme-challenge.{domain}");
    let mut created: Vec<String> = vec![];
    let result: Result<(), String> = async {
        // Erst alle TXT-Werte anlegen (Domain und Wildcard teilen sich den Namen), dann warten,
        // dann erst die Challenges melden. Sonst sieht Let's Encrypt nur einen Teil der Werte.
        let mut values: Vec<String> = vec![];
        {
            let mut authzs = order.authorizations();
            while let Some(next) = authzs.next().await {
                let mut authz = next.map_err(e)?;
                match authz.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    s => return Err(format!("acme: Autorisierung im Zustand {s:?}")),
                }
                let ch = authz
                    .challenge(ChallengeType::Dns01)
                    .ok_or("acme: kein DNS-01-Challenge angeboten")?;
                let value = ch.key_authorization().dns_value();
                created.push(cf.add_txt(&zone, &txt_name, &value).await?);
                values.push(value);
            }
        }
        for value in &values {
            wait_visible(client, &txt_name, value).await;
        }
        {
            let mut authzs = order.authorizations();
            while let Some(next) = authzs.next().await {
                let mut authz = next.map_err(e)?;
                if authz.status != AuthorizationStatus::Pending {
                    continue;
                }
                let mut ch = authz
                    .challenge(ChallengeType::Dns01)
                    .ok_or("acme: kein DNS-01-Challenge angeboten")?;
                ch.set_ready().await.map_err(e)?;
            }
        }
        let status = order.poll_ready(&RetryPolicy::default()).await.map_err(e)?;
        if status != OrderStatus::Ready {
            // Grund der Ablehnung ins Log, sonst bleibt nur "Invalid".
            let mut authzs = order.authorizations();
            while let Some(Ok(authz)) = authzs.next().await {
                for c in &authz.challenges {
                    if let Some(p) = &c.error {
                        eprintln!("acme: {:?} {:?}: {p}", authz.identifier(), c.r#type);
                    }
                }
            }
            return Err(format!("acme: Bestellung im Zustand {status:?}"));
        }
        let key_pem = order.finalize().await.map_err(e)?;
        let chain = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .map_err(e)?;
        write_private(&p.key, &key_pem)?;
        write_private(&p.cert, &chain)
    }
    .await;
    // Aufräumen, egal ob erfolgreich.
    for id in created {
        if let Err(err) = cf.delete(&zone, &id).await {
            eprintln!("acme: TXT-Record {id} nicht gelöscht: {err}");
        }
    }
    result
}

/// Beim Start: Zertifikat besorgen, falls es fehlt oder bald abläuft.
pub async fn ensure(cfg: &Config, client: &HttpsClient) -> Result<(), String> {
    let p = paths(cfg);
    if needs_issue(&p, now_secs()) {
        eprintln!(
            "acme: beantrage Zertifikat für {0} und *.{0}",
            cfg.acme_domain
        );
        issue(cfg, client).await?;
        eprintln!("acme: Zertifikat gespeichert");
    }
    Ok(())
}

/// Hintergrund: alle 12 Std. erneuern (falls nötig) und das Zertifikat neu laden.
pub async fn renew_loop(cfg: Config, client: HttpsClient, tls: Arc<TlsSet>) {
    let acme = !cfg.acme_domain.is_empty();
    loop {
        tokio::time::sleep(Duration::from_secs(12 * 3600)).await;
        if acme {
            if let Err(e) = ensure(&cfg, &client).await {
                eprintln!("acme: Erneuerung fehlgeschlagen: {e}");
            }
        }
        match tls.reload() {
            Ok(()) => {}
            Err(e) => eprintln!("tls: Neuladen fehlgeschlagen, altes Zertifikat bleibt: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_parsing_and_renewal_window() {
        let dir = std::env::temp_dir().join(format!("ostrich-acme-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["dns.test".into()]).unwrap();
        params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(10);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let p = Paths {
            cert: dir.join("c.pem"),
            key: dir.join("k.pem"),
            account: dir.join("a.json"),
        };
        std::fs::write(&p.cert, cert.pem()).unwrap();
        let got = cert_not_after(&p.cert).unwrap();
        assert!(got.abs_diff(now_secs() + 10 * 86400) < 120);
        assert!(needs_issue(&p, now_secs())); // läuft in 10 Tagen ab, Fenster 30 Tage
        assert!(!needs_issue(&p, now_secs() - 40 * 86400));
        assert!(needs_issue(
            &Paths {
                cert: dir.join("fehlt.pem"),
                ..p
            },
            now_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
