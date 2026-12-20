//! Profilfoto aus dem Anmeldeserver (OIDC-Claim `picture`). Ostrich lädt das Bild selbst einmal beim Login und
//! liefert es danach unter `/avatar` aus. Der Browser spricht so nie direkt mit dem Anmeldeserver.

use std::path::PathBuf;
use std::sync::Arc;

use crate::app::App;

const MAX_BYTES: usize = 256 * 1024;

fn file(app: &App, uid: &str) -> Option<PathBuf> {
    let ok = !uid.is_empty()
        && uid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ok.then(|| app.cfg.data_dir.join("avatar").join(format!("{uid}.img")))
}

/// Bildart nach den ersten Bytes. SVG gibt es bewusst nicht (Skripte).
pub fn kind(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if b.starts_with(b"GIF8") {
        Some("image/gif")
    } else if b.len() > 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// Nur https, kein Benutzername in der Adresse, kein Loopback, keine IP-Adresse, kein Hostname ohne Punkt.
pub fn url_ok(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.contains('@') || host.is_empty() {
        return false;
    }
    let name = host.rsplit_once(':').map_or(host, |(h, _)| h);
    name.contains('.')
        && !name.ends_with(".local")
        && !name.ends_with(".internal")
        && name.parse::<std::net::IpAddr>().is_err()
        && !name.starts_with('[')
        && !name.eq_ignore_ascii_case("localhost")
}

/// Keine private, Loopback-, Link-local-, CGNAT-, ULA- oder Multicast-Adresse.
pub fn public_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || v.is_documentation()
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || o[0] == 0
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return public_ip(IpAddr::V4(m));
            }
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xFE00) == 0xFC00
                || (s[0] & 0xFFC0) == 0xFE80)
        }
    }
}

/// Löst den Host auf und verlangt, dass alle Adressen öffentlich sind. Liefert diese Adressen.
async fn resolve_public(url: &str) -> Option<Vec<std::net::SocketAddr>> {
    let host = url
        .strip_prefix("https://")
        .and_then(|r| r.split(['/', '?', '#']).next())
        .unwrap_or("");
    let target = if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:443")
    };
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host(target),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            let v: Vec<_> = addrs.collect();
            (!v.is_empty() && v.iter().all(|a| public_ip(a.ip()))).then_some(v)
        }
        _ => None,
    }
}

/// Resolver, der nur die schon geprüften Adressen kennt. So wird der Name genau einmal aufgelöst und die
/// Verbindung geht an genau diese Adressen (kein DNS-Rebinding). SNI und Host bleiben der Name.
#[derive(Clone)]
pub struct Pinned(Vec<std::net::SocketAddr>);

impl tower_service::Service<hyper_util::client::legacy::connect::dns::Name> for Pinned {
    type Response = std::vec::IntoIter<std::net::SocketAddr>;
    type Error = std::io::Error;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
        std::future::ready(Ok(self.0.clone().into_iter()))
    }
}

#[allow(deprecated)]
fn pinned_client(addrs: Vec<std::net::SocketAddr>) -> crate::upstream::PinnedClient {
    let mut http =
        hyper_util::client::legacy::connect::HttpConnector::new_with_resolver(Pinned(addrs));
    http.enforce_http(false);
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(rustls::crypto::ring::default_provider())
        .expect("tls provider")
        .https_only()
        .enable_http1()
        .wrap_connector(http);
    hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new()).build(https)
}

pub fn read(app: &App, uid: &str) -> Option<(&'static str, Vec<u8>)> {
    let b = std::fs::read(file(app, uid)?).ok()?;
    Some((kind(&b)?, b))
}

pub fn exists(app: &App, uid: &str) -> bool {
    file(app, uid).is_some_and(|p| p.is_file())
}

/// Bild laden und ablegen. Fehler sind unkritisch: dann bleibt es bei den Initialen.
pub async fn refresh(app: Arc<App>, uid: String, url: String) {
    let Some(path) = file(&app, &uid) else { return };
    // Die Adresse des geladenen Bildes steht daneben, damit nicht bei jedem Login neu geladen wird.
    let url_file = path.with_extension("url");
    if path.is_file() && std::fs::read_to_string(&url_file).is_ok_and(|u| u == url) {
        return;
    }
    if !url_ok(&url) {
        return;
    }
    let Some(addrs) = resolve_public(&url).await else {
        return;
    };
    let client = pinned_client(addrs);
    // Weiterleitungen folgt der Client nicht (Status 3xx zählt als Fehler). Kurzes Zeitlimit.
    let Ok(Ok(bytes)) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        crate::upstream::fetch_bytes_with(&client, &url, MAX_BYTES),
    )
    .await
    else {
        return;
    };
    if kind(&bytes).is_none() {
        return;
    }
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, &bytes).is_err() || std::fs::rename(&tmp, &path).is_err() {
        return;
    }
    let _ = std::fs::write(&url_file, &url);
}

/// Beim Löschen eines Nutzers das Bild mitnehmen.
pub fn remove(app: &App, uid: &str) {
    if let Some(p) = file(app, uid) {
        let _ = std::fs::remove_file(p.with_extension("url"));
        let _ = std::fs::remove_file(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adressen() {
        assert!(url_ok("https://auth.example.de/media/a.png"));
        assert!(!url_ok("http://auth.example.de/a.png"));
        assert!(!url_ok("https://127.0.0.1/a.png"));
        assert!(!url_ok("https://localhost/a.png"));
        assert!(!url_ok("https://intern/a.png"));
        assert!(!url_ok("https://x.example@evil.de/a.png"));
        assert!(!url_ok("https://[::1]/a.png"));
    }

    #[test]
    fn nur_oeffentliche_adressen() {
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "93.184.216.34", "2606:4700::1111"] {
            assert!(public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn bildarten() {
        assert_eq!(kind(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(kind(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
        assert_eq!(kind(b"<svg onload=x>"), None);
    }
}
