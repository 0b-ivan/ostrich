//! Anmeldung per OpenID Connect (Authorization-Code-Fluss mit PKCE), zum Beispiel über Authentik.
//! Zusätzlich zum Passwort. Das Client-Secret kommt aus der Umgebung (`OSTRICH_OIDC_SECRET`), nie aus
//! der Konfigurationsdatei. Die Rolle ergibt sich aus Gruppen im ID-Token.
use crate::config::Config;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{digest, hmac};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;

/// So lange darf der Weg zum Anmeldeserver und zurück dauern.
const PENDING_SECS: u64 = 600;
const PENDING_MAX: usize = 200;

#[derive(Default)]
pub struct Oidc {
    pending: Mutex<HashMap<String, Pending>>,
}

struct Pending {
    verifier: String,
    nonce: String,
    redirect: String,
    exp: u64,
}

#[derive(Clone)]
struct Endpoints {
    issuer: String,
    auth: String,
    token: String,
    jwks: String,
}

#[derive(Debug, PartialEq)]
pub enum Role {
    Admin,
    /// Kennung des Nutzers in Ostrich.
    Member(String),
}

/// Angemeldeter Nutzer laut ID-Token.
#[derive(Debug)]
pub struct Identity {
    pub sub: String,
    pub role: Role,
}

pub fn secret() -> Option<String> {
    std::env::var("OSTRICH_OIDC_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

/// SSO ist an, wenn Aussteller, Client-ID und Secret gesetzt sind.
pub fn enabled(cfg: &Config) -> bool {
    !cfg.oidc_issuer.is_empty() && !cfg.oidc_client_id.is_empty() && secret().is_some()
}

fn pct(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// PKCE (RFC 7636), Methode S256.
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()))
}

/// Nur https; http nur für Loopback (zum Testen mit einem lokalen Anmeldeserver).
fn url_ok(u: &str) -> bool {
    let Ok(uri) = u.parse::<hyper::Uri>() else {
        return false;
    };
    match uri.scheme_str() {
        Some("https") => true,
        Some("http") => uri
            .host()
            .is_some_and(|h| h == "localhost" || h == "127.0.0.1" || h == "[::1]"),
        _ => false,
    }
}

async fn discover(app: &crate::app::App) -> Result<Endpoints, String> {
    let iss = app.cfg.oidc_issuer.trim_end_matches('/');
    if !url_ok(iss) {
        return Err("oidc_issuer muss eine https-Adresse sein".into());
    }
    let (code, body) = crate::upstream::request(
        &app.client,
        "GET",
        &format!("{iss}/.well-known/openid-configuration"),
        &[("accept", "application/json")],
        None,
    )
    .await
    .map_err(|e| format!("Discovery: {e}"))?;
    if code != 200 {
        return Err(format!("Discovery: Status {code}"));
    }
    let j: Value = serde_json::from_str(&body).map_err(|_| "Discovery: kein JSON")?;
    let get = |k: &str| {
        j.get(k)
            .and_then(Value::as_str)
            .filter(|u| url_ok(u))
            .map(str::to_string)
            .ok_or(format!("Discovery: {k} fehlt oder ist unsicher"))
    };
    let e = Endpoints {
        issuer: get("issuer")?,
        auth: get("authorization_endpoint")?,
        token: get("token_endpoint")?,
        jwks: get("jwks_uri")?,
    };
    if e.issuer.trim_end_matches('/') != iss {
        return Err("Discovery: issuer passt nicht zu oidc_issuer".into());
    }
    Ok(e)
}

/// Adresse, an die der Browser zum Anmeldeserver geschickt wird, und der Wert für das Bindungs-Cookie.
pub async fn start(app: &crate::app::App, base_url: &str) -> Result<(String, String), String> {
    let e = discover(app).await?;
    let redirect = redirect_url(&app.cfg, base_url);
    let (state, verifier, nonce) = (
        crate::auth::random_hex(16),
        crate::auth::random_hex(32),
        crate::auth::random_hex(16),
    );
    {
        let now = crate::querylog::now_secs();
        let mut g = app.oidc.pending.lock().unwrap();
        g.retain(|_, p| p.exp > now);
        if g.len() >= PENDING_MAX {
            return Err("zu viele offene Anmeldungen".into());
        }
        g.insert(
            state.clone(),
            Pending {
                verifier: verifier.clone(),
                nonce: nonce.clone(),
                redirect: redirect.clone(),
                exp: now + PENDING_SECS,
            },
        );
    }
    let url = format!(
        "{}{}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        e.auth,
        if e.auth.contains('?') { "&" } else { "?" },
        pct(&app.cfg.oidc_client_id),
        pct(&redirect),
        pct("openid profile email"),
        state,
        nonce,
        pkce_challenge(&verifier),
    );
    Ok((url, state))
}

pub fn redirect_url(cfg: &Config, base_url: &str) -> String {
    if cfg.oidc_redirect_url.is_empty() {
        format!("{base_url}/login/oidc/callback")
    } else {
        cfg.oidc_redirect_url.clone()
    }
}

/// Code gegen ID-Token tauschen, prüfen und die Rolle bestimmen.
pub async fn finish(app: &crate::app::App, state: &str, code: &str) -> Result<Identity, String> {
    let now = crate::querylog::now_secs();
    let p = app
        .oidc
        .pending
        .lock()
        .unwrap()
        .remove(state)
        .filter(|p| p.exp > now)
        .ok_or("Anmeldung abgelaufen oder unbekannt")?;
    let secret = secret().ok_or("kein Client-Secret (OSTRICH_OIDC_SECRET)")?;
    let e = discover(app).await?;
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
        pct(code),
        pct(&p.redirect),
        pct(&app.cfg.oidc_client_id),
        pct(&secret),
        pct(&p.verifier)
    );
    let (status, text) = crate::upstream::request(
        &app.client,
        "POST",
        &e.token,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("accept", "application/json"),
        ],
        Some(body),
    )
    .await
    .map_err(|e| format!("Token: {e}"))?;
    if status != 200 {
        return Err(format!("Token: Status {status}"));
    }
    let id_token = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|j| {
            j.get("id_token")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .ok_or("Token: kein id_token")?;
    // Schlüssel erst holen, wenn der Token ihn braucht (RS256).
    let jwks = if crate::access::token_alg(&id_token).as_deref() == Some("RS256") {
        let (c, t) = crate::upstream::request(
            &app.client,
            "GET",
            &e.jwks,
            &[("accept", "application/json")],
            None,
        )
        .await
        .map_err(|e| format!("JWKS: {e}"))?;
        if c != 200 {
            return Err(format!("JWKS: Status {c}"));
        }
        t
    } else {
        String::new()
    };
    let claims = check_id_token(
        &id_token,
        &jwks,
        &secret,
        &e.issuer,
        &app.cfg.oidc_client_id,
        &p.nonce,
        now,
    )?;
    identity(&claims, &app.cfg)
}

fn b64(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| "base64".to_string())
}

/// Signatur (RS256 über das JWKS, HS256 mit dem Client-Secret), Aussteller, Zielgruppe, Ablauf und Nonce.
pub fn check_id_token(
    token: &str,
    jwks: &str,
    secret: &str,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: u64,
) -> Result<Value, String> {
    let alg = crate::access::token_alg(token).ok_or("id_token: Format")?;
    let claims = match alg.as_str() {
        "RS256" => crate::access::verify_signature(token, jwks)?,
        "HS256" => {
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() != 3 {
                return Err("id_token: Format".into());
            }
            let msg = format!("{}.{}", parts[0], parts[1]);
            hmac::verify(
                &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
                msg.as_bytes(),
                &b64(parts[2])?,
            )
            .map_err(|_| "id_token: Signatur falsch")?;
            serde_json::from_slice(&b64(parts[1])?).map_err(|_| "id_token: Inhalt")?
        }
        _ => {
            return Err(format!(
                "id_token: Verfahren {alg} nicht unterstützt (RS256 oder HS256)"
            ));
        }
    };
    if claims
        .get("iss")
        .and_then(Value::as_str)
        .map(|i| i.trim_end_matches('/'))
        != Some(issuer.trim_end_matches('/'))
    {
        return Err("id_token: falscher Aussteller".into());
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(s)) => s == client_id,
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err("id_token: falsche Zielgruppe".into());
    }
    match claims.get("exp").and_then(Value::as_u64) {
        Some(exp) if exp > now => {}
        _ => return Err("id_token: abgelaufen".into()),
    }
    if claims
        .get("nbf")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > now + 60)
    {
        return Err("id_token: noch nicht gültig".into());
    }
    if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
        return Err("id_token: Nonce passt nicht".into());
    }
    Ok(claims)
}

fn groups(claims: &Value, claim: &str) -> Vec<String> {
    match claims.get(claim) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => vec![],
    }
}

/// Aus dem Anzeigenamen eine Kennung machen (a-z, 0-9, „-“, höchstens 20 Zeichen).
pub fn derive_id(name: &str) -> String {
    let s: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    s.trim_matches('-').chars().take(20).collect()
}

/// Rolle aus den Gruppen: Admin-Gruppe = Admin, Nutzer-Gruppe = Mitglied, sonst abgelehnt.
pub fn identity(claims: &Value, cfg: &Config) -> Result<Identity, String> {
    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("id_token: sub fehlt")?
        .to_string();
    let claim = if cfg.oidc_groups_claim.is_empty() {
        "groups"
    } else {
        &cfg.oidc_groups_claim
    };
    let g = groups(claims, claim);
    let has = |name: &str| !name.is_empty() && g.iter().any(|x| x == name);
    if has(&cfg.oidc_admin_group) {
        return Ok(Identity {
            sub,
            role: Role::Admin,
        });
    }
    if has(&cfg.oidc_user_group) {
        let name = ["preferred_username", "nickname", "email"]
            .iter()
            .find_map(|k| claims.get(*k).and_then(Value::as_str))
            .map(|n| n.split('@').next().unwrap_or(n))
            .unwrap_or("");
        let id = derive_id(name);
        if !crate::users::valid_id(&id, &cfg.admin_user) {
            return Err("Benutzername aus dem Anmeldeserver taugt nicht als Kennung".into());
        }
        return Ok(Identity {
            sub,
            role: Role::Member(id),
        });
    }
    Err("keine passende Gruppe (oidc_admin_group oder oidc_user_group)".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn hs256(claims: &Value, secret: &str) -> String {
        let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let sig = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
            format!("{h}.{p}").as_bytes(),
        );
        format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }

    fn claims() -> Value {
        json!({"iss": "https://auth.example/application/o/ostrich/", "aud": "cid", "exp": 2000, "nonce": "n1", "sub": "abc",
               "preferred_username": "Max.Muster", "groups": ["ostrich-user"]})
    }

    #[test]
    fn pkce_nach_rfc_7636() {
        // Beispiel aus RFC 7636, Anhang B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn id_token_wird_geprueft() {
        let iss = "https://auth.example/application/o/ostrich";
        let t = hs256(&claims(), "geheim");
        assert!(check_id_token(&t, "", "geheim", iss, "cid", "n1", 1000).is_ok());
        assert!(
            check_id_token(&t, "", "falsch", iss, "cid", "n1", 1000).is_err(),
            "Signatur"
        );
        assert!(
            check_id_token(&t, "", "geheim", "https://anders", "cid", "n1", 1000).is_err(),
            "Aussteller"
        );
        assert!(
            check_id_token(&t, "", "geheim", iss, "andere", "n1", 1000).is_err(),
            "Zielgruppe"
        );
        assert!(
            check_id_token(&t, "", "geheim", iss, "cid", "n2", 1000).is_err(),
            "Nonce"
        );
        assert!(
            check_id_token(&t, "", "geheim", iss, "cid", "n1", 2000).is_err(),
            "abgelaufen"
        );
        let mut c = claims();
        c["aud"] = json!(["x", "cid"]);
        assert!(check_id_token(&hs256(&c, "geheim"), "", "geheim", iss, "cid", "n1", 1000).is_ok());
        // alg „none“ und andere Verfahren werden abgelehnt
        let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        let p = URL_SAFE_NO_PAD.encode(claims().to_string());
        assert!(
            check_id_token(&format!("{h}.{p}."), "", "geheim", iss, "cid", "n1", 1000).is_err()
        );
    }

    #[test]
    fn rolle_aus_gruppen() {
        let cfg = Config {
            oidc_admin_group: "ostrich-admin".into(),
            oidc_user_group: "ostrich-user".into(),
            ..Config::default()
        };
        let i = identity(&claims(), &cfg).unwrap();
        assert_eq!(i.role, Role::Member("max-muster".into()));
        let mut c = claims();
        c["groups"] = json!(["ostrich-admin", "ostrich-user"]);
        assert_eq!(
            identity(&c, &cfg).unwrap().role,
            Role::Admin,
            "Admin gewinnt"
        );
        c["groups"] = json!(["andere"]);
        assert!(identity(&c, &cfg).is_err(), "ohne Gruppe kein Zugang");
        // Gruppen nicht gesetzt: niemand kommt herein
        assert!(identity(&claims(), &Config::default()).is_err());
        // Admin-Name ist als Kennung gesperrt
        let mut c = claims();
        c["preferred_username"] = json!("admin");
        assert!(identity(&c, &cfg).is_err());
    }

    #[test]
    fn kennung_aus_namen() {
        assert_eq!(derive_id("Max.Muster"), "max-muster");
        assert_eq!(derive_id("--ä--"), "");
        assert_eq!(
            derive_id("abcdefghijklmnopqrstuvwxyz"),
            "abcdefghijklmnopqrst"
        );
    }

    #[test]
    fn nur_https_oder_loopback() {
        assert!(url_ok("https://auth.example/x"));
        assert!(url_ok("http://127.0.0.1:9000/x"));
        assert!(!url_ok("http://auth.example/x"));
        assert!(!url_ok("ftp://x"));
    }
}
