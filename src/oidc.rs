//! Anmeldung per OpenID Connect (Authorization-Code-Fluss mit PKCE), zum Beispiel über Authentik.
//! Zusätzlich zum Passwort. Das Client-Secret kommt aus der Umgebung (`OSTRICH_OIDC_SECRET`) oder aus `data/secrets.toml`, nie aus
//! der Konfigurationsdatei. Die Rolle ergibt sich aus Gruppen im ID-Token.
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
    pub sid: Option<String>,
    pub role: Role,
    /// Kennung des eigenen Kontos (bei Admins und Nutzern).
    pub account: String,
    pub extras: Extras,
}

/// Wirksame SSO-Einstellungen: aus der Oberfläche, sonst aus der Konfigurationsdatei.
pub type Settings = crate::state::OidcSettings;

pub fn settings(app: &crate::app::App) -> Settings {
    app.store
        .snapshot()
        .oidc
        .clone()
        .unwrap_or_else(|| Settings {
            issuer: app.cfg.oidc_issuer.clone(),
            client_id: app.cfg.oidc_client_id.clone(),
            admin_group: app.cfg.oidc_admin_group.clone(),
            user_group: app.cfg.oidc_user_group.clone(),
            groups_claim: app.cfg.oidc_groups_claim.clone(),
            scopes: app.cfg.oidc_scopes.clone(),
            admin_email: String::new(),
            redirect_url: app.cfg.oidc_redirect_url.clone(),
            require_mfa: false,
        })
}

/// Woher das Client-Secret kommt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecretSource {
    /// `OSTRICH_OIDC_SECRET` (hat Vorrang, in der Oberfläche nicht änderbar).
    Env,
    /// `data/secrets.toml`, über die Oberfläche gesetzt.
    File,
    None,
}

static SECRET_PATH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
static FILE_SECRET: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct SecretFile {
    #[serde(default)]
    oidc_client_secret: String,
}

fn env_secret() -> Option<String> {
    std::env::var("OSTRICH_OIDC_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn read_secret_file(path: &std::path::Path) -> Option<String> {
    let t = std::fs::read_to_string(path).ok()?;
    let f: SecretFile = toml::from_str(&t).ok()?;
    Some(f.oidc_client_secret).filter(|s| !s.trim().is_empty())
}

/// Schreibt die Datei neu: erst mit 0600 in eine Nebendatei, dann umbenennen. Leer = Datei löschen.
fn write_secret_file(path: &std::path::Path, secret: &str) -> Result<(), String> {
    if secret.is_empty() {
        return match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        };
    }
    let body = toml::to_string(&SecretFile {
        oidc_client_secret: secret.to_string(),
    })
    .map_err(|e| e.to_string())?;
    let tmp = path.with_extension("toml.tmp");
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// Beim Start: Ablage im Datenverzeichnis festlegen und das Secret laden.
pub fn init_secret(data_dir: &std::path::Path) {
    let path = data_dir.join("secrets.toml");
    *FILE_SECRET.lock().unwrap() = read_secret_file(&path);
    let _ = SECRET_PATH.set(path);
}

/// Die Umgebung hat Vorrang vor der Datei.
pub fn secret() -> Option<String> {
    env_secret().or_else(|| FILE_SECRET.lock().unwrap().clone())
}

pub fn secret_source() -> SecretSource {
    if env_secret().is_some() {
        SecretSource::Env
    } else if FILE_SECRET.lock().unwrap().is_some() {
        SecretSource::File
    } else {
        SecretSource::None
    }
}

/// Secret über die Oberfläche setzen (leer = löschen). Geht nicht, solange die Umgebung eines liefert.
pub fn store_secret(new: &str) -> Result<(), String> {
    if env_secret().is_some() {
        return Err("Das Secret kommt aus der Umgebung (.env) und ist hier nicht änderbar.".into());
    }
    let new = new.trim();
    let path = SECRET_PATH.get().ok_or("Datenverzeichnis unbekannt")?;
    write_secret_file(path, new)?;
    *FILE_SECRET.lock().unwrap() = Some(new.to_string()).filter(|s| !s.is_empty());
    Ok(())
}

/// SSO ist an, wenn Aussteller, Client-ID und Secret gesetzt sind.
pub fn enabled(set: &Settings) -> bool {
    !set.issuer.is_empty() && !set.client_id.is_empty() && secret().is_some()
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
pub fn url_ok(u: &str) -> bool {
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

async fn discover(app: &crate::app::App, set: &Settings) -> Result<Endpoints, String> {
    let iss = set.issuer.trim_end_matches('/');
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
    let set = settings(app);
    let e = discover(app, &set).await?;
    let redirect = redirect_url(&set, base_url);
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
        pct(&set.client_id),
        pct(&redirect),
        pct(if set.scopes.trim().is_empty() {
            "openid profile email"
        } else {
            set.scopes.trim()
        }),
        state,
        nonce,
        pkce_challenge(&verifier),
    );
    Ok((url, state))
}

pub fn redirect_url(set: &Settings, base_url: &str) -> String {
    if set.redirect_url.is_empty() {
        format!("{base_url}/login/oidc/callback")
    } else {
        set.redirect_url.clone()
    }
}

/// Prüft nur die Verbindung zum Anmeldeserver (Discovery), für den Knopf „Verbindung testen“.
pub async fn test_connection(app: &crate::app::App) -> Result<String, String> {
    let set = settings(app);
    if set.issuer.is_empty() {
        return Err("Keine Aussteller-Adresse eingetragen".into());
    }
    let e = discover(app, &set).await?;
    Ok(format!("Aussteller {} erreichbar", e.issuer))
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
    let set = settings(app);
    let e = discover(app, &set).await?;
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
        pct(code),
        pct(&p.redirect),
        pct(&set.client_id),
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
    let jwks = if crate::jwt::token_alg(&id_token).as_deref() == Some("RS256") {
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
        &set.client_id,
        &p.nonce,
        now,
    )?;
    identity(&claims, &set, &app.cfg.admin_user)
}

/// Signatur prüfen (RS256 über das JWKS, HS256 mit dem Client-Secret) und die Claims liefern.
fn verify_jwt(token: &str, jwks: &str, secret: &str) -> Result<Value, String> {
    let alg = crate::jwt::token_alg(token).ok_or("Token: Format")?;
    match alg.as_str() {
        "RS256" => crate::jwt::verify_signature(token, jwks),
        "HS256" => {
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() != 3 {
                return Err("Token: Format".into());
            }
            let msg = format!("{}.{}", parts[0], parts[1]);
            hmac::verify(
                &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
                msg.as_bytes(),
                &b64(parts[2])?,
            )
            .map_err(|_| "Token: Signatur falsch")?;
            serde_json::from_slice(&b64(parts[1])?).map_err(|_| "Token: Inhalt".to_string())
        }
        _ => Err(format!(
            "Token: Verfahren {alg} nicht unterstützt (RS256 oder HS256)"
        )),
    }
}

/// Back-Channel-Logout (OpenID Connect Back-Channel Logout 1.0): Der Anmeldeserver meldet, dass jemand
/// abgemeldet oder gesperrt wurde. Danach enden dessen Sitzungen in Ostrich. Gibt die Zahl beendeter Sitzungen zurück.
pub async fn backchannel_logout(app: &crate::app::App, token: &str) -> Result<usize, String> {
    let set = settings(app);
    if !enabled(&set) {
        return Err("SSO ist aus".into());
    }
    let secret = secret().ok_or("kein Client-Secret")?;
    let e = discover(app, &set).await?;
    let jwks = if crate::jwt::token_alg(token).as_deref() == Some("RS256") {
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
    let claims = verify_jwt(token, &jwks, &secret)?;
    let sub = check_logout_claims(
        &claims,
        &e.issuer,
        &set.client_id,
        crate::querylog::now_secs(),
    )?;
    Ok(app.sessions.drop_sub(&sub))
}

const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Claims eines Logout-Tokens prüfen; liefert die `sub`, deren Sitzungen enden.
pub fn check_logout_claims(
    claims: &Value,
    issuer: &str,
    client_id: &str,
    now: u64,
) -> Result<String, String> {
    if claims
        .get("iss")
        .and_then(Value::as_str)
        .map(|i| i.trim_end_matches('/'))
        != Some(issuer.trim_end_matches('/'))
    {
        return Err("Logout-Token: falscher Aussteller".into());
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(s)) => s == client_id,
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err("Logout-Token: falsche Zielgruppe".into());
    }
    if claims
        .get("iat")
        .and_then(Value::as_u64)
        .is_none_or(|i| i > now + 60 || i + 600 < now)
    {
        return Err("Logout-Token: Zeitstempel unplausibel".into());
    }
    if claims.get("nonce").is_some() {
        return Err("Logout-Token: enthält eine Nonce, ist also ein ID-Token".into());
    }
    if claims
        .get("events")
        .and_then(|e| e.get(LOGOUT_EVENT))
        .is_none()
    {
        return Err("Logout-Token: Ereignis fehlt".into());
    }
    claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "Logout-Token: ohne sub nicht unterstützt".into())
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
    let claims = verify_jwt(token, jwks, secret)?;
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
        // Zitadel und andere: Rollen als Objekt, die Namen sind die Schlüssel.
        Some(Value::Object(o)) => o.keys().cloned().collect(),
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

/// Optionale Angaben aus dem ID-Token. Fehlt ein Claim, gilt der heutige Wert.
#[derive(Debug, Default, PartialEq)]
pub struct Extras {
    pub name: String,
    pub email: String,
    /// `picture`: https-Adresse des Profilfotos.
    pub picture: String,
    /// `ostrich_profile`: Name oder Kennung eines Profils des Admins, das als Vorlage dient (nur beim Anlegen).
    pub profile: Option<String>,
    pub max_devices: Option<u32>,
    pub max_profiles: Option<u32>,
    /// `ostrich_locked`: Profile des Nutzers sind Kinderprofile.
    pub locked: Option<bool>,
    /// `ostrich_log`: Nutzer gibt sein Log frei.
    pub log: Option<bool>,
}

fn flag(v: Option<&Value>) -> Option<bool> {
    match v? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.to_lowercase().as_str() {
            "true" | "1" | "yes" | "ja" => Some(true),
            "false" | "0" | "no" | "nein" => Some(false),
            _ => None,
        },
        Value::Number(n) => n.as_u64().map(|n| n != 0),
        _ => None,
    }
}

fn limit(v: Option<&Value>) -> Option<u32> {
    let n = match v? {
        Value::Number(n) => n.as_u64()?,
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    Some(n.clamp(1, 100) as u32)
}

fn text(v: Option<&Value>, max: usize) -> String {
    v.and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect()
}

pub fn extras(claims: &Value) -> Extras {
    Extras {
        name: text(claims.get("name"), 80),
        email: text(claims.get("email"), 120),
        picture: Some(text(claims.get("picture"), 500))
            .filter(|p| crate::avatar::url_ok(p))
            .unwrap_or_default(),
        profile: Some(text(claims.get("ostrich_profile"), 60)).filter(|p| !p.is_empty()),
        max_devices: limit(claims.get("ostrich_max_devices")),
        max_profiles: limit(claims.get("ostrich_max_profiles")),
        locked: flag(claims.get("ostrich_locked")),
        log: flag(claims.get("ostrich_log")),
    }
}

/// Zweiter Faktor laut `amr` (RFC 8176): mfa, otp, hwk, swk, sms, fpt u. a.
fn has_mfa(claims: &Value) -> bool {
    claims
        .get("amr")
        .and_then(Value::as_array)
        .is_some_and(|a| {
            a.iter().filter_map(Value::as_str).any(|m| {
                matches!(
                    m,
                    "mfa"
                        | "otp"
                        | "hwk"
                        | "swk"
                        | "sms"
                        | "fpt"
                        | "face"
                        | "iris"
                        | "retina"
                        | "vbm"
                        | "webauthn"
                )
            })
        })
}

/// Rolle aus den Gruppen: Admin-Gruppe (oder bestätigte Admin-Mail) = Admin, Nutzer-Gruppe = Mitglied, sonst abgelehnt.
pub fn identity(claims: &Value, set: &Settings, admin_user: &str) -> Result<Identity, String> {
    let r = identity_inner(claims, set, admin_user);
    // Welches Konto mit welcher Rolle angemeldet ist, steht im Log (die Gruppen stehen in der Zeile davor).
    // Von `sub` nur der Anfang (kein Name, keine Mail im Log), damit Konten unterscheidbar sind.
    match &r {
        Ok(i) => eprintln!(
            "oidc: Konto (sub {}…) als {}",
            i.sub.chars().take(8).collect::<String>(),
            if i.role == Role::Admin {
                "Admin"
            } else {
                "Nutzer"
            }
        ),
        Err(e) => eprintln!("oidc: Anmeldung abgelehnt: {e}"),
    }
    r
}

fn identity_inner(claims: &Value, set: &Settings, admin_user: &str) -> Result<Identity, String> {
    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("id_token: sub fehlt")?
        .to_string();
    let claim = if set.groups_claim.is_empty() {
        "groups"
    } else {
        &set.groups_claim
    };
    let g = groups(claims, claim);
    let has = |name: &str| !name.is_empty() && g.iter().any(|x| x == name);
    let email = claims.get("email").and_then(Value::as_str).unwrap_or("");
    let mail_admin = !set.admin_email.is_empty()
        && flag(claims.get("email_verified")) == Some(true)
        && email.eq_ignore_ascii_case(&set.admin_email);
    let sid = claims
        .get("sid")
        .and_then(Value::as_str)
        .map(str::to_string);
    eprintln!(
        "oidc: Anmeldung, Gruppen im Token {g:?}, Admin-Gruppe {:?}, Nutzer-Gruppe {:?}, Admin per Mail {mail_admin}",
        set.admin_group, set.user_group
    );
    if has(&set.admin_group) || mail_admin {
        if set.require_mfa && !has_mfa(claims) {
            return Err(
                "Admin nur mit zweitem Faktor (der Anmeldeserver meldet keinen in amr)".into(),
            );
        }
        // Auch Admins bekommen ein eigenes Konto (Kennung wie bei Nutzern); Admin ist nur die Rolle.
        let name = ["preferred_username", "nickname", "email"]
            .iter()
            .find_map(|k| claims.get(*k).and_then(Value::as_str))
            .map(|n| n.split('@').next().unwrap_or(n))
            .unwrap_or("");
        let mut id = derive_id(name);
        if !crate::users::valid_id(&id, admin_user) {
            id = derive_id(&format!("a-{sub}"));
            if !crate::users::valid_id(&id, admin_user) {
                return Err("Kennung für das Admin-Konto nicht ableitbar".into());
            }
        }
        return Ok(Identity {
            sub,
            sid,
            role: Role::Admin,
            account: id,
            extras: extras(claims),
        });
    }
    if has(&set.user_group) {
        let name = ["preferred_username", "nickname", "email"]
            .iter()
            .find_map(|k| claims.get(*k).and_then(Value::as_str))
            .map(|n| n.split('@').next().unwrap_or(n))
            .unwrap_or("");
        let id = derive_id(name);
        if !crate::users::valid_id(&id, admin_user) {
            return Err("Benutzername aus dem Anmeldeserver taugt nicht als Kennung".into());
        }
        return Ok(Identity {
            sub,
            sid,
            role: Role::Member(id.clone()),
            account: id,
            extras: extras(claims),
        });
    }
    Err("keine passende Gruppe (Admin- oder Nutzer-Gruppe)".into())
}

/// Nutzer zum Anmelden bereitstellen: bestehenden finden, neu anlegen (mit eigenem Profil) und die Angaben
/// aus dem Anmeldeserver übernehmen. Liefert die Kennung.
pub async fn provision(app: &crate::app::App, id: &Identity, name: &str) -> Result<String, String> {
    let is_admin = id.role == Role::Admin;
    let st = app.store.snapshot();
    let ex = &id.extras;
    let existing = st
        .users
        .iter()
        .find(|u| !u.oidc.is_empty() && u.oidc == id.sub)
        .map(|u| u.id.clone());
    let uid = match existing {
        Some(u) => u,
        None => {
            if st.users.iter().any(|u| u.id == name) {
                return Err("Diese Kennung gehört schon einem anderen Nutzer".into());
            }
            if st.users.len() >= crate::users::MAX_USERS {
                return Err("Zu viele Nutzer".into());
            }
            // Vorlage: das benannte Profil des Admins, sonst Standard. Persönliche Regeln, Dienste und Zeitpläne
            // des Admins gehen nie mit.
            let template = ex.profile.as_deref().and_then(|want| {
                st.profiles.iter().find(|p| {
                    p.owner.is_none() && (p.id == want || p.name.eq_ignore_ascii_case(want))
                })
            });
            let mut prof = template.unwrap_or_else(|| st.std()).clone();
            prof.rules.clear();
            prof.services.clear();
            prof.timings.clear();
            prof.id = crate::profui::new_id(&st, name);
            prof.name = name.to_string();
            prof.owner = Some(name.to_string());
            prof.kid = !is_admin && ex.locked.unwrap_or(false);
            let (uid, sub) = (name.to_string(), id.sub.clone());
            app.store
                .update(|s| {
                    s.users.push(crate::state::User {
                        id: uid,
                        oidc: sub,
                        is_admin,
                        ..Default::default()
                    });
                    s.profiles.push(prof);
                })
                .map_err(|_| "Speichern fehlgeschlagen".to_string())?;
            app.reload_lists().await;
            name.to_string()
        }
    };
    // Bei jedem Login nachziehen, was der Anmeldeserver vorgibt.
    let u2 = uid.clone();
    let _ = app.store.update(|s| {
        if let Some(u) = s.users.iter_mut().find(|u| u.id == u2) {
            // Rolle bei jedem Login nachziehen (befördert oder zurückgestuft).
            u.is_admin = is_admin;
            if !ex.name.is_empty() {
                u.name = ex.name.clone();
            }
            if !ex.email.is_empty() {
                u.email = ex.email.clone();
            }
            if let Some(n) = ex.max_devices {
                u.max_devices = n;
            }
            if let Some(n) = ex.max_profiles {
                u.max_profiles = n;
            }
            if let Some(l) = ex.log {
                u.share_log = l;
            }
        }
        if let (Some(k), false) = (ex.locked, is_admin) {
            for p in s
                .profiles
                .iter_mut()
                .filter(|p| p.owner.as_deref() == Some(u2.as_str()))
            {
                p.kid = k;
            }
        }
    });
    if ex.locked.is_some() && !is_admin {
        app.reload_lists().await;
    }
    Ok(uid)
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

    fn claims_mit_nonce(nonce: &str) -> Value {
        json!({"iss": "https://auth.example/application/o/ostrich/", "aud": "cid", "exp": 2000, "nonce": nonce, "sub": "abc",
               "preferred_username": "Max.Muster", "groups": ["ostrich-user"]})
    }

    fn claims() -> Value {
        claims_mit_nonce(&crate::auth::random_hex(8))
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
        let geheim = crate::auth::random_hex(16);
        let nonce = crate::auth::random_hex(8);
        let andere_nonce = crate::auth::random_hex(8);
        let falsch = crate::auth::random_hex(16);
        let iss = "https://auth.example/application/o/ostrich";
        let t = hs256(&claims_mit_nonce(&nonce), &geheim);
        assert!(check_id_token(&t, "", &geheim, iss, "cid", &nonce, 1000).is_ok());
        assert!(
            check_id_token(&t, "", &falsch, iss, "cid", &nonce, 1000).is_err(),
            "Signatur"
        );
        assert!(
            check_id_token(&t, "", &geheim, "https://anders", "cid", &nonce, 1000).is_err(),
            "Aussteller"
        );
        assert!(
            check_id_token(&t, "", &geheim, iss, "andere", &nonce, 1000).is_err(),
            "Zielgruppe"
        );
        assert!(
            check_id_token(&t, "", &geheim, iss, "cid", &andere_nonce, 1000).is_err(),
            "Nonce"
        );
        assert!(
            check_id_token(&t, "", &geheim, iss, "cid", &nonce, 2000).is_err(),
            "abgelaufen"
        );
        let mut c = claims_mit_nonce(&nonce);
        c["aud"] = json!(["x", "cid"]);
        assert!(check_id_token(&hs256(&c, &geheim), "", &geheim, iss, "cid", &nonce, 1000).is_ok());
        // alg „none“ und andere Verfahren werden abgelehnt
        let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        let p = URL_SAFE_NO_PAD.encode(claims_mit_nonce(&nonce).to_string());
        assert!(
            check_id_token(&format!("{h}.{p}."), "", &geheim, iss, "cid", &nonce, 1000).is_err()
        );
    }

    #[test]
    fn rolle_aus_gruppen() {
        let cfg = Settings {
            admin_group: "ostrich-admin".into(),
            user_group: "ostrich-user".into(),
            ..Settings::default()
        };
        let i = identity(&claims(), &cfg, "admin").unwrap();
        assert_eq!(i.role, Role::Member("max-muster".into()));
        let mut c = claims();
        c["groups"] = json!(["ostrich-admin", "ostrich-user"]);
        assert_eq!(
            identity(&c, &cfg, "admin").unwrap().role,
            Role::Admin,
            "Admin gewinnt"
        );
        c["groups"] = json!(["andere"]);
        assert!(
            identity(&c, &cfg, "admin").is_err(),
            "ohne Gruppe kein Zugang"
        );
        // Gruppen nicht gesetzt: niemand kommt herein
        assert!(identity(&claims(), &Settings::default(), "admin").is_err());
        // Admin-Name ist als Kennung gesperrt
        let mut c = claims();
        c["preferred_username"] = json!("admin");
        assert!(identity(&c, &cfg, "admin").is_err());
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

    #[test]
    fn optionale_angaben() {
        let c = json!({"name": "Max M.", "email": "m@x.de", "ostrich_profile": "Kind", "ostrich_max_devices": "25",
                       "ostrich_max_profiles": 500, "ostrich_locked": "true", "ostrich_log": false});
        let e = extras(&c);
        assert_eq!(e.name, "Max M.");
        assert_eq!(e.profile.as_deref(), Some("Kind"));
        assert_eq!(e.max_devices, Some(25));
        assert_eq!(e.max_profiles, Some(100), "höchstens 100");
        assert_eq!(e.locked, Some(true));
        assert_eq!(e.log, Some(false));
        // fehlt ein Claim, bleibt es bei der Vorgabe
        let leer = extras(&json!({"sub": "x"}));
        assert_eq!(leer, Extras::default());
        assert_eq!(
            extras(&json!({"ostrich_max_devices": 0})).max_devices,
            Some(1)
        );
        assert_eq!(
            extras(&json!({"ostrich_max_devices": "viele"})).max_devices,
            None
        );
    }

    #[test]
    fn zweiter_faktor_und_admin_mail() {
        let set = Settings {
            admin_group: "adm".into(),
            require_mfa: true,
            ..Settings::default()
        };
        let mut c = json!({"sub": "s", "groups": ["adm"], "amr": ["pwd"]});
        assert!(
            identity(&c, &set, "admin").is_err(),
            "ohne zweiten Faktor kein Admin"
        );
        c["amr"] = json!(["pwd", "otp"]);
        assert_eq!(identity(&c, &set, "admin").unwrap().role, Role::Admin);
        c["amr"] = json!(["pwd", "mfa"]);
        assert!(identity(&c, &set, "admin").is_ok());
        // Admin per bestätigter Mail (Anbieter ohne Gruppen)
        let g = Settings {
            admin_email: "ich@example.org".into(),
            ..Settings::default()
        };
        let c = json!({"sub": "s", "email": "Ich@Example.org", "email_verified": true});
        assert_eq!(identity(&c, &g, "admin").unwrap().role, Role::Admin);
        let c = json!({"sub": "s", "email": "ich@example.org", "email_verified": false});
        assert!(
            identity(&c, &g, "admin").is_err(),
            "unbestätigte Mail zählt nicht"
        );
        let c = json!({"sub": "s", "email": "ich@example.org"});
        assert!(identity(&c, &g, "admin").is_err());
    }

    #[test]
    fn rollen_als_objekt() {
        let set = Settings {
            admin_group: "ostrich-admin".into(),
            groups_claim: "urn:zitadel:iam:org:project:roles".into(),
            ..Settings::default()
        };
        let c = json!({"sub": "s", "urn:zitadel:iam:org:project:roles": {"ostrich-admin": {"123": "x.zitadel.cloud"}}});
        assert_eq!(identity(&c, &set, "admin").unwrap().role, Role::Admin);
    }

    #[test]
    fn logout_token_wird_geprueft() {
        let iss = "https://auth.example/o/ostrich";
        let ok = json!({"iss": "https://auth.example/o/ostrich/", "aud": ["cid"], "iat": 1000, "sub": "abc",
                        "events": {LOGOUT_EVENT: {}}, "jti": "j"});
        assert_eq!(check_logout_claims(&ok, iss, "cid", 1000).unwrap(), "abc");
        let mut c = ok.clone();
        c["nonce"] = json!("n");
        assert!(
            check_logout_claims(&c, iss, "cid", 1000).is_err(),
            "ID-Token ist kein Logout-Token"
        );
        let mut c = ok.clone();
        c.as_object_mut().unwrap().remove("events");
        assert!(check_logout_claims(&c, iss, "cid", 1000).is_err());
        assert!(check_logout_claims(&ok, iss, "andere", 1000).is_err());
        assert!(check_logout_claims(&ok, "https://anders", "cid", 1000).is_err());
        assert!(
            check_logout_claims(&ok, iss, "cid", 5000).is_err(),
            "zu alt"
        );
        let mut c = ok.clone();
        c.as_object_mut().unwrap().remove("sub");
        assert!(check_logout_claims(&c, iss, "cid", 1000).is_err());
    }
}

#[cfg(test)]
mod secret_tests {
    use super::*;

    #[test]
    fn secret_file_roundtrip_with_private_mode() {
        let d = std::env::temp_dir().join(format!("ostrich-secret-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("secrets.toml");
        assert_eq!(read_secret_file(&p), None);
        write_secret_file(&p, "ge\"heim\\1").unwrap();
        assert_eq!(read_secret_file(&p).as_deref(), Some("ge\"heim\\1"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o600);
        }
        write_secret_file(&p, "neu").unwrap();
        assert_eq!(read_secret_file(&p).as_deref(), Some("neu"));
        write_secret_file(&p, "").unwrap();
        assert!(!p.exists());
        write_secret_file(&p, "").unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }
}
