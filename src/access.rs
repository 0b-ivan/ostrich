//! Cloudflare-Access-JWT prüfen (RS256): Signatur, aud, iss, exp/nbf. Schlüssel aus dem JWKS des Teams.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde_json::Value;

fn b64(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| "base64".to_string())
}

/// `Ok(kid)` des Tokens, ohne etwas zu prüfen (um den passenden Schlüssel zu finden).
pub fn token_kid(token: &str) -> Option<String> {
    let h = token.split('.').next()?;
    let v: Value = serde_json::from_slice(&b64(h).ok()?).ok()?;
    v.get("kid")?.as_str().map(str::to_string)
}

/// Das Signatur-Verfahren (`alg`) des Tokens, ohne etwas zu prüfen.
pub fn token_alg(token: &str) -> Option<String> {
    let h = token.split('.').next()?;
    let v: Value = serde_json::from_slice(&b64(h).ok()?).ok()?;
    v.get("alg")?.as_str().map(str::to_string)
}

/// RS256-Signatur gegen das JWKS prüfen; liefert die Claims. Aussteller, Zielgruppe und Ablauf prüft der Aufrufer.
pub fn verify_signature(token: &str, jwks: &str) -> Result<Value, String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("format".into());
    }
    let header: Value = serde_json::from_slice(&b64(parts[0])?).map_err(|_| "header")?;
    if header.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err("alg".into());
    }
    let kid = header.get("kid").and_then(Value::as_str).ok_or("kid")?;
    let jwks: Value = serde_json::from_str(jwks).map_err(|_| "jwks")?;
    let key = jwks
        .get("keys")
        .and_then(Value::as_array)
        .and_then(|ks| {
            ks.iter()
                .find(|k| k.get("kid").and_then(Value::as_str) == Some(kid))
        })
        .ok_or("unbekannter kid")?;
    let n = b64(key.get("n").and_then(Value::as_str).ok_or("n")?)?;
    let e = b64(key.get("e").and_then(Value::as_str).ok_or("e")?)?;
    let msg = format!("{}.{}", parts[0], parts[1]);
    RsaPublicKeyComponents { n: &n, e: &e }
        .verify(&RSA_PKCS1_2048_8192_SHA256, msg.as_bytes(), &b64(parts[2])?)
        .map_err(|_| "signatur".to_string())?;
    serde_json::from_slice(&b64(parts[1])?).map_err(|_| "payload".to_string())
}

pub fn verify(token: &str, jwks: &str, aud: &str, iss: &str, now: u64) -> Result<(), String> {
    let claims = verify_signature(token, jwks)?;
    let aud_ok = match claims.get("aud") {
        Some(Value::String(s)) => s == aud,
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(aud)),
        _ => false,
    };
    if !aud_ok {
        return Err("aud".into());
    }
    if claims.get("iss").and_then(Value::as_str) != Some(iss) {
        return Err("iss".into());
    }
    match claims.get("exp").and_then(Value::as_u64) {
        Some(exp) if exp > now => {}
        _ => return Err("abgelaufen".into()),
    }
    if claims
        .get("nbf")
        .and_then(Value::as_u64)
        .is_some_and(|nbf| nbf > now + 60)
    {
        return Err("nbf".into());
    }
    Ok(())
}
