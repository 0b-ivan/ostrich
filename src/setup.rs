//! Einmal-Links für die Geräte-Einrichtung (QR-Code) und QR-Erzeugung als SVG.
use crate::i18n::tx;
use qrcodegen::{QrCode, QrCodeEcc};
use std::collections::HashMap;
use std::sync::Mutex;

pub const TTL_SECS: u64 = 600;
const MAX_OPEN: usize = 20;

type Slots = Mutex<Option<HashMap<String, (String, String, u64)>>>;
static LINKS: Slots = Mutex::new(None);
/// Frisch angelegte oder neu angemeldete Geräte: Name und Schlüssel, damit die Anleitung den Schlüssel einmalig
/// zeigen kann (gespeichert wird nur der Hash). Gilt 15 Minuten, nur im Speicher.
static REVEAL: Slots = Mutex::new(None);
pub const REVEAL_SECS: u64 = 900;

/// Legt einen Einmal-Link für `device` an (gültig `TTL_SECS`).
pub fn create(device: &str, key: &str, now: u64) -> String {
    let token = crate::auth::random_hex(16);
    let mut g = LINKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let m = g.get_or_insert_with(HashMap::new);
    m.retain(|_, (_, _, until)| *until > now);
    if m.len() >= MAX_OPEN {
        m.clear();
    }
    m.insert(
        token.clone(),
        (device.to_string(), key.to_string(), now + TTL_SECS),
    );
    token
}

/// Merkt Name und Schlüssel für die Anleitung; gibt den Abruf-Token zurück.
pub fn reveal_put(device: &str, key: &str, now: u64) -> String {
    let token = crate::auth::random_hex(16);
    let mut g = REVEAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let m = g.get_or_insert_with(HashMap::new);
    m.retain(|_, (_, _, until)| *until > now);
    if m.len() >= MAX_OPEN {
        m.clear();
    }
    m.insert(
        token.clone(),
        (device.to_string(), key.to_string(), now + REVEAL_SECS),
    );
    token
}

/// Name und Schlüssel zum Token (mehrfach abrufbar, bis er abläuft).
pub fn reveal_get(token: &str, now: u64) -> Option<(String, String)> {
    let g = REVEAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (d, k, until) = g.as_ref()?.get(token)?;
    (*until > now).then(|| (d.clone(), k.clone()))
}

/// Löst den Link ein: gibt das Gerät zurück und entwertet den Link.
pub fn take(token: &str, now: u64) -> Option<(String, String)> {
    let mut g = LINKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (device, key, until) = g.as_mut()?.remove(token)?;
    (until > now).then_some((device, key))
}

/// QR-Code als eigenständiges SVG (schwarz auf weiß, mit Ruhezone).
pub fn qr_svg(text: &str) -> Option<String> {
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let n = qr.size();
    let q = 4;
    let mut d = String::new();
    for y in 0..n {
        for x in 0..n {
            if qr.get_module(x, y) {
                d.push_str(&format!("M{},{}h1v1h-1z", x + q, y + q));
            }
        }
    }
    let s = n + 2 * q;
    Some(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {s} {s}\" width=\"280\" height=\"280\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"{t1}\"><rect width=\"{s}\" height=\"{s}\" fill=\"#fff\"/><path d=\"{d}\" fill=\"#000\"/></svg>",
        t1 = tx("QR-Code")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn einmal_link() {
        let t = create("handy", "k1", 100);
        assert_eq!(take(&t, 101), Some(("handy".into(), "k1".into())));
        assert_eq!(take(&t, 102), None);
        let t = create("handy", "k1", 100);
        assert_eq!(take(&t, 100 + TTL_SECS + 1), None);
    }

    #[test]
    fn anzeige_token() {
        let t = reveal_put("laptop", "k2", 100);
        assert_eq!(reveal_get(&t, 200), Some(("laptop".into(), "k2".into())));
        assert_eq!(reveal_get(&t, 300), Some(("laptop".into(), "k2".into())));
        assert_eq!(reveal_get(&t, 100 + REVEAL_SECS), None);
        assert_eq!(reveal_get("unbekannt", 100), None);
    }

    #[test]
    fn qr_ist_svg() {
        let s = qr_svg("https://dns.example.org/s/abc").unwrap();
        assert!(s.starts_with("<svg") && s.contains("<path"));
    }
}
