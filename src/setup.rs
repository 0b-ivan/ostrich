//! Einmal-Links für die Geräte-Einrichtung (QR-Code) und QR-Erzeugung als SVG.
use qrcodegen::{QrCode, QrCodeEcc};
use std::collections::HashMap;
use std::sync::Mutex;

pub const TTL_SECS: u64 = 600;
const MAX_OPEN: usize = 20;

static LINKS: Mutex<Option<HashMap<String, (String, u64)>>> = Mutex::new(None);

/// Legt einen Einmal-Link für `device` an (gültig `TTL_SECS`).
pub fn create(device: &str, now: u64) -> String {
    let token = crate::auth::random_hex(16);
    let mut g = LINKS.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    m.retain(|_, (_, until)| *until > now);
    if m.len() >= MAX_OPEN {
        m.clear();
    }
    m.insert(token.clone(), (device.to_string(), now + TTL_SECS));
    token
}

/// Löst den Link ein: gibt das Gerät zurück und entwertet den Link.
pub fn take(token: &str, now: u64) -> Option<String> {
    let mut g = LINKS.lock().unwrap_or_else(|e| e.into_inner());
    let (device, until) = g.as_mut()?.remove(token)?;
    (until > now).then_some(device)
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
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {s} {s}\" width=\"280\" height=\"280\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR-Code\"><rect width=\"{s}\" height=\"{s}\" fill=\"#fff\"/><path d=\"{d}\" fill=\"#000\"/></svg>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn einmal_link() {
        let t = create("handy", 100);
        assert_eq!(take(&t, 101).as_deref(), Some("handy"));
        assert_eq!(take(&t, 102), None);
        let t = create("handy", 100);
        assert_eq!(take(&t, 100 + TTL_SECS + 1), None);
    }

    #[test]
    fn qr_ist_svg() {
        let s = qr_svg("https://dns.example.org/s/abc").unwrap();
        assert!(s.starts_with("<svg") && s.contains("<path"));
    }
}
