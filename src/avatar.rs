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
    let Ok(bytes) = crate::upstream::fetch_bytes(&app.client, &url, MAX_BYTES).await else {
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
    fn bildarten() {
        assert_eq!(kind(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(kind(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
        assert_eq!(kind(b"<svg onload=x>"), None);
    }
}
