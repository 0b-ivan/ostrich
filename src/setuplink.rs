//! Einrichtungslink pro Gerät: `/e/<token>`, ohne Login, 7 Tage gültig. Der Token enthält Gerät, Schlüssel und
//! Ablauf, verschlüsselt und beglaubigt mit einem Serverschlüssel (`data/setuplink.key`). Ostrich speichert den
//! Geräteschlüssel dafür nirgends. Der Link gilt nur, solange der Schlüssel zum Gerät passt: Neu anmelden oder
//! Löschen entwertet ihn.

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::path::Path;
use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

pub const TTL_SECS: u64 = 7 * 24 * 3600;
static KEY: OnceLock<[u8; 32]> = OnceLock::new();

/// Serverschlüssel laden oder anlegen (Rechte 0600).
fn server_key(dir: &Path) -> Option<[u8; 32]> {
    if let Some(k) = KEY.get() {
        return Some(*k);
    }
    let path = dir.join("setuplink.key");
    let key = match std::fs::read(&path) {
        Ok(b) if b.len() == 32 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(&b);
            k
        }
        _ => {
            let mut k = [0u8; 32];
            SystemRandom::new().fill(&mut k).ok()?;
            let _ = std::fs::create_dir_all(dir);
            std::fs::write(&path, k).ok()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            k
        }
    };
    Some(*KEY.get_or_init(|| key))
}

fn aead(key: &[u8; 32]) -> Option<LessSafeKey> {
    UnboundKey::new(&CHACHA20_POLY1305, key)
        .ok()
        .map(LessSafeKey::new)
}

/// Token für Gerät und Schlüssel, gültig `TTL_SECS` ab `now`.
pub fn make(dir: &Path, device: &str, key: &str, now: u64) -> Option<String> {
    let sk = server_key(dir)?;
    let mut nonce = [0u8; 12];
    SystemRandom::new().fill(&mut nonce).ok()?;
    let mut data = Vec::new();
    data.extend_from_slice(&(now + TTL_SECS).to_be_bytes());
    data.push(u8::try_from(key.len()).ok()?);
    data.extend_from_slice(key.as_bytes());
    data.extend_from_slice(device.as_bytes());
    aead(&sk)?
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data)
        .ok()?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&data);
    Some(B64.encode(out))
}

/// Gerät und Schlüssel aus dem Token, wenn er echt und nicht abgelaufen ist.
pub fn open(dir: &Path, token: &str, now: u64) -> Option<(String, String)> {
    if token.len() > 400 {
        return None;
    }
    let raw = B64.decode(token).ok()?;
    if raw.len() < 12 + 16 + 9 {
        return None;
    }
    let (n, ct) = raw.split_at(12);
    let nonce = Nonce::try_assume_unique_for_key(n).ok()?;
    let sk = server_key(dir)?;
    let mut buf = ct.to_vec();
    let plain = aead(&sk)?
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .ok()?;
    let until = u64::from_be_bytes(plain.get(..8)?.try_into().ok()?);
    if until <= now {
        return None;
    }
    let klen = *plain.get(8)? as usize;
    let key = std::str::from_utf8(plain.get(9..9 + klen)?).ok()?;
    let device = std::str::from_utf8(plain.get(9 + klen..)?).ok()?;
    Some((device.to_string(), key.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ostrich-sl-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        d
    }

    #[test]
    fn rundreise_und_ablauf() {
        let d = dir();
        let t = make(&d, "pixel", "abcdefghijklmnop", 1000).unwrap();
        assert_eq!(
            open(&d, &t, 2000),
            Some(("pixel".into(), "abcdefghijklmnop".into()))
        );
        assert_eq!(open(&d, &t, 1000 + TTL_SECS), None);
        assert!(!t.contains("pixel") && !t.contains("abcdef"));
    }

    #[test]
    fn manipulation_und_muell() {
        let d = dir();
        let t = make(&d, "pixel", "abcdefghijklmnop", 1000).unwrap();
        let mut b = B64.decode(&t).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        assert_eq!(open(&d, &B64.encode(b), 2000), None);
        assert_eq!(open(&d, "", 2000), None);
        assert_eq!(open(&d, "AAAA", 2000), None);
    }
}
