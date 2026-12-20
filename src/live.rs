//! Zur Laufzeit änderbare Einstellungen, die der Resolver ohne Sperre liest.
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BlockResponse {
    /// "Gibt es nicht": Apps geben am schnellsten auf.
    #[default]
    NxDomain,
    /// Leere Adresse: 0.0.0.0 bzw. ::
    Null,
    Refused,
}

impl BlockResponse {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NxDomain => "nxdomain",
            Self::Null => "null",
            Self::Refused => "refused",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "nxdomain" => Some(Self::NxDomain),
            "null" => Some(Self::Null),
            "refused" => Some(Self::Refused),
            _ => None,
        }
    }
}

/// Aktueller Pfad-Schlüssel der DoH-Adresse; der vorige gilt bis `old_until` (Unix-Sekunden) weiter.
#[derive(Debug, Clone, Default)]
pub struct Slugs {
    pub current: String,
    pub old: Option<(String, u64)>,
}

pub const OLD_SLUG_GRACE_SECS: u64 = 7 * 86400;

pub fn new_slug() -> String {
    // 8 Zeichen Base32 (a-z, 2-7) = 40 Bit
    let raw = crate::auth::random_hex(5);
    let mut n = u64::from_str_radix(&raw, 16).unwrap_or(0);
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut s = String::with_capacity(8);
    for _ in 0..8 {
        s.push(alphabet[(n & 31) as usize] as char);
        n >>= 5;
    }
    s
}

/// Wie jemand ins System kommt: mit eigenem Gerätschlüssel (Name steht fest) oder mit dem alten gemeinsamen
/// Schlüssel (Name kommt aus der Adresse und ist nur ein Etikett).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    Device(String),
    Legacy,
}

/// Name aus der Adresse beim alten gemeinsamen Schlüssel. Er ist nur ein Etikett und bekommt ein `~` davor
/// (klein geschrieben). Echte Gerätenamen enthalten kein `~`, deshalb trifft das Etikett nie ein Gerät und
/// damit nie dessen Profil: Wer den alten Schlüssel kennt, kann sich kein fremdes Profil aussuchen.
pub fn legacy_label(name: Option<String>) -> Option<String> {
    name.map(|n| format!("~{}", n.to_ascii_lowercase()))
}

/// SHA-256 eines Schlüssels als Hex. Nur der Hash wird gespeichert.
pub fn hash_key(key: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
    crate::auth::hex(d.as_ref())
}

/// Interne Kennung eines Geräts von Mitgliedern: 12 Zeichen Base32 (a-z, 2-7), nur zur Unterscheidung, kein Geheimnis.
pub fn new_device_id() -> String {
    let mut raw = [0u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw).expect("rng");
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut n = u64::from_be_bytes(raw);
    let mut s = String::with_capacity(12);
    for _ in 0..12 {
        s.push(alphabet[(n & 31) as usize] as char);
        n >>= 5;
    }
    s
}

/// Neuer Gerätschlüssel: 16 Zeichen Base32 (a-z, 2-7) = 80 Bit.
pub fn new_device_key() -> String {
    let mut raw = [0u8; 10];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw).expect("rng");
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut n = raw.iter().fold(0u128, |a, b| (a << 8) | *b as u128);
    let mut s = String::with_capacity(16);
    for _ in 0..16 {
        s.push(alphabet[(n & 31) as usize] as char);
        n >>= 5;
    }
    s
}

pub struct Live {
    block: AtomicU8,
    retention_days: AtomicU64,
    slugs: ArcSwap<Slugs>,
    /// Schlüssel-Hash -> Gerätename.
    keys: ArcSwap<std::collections::HashMap<String, String>>,
    legacy_on: std::sync::atomic::AtomicBool,
}

impl Live {
    pub fn new(block: BlockResponse, retention_days: u64, slugs: Slugs) -> Arc<Self> {
        Arc::new(Self {
            block: AtomicU8::new(block as u8),
            retention_days: AtomicU64::new(retention_days),
            slugs: ArcSwap::from_pointee(slugs),
            keys: ArcSwap::from_pointee(Default::default()),
            legacy_on: std::sync::atomic::AtomicBool::new(true),
        })
    }

    pub fn retention_days(&self) -> u64 {
        self.retention_days.load(Ordering::Relaxed)
    }

    pub fn set_retention_days(&self, d: u64) {
        self.retention_days.store(d, Ordering::Relaxed);
    }

    pub fn block_response(&self) -> BlockResponse {
        match self.block.load(Ordering::Relaxed) {
            1 => BlockResponse::Null,
            2 => BlockResponse::Refused,
            _ => BlockResponse::NxDomain,
        }
    }

    pub fn set_block(&self, b: BlockResponse) {
        self.block.store(b as u8, Ordering::Relaxed);
    }

    pub fn set_slugs(&self, s: Slugs) {
        self.slugs.store(Arc::new(s));
    }

    pub fn slugs(&self) -> Arc<Slugs> {
        self.slugs.load_full()
    }

    /// Gerätschlüssel (Hash -> Name) austauschen; gilt sofort.
    pub fn set_keys(&self, keys: Vec<(String, String)>) {
        self.keys.store(Arc::new(keys.into_iter().collect()));
    }

    pub fn set_legacy(&self, on: bool) {
        self.legacy_on.store(on, Ordering::Relaxed);
    }

    pub fn legacy_on(&self) -> bool {
        self.legacy_on.load(Ordering::Relaxed)
    }

    /// Prüft den Schlüssel aus der Adresse. `None` = abgelehnt.
    pub fn authorize(&self, key: &str, now: u64) -> Option<Access> {
        if let Some(name) = self.keys.load().get(&hash_key(key)) {
            return Some(Access::Device(name.clone()));
        }
        (self.legacy_on() && self.slug_ok(key, now)).then_some(Access::Legacy)
    }

    pub fn slug_ok(&self, slug: &str, now: u64) -> bool {
        let s = self.slugs.load();
        s.current == slug
            || s.old
                .as_ref()
                .is_some_and(|(o, until)| o == slug && *until > now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_and_rotation() {
        let s = new_slug();
        assert_eq!(s.len(), 8);
        assert!(
            s.bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        );
        assert_ne!(new_slug(), new_slug());
        let l = Live::new(
            BlockResponse::Null,
            7,
            Slugs {
                current: "neu".into(),
                old: Some(("alt".into(), 100)),
            },
        );
        assert_eq!(l.block_response(), BlockResponse::Null);
        assert!(l.slug_ok("neu", 1_000));
        assert!(l.slug_ok("alt", 99));
        assert!(!l.slug_ok("alt", 100));
        assert!(!l.slug_ok("x", 0));
        l.set_keys(vec![(hash_key("meinschluessel"), "laptop".into())]);
        assert_eq!(
            l.authorize("meinschluessel", 0),
            Some(Access::Device("laptop".into()))
        );
        assert_eq!(l.authorize("neu", 0), Some(Access::Legacy));
        l.set_legacy(false);
        assert_eq!(l.authorize("neu", 0), None);
        assert_eq!(l.authorize("falsch", 0), None);
        assert_eq!(new_device_key().len(), 16);
        assert_ne!(new_device_key(), new_device_key());
        l.set_block(BlockResponse::Refused);
        assert_eq!(l.block_response().as_str(), "refused");
        assert_eq!(
            BlockResponse::parse("nxdomain"),
            Some(BlockResponse::NxDomain)
        );
    }

    #[test]
    fn altschluessel_etikett_trifft_kein_geraet() {
        assert_eq!(legacy_label(None), None);
        assert_eq!(
            legacy_label(Some("Kind-Handy".into())).as_deref(),
            Some("~kind-handy")
        );
        assert!(
            !crate::ident::valid_label("~kind-handy", 32),
            "kein gültiger Gerätename"
        );
    }

    #[test]
    fn geraet_neu_anmelden_und_entziehen() {
        let live = Live::new(BlockResponse::NxDomain, 7, Slugs::default());
        live.set_legacy(false);
        let alt = new_device_key();
        let neu = new_device_key();
        let zugang = Some(Access::Device("radio".into()));
        live.set_keys(vec![(hash_key(&alt), "radio".into())]);
        assert_eq!(live.authorize(&alt, 1), zugang);
        assert_eq!(live.authorize(&hash_key(&alt), 1), None);

        live.set_keys(vec![(hash_key(&neu), "radio".into())]);
        assert_eq!(live.authorize(&alt, 2), None);
        assert_eq!(live.authorize(&neu, 2), zugang);
        live.set_keys(vec![]);
        assert_eq!(live.authorize(&neu, 3), None);
    }
}
