//! Zur Laufzeit änderbare Einstellungen, die der Resolver ohne Sperre liest.
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;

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

pub struct Live {
    block: AtomicU8,
    retention_days: AtomicU64,
    slugs: ArcSwap<Slugs>,
}

impl Live {
    pub fn new(block: BlockResponse, retention_days: u64, slugs: Slugs) -> Arc<Self> {
        Arc::new(Self {
            block: AtomicU8::new(block as u8),
            retention_days: AtomicU64::new(retention_days),
            slugs: ArcSwap::from_pointee(slugs),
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
        assert!(s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)));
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
        l.set_block(BlockResponse::Refused);
        assert_eq!(l.block_response().as_str(), "refused");
        assert_eq!(
            BlockResponse::parse("nxdomain"),
            Some(BlockResponse::NxDomain)
        );
    }
}
