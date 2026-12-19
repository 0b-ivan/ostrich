//! Filter: Allow vor Deny vor Listen. Suffix-Match über Domain-Labels.
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

/// Menge von Domains, gespeichert als sortierte 64-Bit-Hashes: 8 Byte je Eintrag statt etwa 80 Byte
/// bei einer HashSet<String>. Das ist der Speicherbedarf der Blocklisten (eine Million Einträge = 8 MB).
/// Eine Verwechslung zweier Domains braucht eine Hash-Kollision (bei einer Million Einträgen etwa 1 zu 10^13).
/// Nach dem Einfügen einmal `finish()` aufrufen (sortiert und entfernt Doppelte).
#[derive(Debug, Default)]
pub struct DomainSet {
    v: Vec<u64>,
    sorted: bool,
}

fn h(s: &str) -> u64 {
    let mut x = DefaultHasher::new();
    s.hash(&mut x);
    x.finish()
}

impl DomainSet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn insert(&mut self, d: &str) {
        self.v
            .push(h(&d.trim_end_matches('.').to_ascii_lowercase()));
        self.sorted = false;
    }
    /// Sortiert und entfernt Doppelte. Gibt den Speicher über der Länge zurück.
    pub fn finish(&mut self) {
        self.v.sort_unstable();
        self.v.dedup();
        self.v.shrink_to_fit();
        self.sorted = true;
    }
    pub fn len(&self) -> usize {
        self.v.len()
    }
    pub fn is_empty(&self) -> bool {
        self.v.is_empty()
    }
    fn has(&self, s: &str) -> bool {
        let k = h(s);
        if self.sorted {
            self.v.binary_search(&k).is_ok()
        } else {
            self.v.contains(&k)
        }
    }
    /// Trifft `name` selbst oder einen Elterneintrag (a.b.c -> a.b.c, b.c, c).
    pub fn matches(&self, name: &str) -> bool {
        let mut s = name;
        loop {
            if self.has(s) {
                return true;
            }
            match s.find('.') {
                Some(i) => s = &s[i + 1..],
                None => return false,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Denied,
    Listed,
    Pass,
}

#[derive(Debug, Default)]
pub struct Filter {
    pub allow: DomainSet,
    pub deny: DomainSet,
    /// Geteilt: Regeländerungen bauen nur allow/deny neu, die große Listenmenge bleibt dieselbe.
    pub list: Arc<DomainSet>,
}

impl Filter {
    pub fn check(&self, qname: &str) -> Verdict {
        let q = qname.trim_end_matches('.').to_ascii_lowercase();
        if self.allow.matches(&q) {
            Verdict::Allowed
        } else if self.deny.matches(&q) {
            Verdict::Denied
        } else if self.list.matches(&q) {
            Verdict::Listed
        } else {
            Verdict::Pass
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn order_and_suffix() {
        let mut f = Filter::default();
        let mut l = DomainSet::new();
        l.insert("ads.example.com");
        l.finish();
        f.list = Arc::new(l);
        f.deny.insert("evil.org");
        f.allow.insert("ok.ads.example.com");
        assert_eq!(f.check("x.ads.example.com."), Verdict::Listed);
        assert_eq!(f.check("ok.ads.example.com"), Verdict::Allowed);
        assert_eq!(f.check("EVIL.org"), Verdict::Denied);
        assert_eq!(f.check("example.com"), Verdict::Pass);
        assert_eq!(f.check("notads.example.com"), Verdict::Pass);
    }
}

#[cfg(test)]
mod set_tests {
    use super::*;

    #[test]
    fn grosse_menge_sortiert_und_dedupliziert() {
        let mut s = DomainSet::new();
        for i in 0..200_000 {
            s.insert(&format!("d{i}.example.com"));
        }
        s.insert("d5.example.com");
        s.finish();
        assert_eq!(s.len(), 200_000);
        assert!(s.matches("www.d199999.example.com"));
        assert!(!s.matches("d200000.example.com"));
    }
}
