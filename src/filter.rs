//! Filter: Allow vor Deny vor Listen. Suffix-Match über Domain-Labels.
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug, Default)]
pub struct DomainSet(HashSet<String>);

impl DomainSet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn insert(&mut self, d: &str) {
        self.0.insert(d.trim_end_matches('.').to_ascii_lowercase());
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Trifft `name` selbst oder einen Elterneintrag (a.b.c -> a.b.c, b.c, c).
    pub fn matches(&self, name: &str) -> bool {
        let mut s = name;
        loop {
            if self.0.contains(s) {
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
