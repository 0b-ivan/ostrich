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
        if self.is_empty() {
            return false;
        }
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

/// Zeitfenster zur Prüfung: Tage (Bit 0 = Montag), Beginn und Ende in Minuten.
#[derive(Debug, Clone, Copy)]
pub struct Window {
    pub days: u8,
    pub from: u16,
    pub to: u16,
}

impl Window {
    /// Liegt die Ortszeit (Sekunden seit 1970, bereits in die Zeitzone verschoben) im Fenster?
    pub fn contains(&self, local: u64) -> bool {
        let minute = ((local % 86400) / 60) as u16;
        let day = ((local / 86400 + 3) % 7) as u8; // 1.1.1970 war ein Donnerstag
        let on = |d: u8| self.days & (1 << d) != 0;
        if self.from <= self.to {
            on(day) && minute >= self.from && minute < self.to
        } else {
            // über Mitternacht: der Abend zählt zum Starttag, der Morgen zum Tag danach
            (on(day) && minute >= self.from) || (on((day + 6) % 7) && minute < self.to)
        }
    }
}

/// Eine Domainmenge, die nur zu bestimmten Zeiten sperrt: im Fenster (`invert` = false) oder außerhalb (`invert` = true).
#[derive(Debug)]
pub struct Timed {
    pub set: Arc<DomainSet>,
    /// Anzeigename der Quelle (Liste, Kategorie, Dienst) für den Log.
    pub label: Arc<str>,
    /// Wofür die Menge gedacht ist (für die Schätzung eingesparter Daten).
    pub kind: Kind,
    pub window: Option<Window>,
    pub invert: bool,
}

impl Timed {
    fn active(&self, local: u64) -> bool {
        match self.window {
            None => true,
            Some(w) => w.contains(local) != self.invert,
        }
    }
}

/// Art einer Blockmenge. Nur `Werbung` fließt in die Schätzung eingesparter Daten ein.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    /// Werbe- und Tracker-Listen (eigene Listen und die Kategorie „Werbung und Tracker“).
    #[default]
    Werbung,
    /// Alles andere (Dienste, Erwachsenes, Sicherheit ...).
    Sonstige,
}

#[derive(Debug, Default)]
pub struct Filter {
    /// Kategorien und Dienste mit Sperrzeiten (ohne Zeitplan: immer aktiv).
    pub timed: Vec<Timed>,
    /// Ausnahmen aus Kategorien (z. B. gute Seiten unter gesperrten Endungen). Wirken wie eigene Allow-Regeln.
    pub allow_lists: Vec<Arc<DomainSet>>,
    pub allow: DomainSet,
    pub deny: DomainSet,
}

impl Filter {
    /// Eine Blockliste, die immer gilt. Die Menge selbst wird mit anderen Profilen geteilt.
    pub fn add_list(&mut self, set: DomainSet) {
        self.add_shared(Arc::new(set), "");
    }

    pub fn add_shared(&mut self, set: Arc<DomainSet>, label: &str) {
        self.timed.push(Timed {
            set,
            label: label.into(),
            kind: Kind::Werbung,
            window: None,
            invert: false,
        });
    }

    /// Summe der Einträge aller Blocklisten und Kategorien (ohne Dienste und Regeln).
    pub fn entries(&self) -> usize {
        self.timed.iter().map(|t| t.set.len()).sum()
    }

    /// Art der Menge, die diesen Namen gerade blockt (nur nach `Verdict::Listed` sinnvoll).
    pub fn block_kind(&self, qname: &str) -> Kind {
        let q = qname.trim_end_matches('.').to_ascii_lowercase();
        let local = crate::tz::local(crate::querylog::now_secs());
        let mut found = Kind::Sonstige;
        for t in self
            .timed
            .iter()
            .filter(|t| t.active(local) && t.set.matches(&q))
        {
            if t.kind == Kind::Werbung {
                return Kind::Werbung;
            }
            found = t.kind;
        }
        found
    }

    /// Name der Quelle, die diesen Namen gerade blockt (nur nach `Verdict::Listed` sinnvoll).
    pub fn block_label(&self, qname: &str) -> Option<Arc<str>> {
        let q = qname.trim_end_matches('.').to_ascii_lowercase();
        let local = crate::tz::local(crate::querylog::now_secs());
        self.timed
            .iter()
            .find(|t| t.active(local) && t.set.matches(&q))
            .map(|t| t.label.clone())
            .filter(|l| !l.is_empty())
    }

    /// Hat das Profil zu diesem Namen schon eine Entscheidung, gleich welche und zu welcher Zeit? Zählt: Allow- und
    /// Deny-Regeln, Ausnahmelisten und jede Blockmenge, auch eine, die ein Zeitplan gerade nicht sperrt.
    pub fn handles(&self, qname: &str) -> bool {
        let q = qname.trim_end_matches('.').to_ascii_lowercase();
        self.allow.matches(&q)
            || self.allow_lists.iter().any(|a| a.matches(&q))
            || self.deny.matches(&q)
            || self.timed.iter().any(|t| t.set.matches(&q))
    }

    pub fn check(&self, qname: &str) -> Verdict {
        self.check_at(qname, crate::tz::local(crate::querylog::now_secs()))
    }

    /// Wie `check`, mit der Ortszeit als Eingabe (testbar).
    pub fn check_at(&self, qname: &str, local: u64) -> Verdict {
        let q = qname.trim_end_matches('.');
        let lower;
        let q = if q.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = q.to_ascii_lowercase();
            &lower
        } else {
            q
        };
        if self.allow.matches(q) || self.allow_lists.iter().any(|a| a.matches(q)) {
            Verdict::Allowed
        } else if self.deny.matches(q) {
            Verdict::Denied
        } else if self
            .timed
            .iter()
            .any(|t| t.active(local) && t.set.matches(q))
        {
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
        f.add_list(l);
        f.deny.insert("evil.org");
        f.allow.insert("ok.ads.example.com");
        assert_eq!(f.check("x.ads.example.com."), Verdict::Listed);
        assert_eq!(f.check("ok.ads.example.com"), Verdict::Allowed);
        assert_eq!(f.check("EVIL.org"), Verdict::Denied);
        assert_eq!(f.check("example.com"), Verdict::Pass);
        assert_eq!(f.check("notads.example.com"), Verdict::Pass);
    }

    #[test]
    fn entschieden_ist_alles_mit_regel_liste_oder_zeitplan() {
        let mut f = Filter::default();
        let mut l = DomainSet::new();
        l.insert("ads.example.com");
        l.finish();
        f.timed.push(Timed {
            set: Arc::new(l),
            label: "Zeitplan".into(),
            kind: Kind::Werbung,
            window: Some(Window {
                days: 0,
                from: 0,
                to: 1,
            }), // sperrt nie
            invert: false,
        });
        f.deny.insert("evil.org");
        f.allow.insert("ok.example.net");
        assert_eq!(f.check("x.ads.example.com"), Verdict::Pass);
        assert!(
            f.handles("x.ads.example.com"),
            "Zeitplan sperrt gerade nicht, ist aber entschieden"
        );
        assert!(f.handles("EVIL.org") && f.handles("a.ok.example.net"));
        assert!(!f.handles("example.com"));
    }

    #[test]
    fn quelle_des_blocks() {
        let mut f = Filter::default();
        let mut l = DomainSet::new();
        l.insert("ads.example.com");
        l.finish();
        f.add_shared(Arc::new(l), "OISD");
        assert_eq!(f.block_label("x.ads.example.com").as_deref(), Some("OISD"));
        assert_eq!(f.block_label("example.com"), None);
    }
}

#[cfg(test)]
mod window_tests {
    use super::*;

    // 5.1.2026 (Montag) 00:00 UTC
    const MON: u64 = 1_767_571_200;

    #[test]
    fn fenster() {
        let w = Window {
            days: 0b0011111,
            from: 18 * 60,
            to: 20 * 60,
        }; // Mo–Fr 18–20
        assert!(w.contains(MON + 18 * 3600));
        assert!(w.contains(MON + 19 * 3600 + 59 * 60));
        assert!(!w.contains(MON + 20 * 3600));
        assert!(!w.contains(MON + 5 * 86400 + 19 * 3600)); // Samstag
    }

    #[test]
    fn ueber_mitternacht() {
        let w = Window {
            days: 0b0000001,
            from: 22 * 60,
            to: 6 * 60,
        }; // Montagabend bis Dienstagmorgen
        assert!(w.contains(MON + 23 * 3600));
        assert!(w.contains(MON + 86400 + 5 * 3600));
        assert!(!w.contains(MON + 86400 + 7 * 3600));
        assert!(!w.contains(MON + 5 * 3600)); // Montagmorgen gehört zum Sonntag
    }

    #[test]
    fn sperre_nur_im_fenster_und_ausser() {
        let mut set = DomainSet::new();
        set.insert("tiktok.com");
        set.finish();
        let set = Arc::new(set);
        let w = Window {
            days: 0b1111111,
            from: 18 * 60,
            to: 20 * 60,
        };
        let mut f = Filter::default();
        f.timed.push(Timed {
            label: "dienst".into(),
            set: set.clone(),
            kind: Kind::Sonstige,
            window: Some(w),
            invert: true,
        }); // gesperrt außer 18–20
        assert_eq!(
            f.check_at("www.tiktok.com", MON + 12 * 3600),
            Verdict::Listed
        );
        assert_eq!(f.check_at("www.tiktok.com", MON + 19 * 3600), Verdict::Pass);
        f.timed[0].invert = false; // gesperrt nur 18–20
        assert_eq!(f.check_at("tiktok.com", MON + 12 * 3600), Verdict::Pass);
        assert_eq!(f.check_at("tiktok.com", MON + 19 * 3600), Verdict::Listed);
        f.timed[0].window = None; // immer
        assert_eq!(f.check_at("tiktok.com", MON + 12 * 3600), Verdict::Listed);
    }
}

#[cfg(test)]
mod allow_list_tests {
    use super::*;

    #[test]
    fn ausnahmen_aus_kategorien_gewinnen() {
        let mut l = DomainSet::new();
        l.insert("icu");
        l.finish();
        let mut a = DomainSet::new();
        a.insert("gut.icu");
        a.finish();
        let mut f = Filter {
            allow_lists: vec![Arc::new(a)],
            ..Default::default()
        };
        f.add_list(l);
        assert_eq!(f.check_at("evil.icu", 0), Verdict::Listed);
        assert_eq!(f.check_at("www.gut.icu", 0), Verdict::Allowed);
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
