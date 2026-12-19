//! Sichere Suche per DNS: Die Adresse der Suchmaschine wird auf deren Filter-Adresse umgeschrieben
//! (CNAME), die dafür die Ergebnisse säubert. Gilt für alle Geräte, ohne dass man es am Gerät abschalten kann,
//! solange das Gerät über Ostrich auflöst (Browser mit eigenem DoH umgehen es).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SafeSearch {
    pub google: bool,
    pub bing: bool,
    pub duckduckgo: bool,
    /// 0 = aus, 1 = moderat, 2 = streng.
    pub youtube: u8,
}

/// Ist `s` ein Google-Länderendung wie `de`, `com`, `co.uk`?
fn google_tld(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    (1..=2).contains(&parts.len())
        && parts
            .iter()
            .all(|p| (2..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_lowercase()))
}

/// Ziel, auf das `name` (klein, ohne Punkt am Ende) umgeschrieben wird, falls eine Einstellung zutrifft.
pub fn target(name: &str, s: &SafeSearch) -> Option<&'static str> {
    if s.google {
        if name == "google.com" || name == "www.google.com" {
            return Some("forcesafesearch.google.com");
        }
        if name.strip_prefix("www.google.").is_some_and(google_tld) {
            return Some("forcesafesearch.google.com");
        }
    }
    if s.bing && matches!(name, "bing.com" | "www.bing.com") {
        return Some("strict.bing.com");
    }
    if s.duckduckgo && matches!(name, "duckduckgo.com" | "www.duckduckgo.com") {
        return Some("safe.duckduckgo.com");
    }
    if s.youtube > 0
        && matches!(
            name,
            "www.youtube.com"
                | "m.youtube.com"
                | "youtube.com"
                | "youtubei.googleapis.com"
                | "youtube.googleapis.com"
                | "www.youtube-nocookie.com"
        )
    {
        return Some(if s.youtube >= 2 {
            "restrict.youtube.com"
        } else {
            "restrictmoderate.youtube.com"
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> SafeSearch {
        SafeSearch {
            google: true,
            bing: true,
            duckduckgo: true,
            youtube: 1,
        }
    }

    #[test]
    fn ziele() {
        let s = all();
        assert_eq!(
            target("www.google.de", &s),
            Some("forcesafesearch.google.com")
        );
        assert_eq!(
            target("www.google.co.uk", &s),
            Some("forcesafesearch.google.com")
        );
        assert_eq!(
            target("www.google.com", &s),
            Some("forcesafesearch.google.com")
        );
        assert_eq!(target("www.google.evil.example.com", &s), None);
        assert_eq!(target("mail.google.com", &s), None);
        assert_eq!(target("www.bing.com", &s), Some("strict.bing.com"));
        assert_eq!(target("duckduckgo.com", &s), Some("safe.duckduckgo.com"));
        assert_eq!(
            target("www.youtube.com", &s),
            Some("restrictmoderate.youtube.com")
        );
        let strict = SafeSearch { youtube: 2, ..s };
        assert_eq!(
            target("m.youtube.com", &strict),
            Some("restrict.youtube.com")
        );
        assert_eq!(target("example.org", &s), None);
        assert_eq!(target("www.google.com", &SafeSearch::default()), None);
    }
}
