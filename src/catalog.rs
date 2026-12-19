//! Kategorien: ein Schalter je Thema, dahinter eine gepflegte Liste (HaGeZi) oder eine eingebaute Menge.
//! Die Kategorien laufen durch denselben Ladeweg wie eigene Listen und teilen sich die Domainmenge.

/// Quelle einer Kategorie: Download-Adresse oder eingebauter Text.
pub enum Source {
    Url(&'static str),
    Builtin(&'static str),
}

pub struct Category {
    pub id: &'static str,
    pub name: &'static str,
    pub desc: &'static str,
    pub source: Source,
}

pub const CATEGORIES: [Category; 5] = [
    Category {
        id: "werbung",
        name: "Werbung und Tracker",
        desc: "Werbenetze, Tracker, Telemetrie. HaGeZi „Pro“.",
        source: Source::Url("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"),
    },
    Category {
        id: "malware",
        name: "Malware und Phishing",
        desc: "Schadseiten, Phishing, Betrug. HaGeZi „Threat Intelligence“ (mittlere Größe).",
        source: Source::Url("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt"),
    },
    Category {
        id: "adult",
        name: "Erwachseneninhalte",
        desc: "Pornografie und Verwandtes. HaGeZi „NSFW“.",
        source: Source::Url("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt"),
    },
    Category {
        id: "gluecksspiel",
        name: "Glücksspiel",
        desc: "Wettanbieter, Online-Casinos. HaGeZi „Gambling“ (mittlere Größe).",
        source: Source::Url("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.medium-onlydomains.txt"),
    },
    Category {
        id: "social",
        name: "Soziale Netzwerke",
        desc: "Facebook, Instagram, TikTok, X, Snapchat, Reddit u. a. Eingebaute Liste von Hand, nicht von HaGeZi.",
        source: Source::Builtin(include_str!("catalog/social.txt")),
    },
];

pub fn find(id: &str) -> Option<&'static Category> {
    CATEGORIES.iter().find(|c| c.id == id)
}

/// Name, unter dem die Kategorie im Listenstatus steht.
pub fn list_name(c: &Category) -> String {
    format!("Kategorie: {}", c.name)
}

/// Marke in `ListSrc::url` für eingebaute Mengen.
pub const BUILTIN_PREFIX: &str = "builtin:";

/// Die Quellen der aktiven Kategorien als Listen (für den Ladeweg).
pub fn as_lists(enabled: &[String]) -> Vec<crate::state::ListSrc> {
    CATEGORIES
        .iter()
        .filter(|c| enabled.iter().any(|e| e == c.id))
        .map(|c| crate::state::ListSrc {
            name: list_name(c),
            url: match c.source {
                Source::Url(u) => u.to_string(),
                Source::Builtin(_) => format!("{BUILTIN_PREFIX}{}", c.id),
            },
            enabled: true,
        })
        .collect()
}

/// Text einer eingebauten Menge.
pub fn builtin_text(id: &str) -> Option<&'static str> {
    match find(id)?.source {
        Source::Builtin(t) => Some(t),
        Source::Url(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kategorien_als_listen() {
        let l = as_lists(&["social".into(), "werbung".into(), "x".into()]);
        assert_eq!(l.len(), 2);
        assert!(l.iter().any(|x| x.url == "builtin:social"));
        assert!(l.iter().all(|x| x.name.starts_with("Kategorie: ")));
        assert!(builtin_text("social").unwrap().contains("tiktok.com"));
        assert!(builtin_text("werbung").is_none());
    }

    #[test]
    fn eingebaute_menge_wird_gelesen() {
        let mut s = crate::filter::DomainSet::new();
        crate::lists::parse_into(builtin_text("social").unwrap(), &mut s);
        s.finish();
        assert!(s.matches("www.instagram.com"));
        assert!(!s.matches("example.org"));
    }
}
