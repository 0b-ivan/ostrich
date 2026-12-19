//! Kategorien (eine gepflegte Liste je Thema, HaGeZi) und Dienste (von Hand gepflegte Domains).
//! Beides läuft zeitgesteuert durch den Filter; Kategorien laden wie eigene Listen.

pub struct Category {
    pub id: &'static str,
    pub name: &'static str,
    pub desc: &'static str,
    pub url: &'static str,
}

pub const CATEGORIES: [Category; 4] = [
    Category {
        id: "werbung",
        name: "Werbung und Tracker",
        desc: "Werbenetze, Tracker, Telemetrie. HaGeZi „Pro“.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
    },
    Category {
        id: "malware",
        name: "Malware und Phishing",
        desc: "Schadseiten, Phishing, Betrug. HaGeZi „Threat Intelligence“ (mittlere Größe).",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
    },
    Category {
        id: "adult",
        name: "Erwachseneninhalte",
        desc: "Pornografie und Verwandtes. HaGeZi „NSFW“.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
    },
    Category {
        id: "gluecksspiel",
        name: "Glücksspiel",
        desc: "Wettanbieter, Online-Casinos. HaGeZi „Gambling“ (mittlere Größe).",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.medium-onlydomains.txt",
    },
];

pub fn find(id: &str) -> Option<&'static Category> {
    CATEGORIES.iter().find(|c| c.id == id)
}

/// Name, unter dem die Kategorie im Listenstatus steht.
pub fn list_name(c: &Category) -> String {
    format!("Kategorie: {}", c.name)
}

/// Die Quellen der aktiven Kategorien als Listen (für den Ladeweg).
pub fn as_lists(enabled: &[String]) -> Vec<crate::state::ListSrc> {
    CATEGORIES
        .iter()
        .filter(|c| enabled.iter().any(|e| e == c.id))
        .map(|c| crate::state::ListSrc {
            name: list_name(c),
            url: c.url.to_string(),
            enabled: true,
        })
        .collect()
}

/// Ein Dienst: Name und seine Domains (mit Subdomains). Von Hand gepflegt, nicht vollständig: Dienste ändern ihre Adressen.
pub struct Service {
    pub id: &'static str,
    pub name: &'static str,
    pub group: &'static str,
    pub domains: &'static [&'static str],
}

pub const SERVICES: [Service; 18] = [
    Service {
        id: "tiktok",
        name: "TikTok",
        group: "Soziale Netzwerke",
        domains: &[
            "tiktok.com",
            "tiktokv.com",
            "tiktokcdn.com",
            "tiktokcdn-us.com",
            "musical.ly",
            "muscdn.com",
            "byteoversea.com",
            "ibytedtos.com",
            "ibyteimg.com",
        ],
    },
    Service {
        id: "instagram",
        name: "Instagram",
        group: "Soziale Netzwerke",
        domains: &["instagram.com", "cdninstagram.com"],
    },
    Service {
        id: "facebook",
        name: "Facebook",
        group: "Soziale Netzwerke",
        domains: &[
            "facebook.com",
            "fb.com",
            "fbcdn.net",
            "facebook.net",
            "fbsbx.com",
            "messenger.com",
        ],
    },
    Service {
        id: "snapchat",
        name: "Snapchat",
        group: "Soziale Netzwerke",
        domains: &["snapchat.com", "sc-cdn.net", "snap.com", "snapkit.com"],
    },
    Service {
        id: "x",
        name: "X (Twitter)",
        group: "Soziale Netzwerke",
        domains: &[
            "twitter.com",
            "x.com",
            "twimg.com",
            "t.co",
            "ads-twitter.com",
        ],
    },
    Service {
        id: "reddit",
        name: "Reddit",
        group: "Soziale Netzwerke",
        domains: &[
            "reddit.com",
            "redd.it",
            "redditmedia.com",
            "redditstatic.com",
        ],
    },
    Service {
        id: "pinterest",
        name: "Pinterest",
        group: "Soziale Netzwerke",
        domains: &["pinterest.com", "pinimg.com"],
    },
    Service {
        id: "linkedin",
        name: "LinkedIn",
        group: "Soziale Netzwerke",
        domains: &["linkedin.com", "licdn.com"],
    },
    Service {
        id: "bluesky",
        name: "Bluesky",
        group: "Soziale Netzwerke",
        domains: &["bsky.app", "bsky.social"],
    },
    Service {
        id: "youtube",
        name: "YouTube",
        group: "Streaming",
        domains: &[
            "youtube.com",
            "youtu.be",
            "ytimg.com",
            "googlevideo.com",
            "youtube-nocookie.com",
            "youtubei.googleapis.com",
        ],
    },
    Service {
        id: "netflix",
        name: "Netflix",
        group: "Streaming",
        domains: &[
            "netflix.com",
            "nflxvideo.net",
            "nflximg.net",
            "nflxext.com",
            "nflxso.net",
        ],
    },
    Service {
        id: "disney",
        name: "Disney+",
        group: "Streaming",
        domains: &[
            "disneyplus.com",
            "disney-plus.net",
            "bamgrid.com",
            "dssott.com",
        ],
    },
    Service {
        id: "twitch",
        name: "Twitch",
        group: "Streaming",
        domains: &["twitch.tv", "ttvnw.net", "twitchcdn.net", "jtvnw.net"],
    },
    Service {
        id: "spotify",
        name: "Spotify",
        group: "Streaming",
        domains: &["spotify.com", "scdn.co", "spotifycdn.com"],
    },
    Service {
        id: "whatsapp",
        name: "WhatsApp",
        group: "Chat und Spiele",
        domains: &["whatsapp.com", "whatsapp.net", "wa.me"],
    },
    Service {
        id: "discord",
        name: "Discord",
        group: "Chat und Spiele",
        domains: &[
            "discord.com",
            "discordapp.com",
            "discord.gg",
            "discordapp.net",
            "discord.media",
        ],
    },
    Service {
        id: "telegram",
        name: "Telegram",
        group: "Chat und Spiele",
        domains: &["telegram.org", "t.me", "telegram.me", "tdesktop.com"],
    },
    Service {
        id: "roblox",
        name: "Roblox",
        group: "Chat und Spiele",
        domains: &["roblox.com", "rbxcdn.com"],
    },
];

pub fn service(id: &str) -> Option<&'static Service> {
    SERVICES.iter().find(|s| s.id == id)
}

/// Domains eines Dienstes als Menge.
pub fn service_set(s: &Service) -> crate::filter::DomainSet {
    let mut set = crate::filter::DomainSet::new();
    for d in s.domains {
        set.insert(d);
    }
    set.finish();
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kategorien_als_listen() {
        let l = as_lists(&["adult".into(), "werbung".into(), "x".into()]);
        assert_eq!(l.len(), 2);
        assert!(l.iter().all(|x| x.name.starts_with("Kategorie: ")));
    }

    #[test]
    fn dienste() {
        let s = service_set(service("tiktok").unwrap());
        assert!(s.matches("v16.tiktokcdn.com"));
        assert!(!s.matches("example.org"));
        let mut ids: Vec<_> = SERVICES.iter().map(|s| s.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), SERVICES.len());
    }
}
