//! Kategorien (eine gepflegte Liste je Thema, HaGeZi) und Dienste (von Hand gepflegte Domains).
//! Beides läuft zeitgesteuert durch den Filter; Kategorien laden wie eigene Listen.

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// Seite „Listen“.
    Inhalt,
    /// Seite „Sicherheit“.
    Sicherheit,
}

pub struct Category {
    pub id: &'static str,
    pub name: &'static str,
    pub desc: &'static str,
    pub url: &'static str,
    /// Ausnahmen zur Liste (gleiches Format): Namen, die trotz Treffer durchgelassen werden.
    pub allow_url: Option<&'static str>,
    pub group: Group,
}

pub const CATEGORIES: [Category; 9] = [
    Category {
        id: "werbung",
        name: "Werbung und Tracker",
        desc: "Werbenetze, Tracker, Telemetrie. HaGeZi „Pro“.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
        allow_url: None,
        group: Group::Inhalt,
    },
    Category {
        id: "malware",
        name: "Malware und Phishing",
        desc: "Schadseiten, Phishing, Betrug. HaGeZi „Threat Intelligence“ (mittlere Größe).",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
        allow_url: None,
        group: Group::Sicherheit,
    },
    Category {
        id: "adult",
        name: "Erwachseneninhalte",
        desc: "Pornografie und Verwandtes. HaGeZi „NSFW“.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
        allow_url: None,
        group: Group::Inhalt,
    },
    Category {
        id: "gluecksspiel",
        name: "Glücksspiel",
        desc: "Wettanbieter, Online-Casinos. HaGeZi „Gambling“ (mittlere Größe).",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.medium-onlydomains.txt",
        allow_url: None,
        group: Group::Inhalt,
    },
    Category {
        id: "nrd7",
        name: "Neu registrierte Domains",
        desc: "Domains der letzten 7 Tage: oft Wegwerf-Adressen für Phishing und Schadsoftware, aber auch neue legitime Seiten. HaGeZi NRD. Groß: etwa 4 Mio. Einträge, rund 32 MB RAM und 65 MB Download.",
        url: "https://raw.githubusercontent.com/hagezi/nrd/main/domains/nrd7.txt",
        allow_url: None,
        group: Group::Sicherheit,
    },
    Category {
        id: "dyndns",
        name: "Dynamisches DNS",
        desc: "Anbieter für wechselnde Adressen (DynDNS), oft für Phishing missbraucht. Sperrt auch eigene DynDNS-Adressen, falls du welche nutzt. HaGeZi DynDNS.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/dyndns-onlydomains.txt",
        allow_url: None,
        group: Group::Sicherheit,
    },
    Category {
        id: "hoster",
        name: "Schadsoftware-Hoster",
        desc: "Hosting-Anbieter, bei denen immer wieder Schadsoftware aus Nutzer-Uploads liegt. HaGeZi Badware Hoster.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/hoster-onlydomains.txt",
        allow_url: None,
        group: Group::Sicherheit,
    },
    Category {
        id: "tlds",
        name: "Hochrisiko-Domainendungen",
        desc: "Ganze Endungen mit überwiegend Missbrauch (.icu, .cfd, .top und viele mehr), mit Ausnahmeliste für bekannte gute Seiten. HaGeZi Most Abused TLDs. Kann legitime Seiten treffen.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/spam-tlds-onlydomains.txt",
        allow_url: Some(
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/spam-tlds-allow-onlydomains.txt",
        ),
        group: Group::Sicherheit,
    },
    Category {
        id: "crypto",
        name: "Krypto-Mining",
        desc: "Seiten, die im Browser heimlich Kryptowährung schürfen (Cryptojacking). Block List Project „Crypto“.",
        url: "https://raw.githubusercontent.com/blocklistproject/Lists/master/crypto.txt",
        allow_url: None,
        group: Group::Sicherheit,
    },
];

pub fn find(id: &str) -> Option<&'static Category> {
    CATEGORIES.iter().find(|c| c.id == id)
}

/// Kategorien einer Gruppe.
pub fn categories(g: Group) -> impl Iterator<Item = &'static Category> {
    CATEGORIES.iter().filter(move |c| c.group == g)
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

pub const SERVICES: [Service; 20] = [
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
    Service {
        id: "tunnel",
        name: "Tunnel-Dienste (ngrok und Co.)",
        group: "Sicherheit",
        domains: &[
            "ngrok.io",
            "ngrok.com",
            "ngrok-free.app",
            "ngrok.app",
            "ngrok.dev",
            "trycloudflare.com",
            "serveo.net",
            "localtunnel.me",
            "loca.lt",
            "localhost.run",
            "lhr.life",
            "pagekite.me",
            "tunnelto.dev",
            "playit.gg",
            "zrok.io",
            "pinggy.io",
            "pinggy.link",
            "telebit.cloud",
            "bore.pub",
        ],
    },
    Service {
        id: "ipfs",
        name: "IPFS-Gateways",
        group: "Sicherheit",
        domains: &[
            "ipfs.io",
            "dweb.link",
            "cloudflare-ipfs.com",
            "gateway.pinata.cloud",
            "w3s.link",
            "nftstorage.link",
            "4everland.io",
            "ipfs.4everland.io",
            "gateway.ipfs.io",
            "ipfs.eth.limo",
            "fleek.cool",
            "ipfs.filebase.io",
        ],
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
    fn kategorien_eindeutig_und_gruppiert() {
        let mut ids: Vec<_> = CATEGORIES.iter().map(|c| c.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), CATEGORIES.len());
        assert!(categories(Group::Sicherheit).any(|c| c.id == "malware"));
        assert!(categories(Group::Inhalt).all(|c| c.id != "malware"));
        assert!(CATEGORIES.iter().all(|c| c.url.starts_with("https://")));
        assert!(find("tlds").unwrap().allow_url.is_some());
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
