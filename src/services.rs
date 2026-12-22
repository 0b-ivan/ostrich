//! Dienste-Datenbank: ordnet einem Hostnamen Dienst, Firma und Zweck zu. Nur zur Anzeige im Log, sie sperrt nichts.
//!
//! Drei Schichten, die erste mit Treffer gewinnt:
//! 1. eigene Beschriftungen (`services/labels.tsv`, im Binary eingebaut),
//! 2. Firmendaten aus AdGuards companiesdb (CC BY-SA 4.0, wird zur Laufzeit geladen und bleibt eine eigene Datei),
//! 3. optionale KI-Einordnung (`ai.rs`), immer als solche gekennzeichnet.
//!
//! Gesucht wird nach Suffix: `bag.itunes.apple.com` trifft zuerst `bag.itunes.apple.com`, dann `itunes.apple.com`.

use crate::i18n::{Lang, lang, tx};
use arc_swap::ArcSwap;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

const LABELS: &str = include_str!("services/labels.tsv");

/// Quelle der companiesdb. Die Dateien liegen als eigene Daten unter `data/services/`, nie im Repository.
pub const ADGUARD_BASE: &str =
    "https://raw.githubusercontent.com/AdguardTeam/companiesdb/main/dist";
/// Lizenz und Herkunft, für die Anzeige in den Einstellungen.
pub const ADGUARD_HOME: &str = "https://github.com/AdguardTeam/companiesdb";
/// So alt darf die geladene Datei werden, bevor Ostrich neu lädt.
const MAX_AGE_SECS: u64 = 7 * 86400;
const MAX_FILE: usize = 16 << 20;

/// Woher eine Einordnung stammt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Src {
    Own,
    AdGuard,
    Ai,
}

/// Treffer für die Block-Empfehlungen: Domain (gilt als Regel samt Subdomains), Firma, Zweck und Kategorie-Nummer
/// der companiesdb.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHit {
    pub domain: String,
    pub company: String,
    pub purpose: String,
    pub category: u8,
}

/// Was beim Blocken einer Domain dieser Kategorie meist passiert. Feste Texte, keine KI.
pub fn block_effect(category: u8) -> &'static str {
    match category {
        3 | 4 => tx(
            "Blocken entfernt Werbung. Seiten laden meist schneller, selten fehlt ein Bild oder ein Video.",
        ),
        6 => tx(
            "Blocken stoppt die Messung durch den Seitenbetreiber. Die Seiten funktionieren fast immer normal weiter.",
        ),
        15 => tx(
            "Blocken stoppt Nutzungs- und Absturzberichte. Apps laufen in der Regel weiter, der Hersteller erfährt weniger.",
        ),
        101 => tx(
            "Blocken stoppt die Auswertung in Apps. Die App läuft in der Regel weiter, manche melden einen Fehler oder laden langsamer.",
        ),
        _ => "",
    }
}

/// Ergebnis einer Suche. Leere Felder sind unbekannt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub service: String,
    pub company: String,
    pub purpose: String,
    pub src: Src,
}

impl Info {
    /// „Dienst · Firma · Zweck“ ohne leere oder doppelte Teile (nicht escaped).
    pub fn text(&self) -> String {
        let mut parts: Vec<&str> = vec![];
        for p in [&self.service, &self.company, &self.purpose] {
            if !p.is_empty() && !parts.iter().any(|q| q.eq_ignore_ascii_case(p)) {
                parts.push(p);
            }
        }
        parts.join(" · ")
    }
}

struct Label {
    service: &'static str,
    company: &'static str,
    purpose_de: &'static str,
    purpose_en: &'static str,
}

struct Tracker {
    company: u32,
    category: u8,
    /// Die Firma betreibt auch Dienste, die man direkt nutzt (Video, Kundenkontakt, Soziales, E-Mail, Sonstiges).
    /// Ihre Domains sind oft Hauptseiten (google.com, bing.com, facebook.com) und werden nie zum Blocken vorgeschlagen.
    shared: bool,
}

#[derive(Default)]
struct Catalog {
    companies: Vec<Box<str>>,
    domains: HashMap<Box<str>, Tracker>,
}

#[derive(Deserialize)]
struct TrackersFile {
    trackers: HashMap<String, TrackerRec>,
    #[serde(rename = "trackerDomains")]
    domains: HashMap<String, String>,
}

#[derive(Deserialize)]
struct TrackerRec {
    // Alles ist optional: In den echten Daten fehlen Felder (z. B. `companyId: null`), eine Lücke darf
    // nicht die ganze Datenbank unbrauchbar machen.
    #[serde(rename = "categoryId", default)]
    category: Option<u8>,
    #[serde(rename = "companyId", default)]
    company: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct CompaniesFile {
    companies: HashMap<String, CompanyRec>,
}

#[derive(Deserialize)]
struct CompanyRec {
    name: String,
}

impl Catalog {
    fn parse(trackers: &str, companies: &str) -> Result<Catalog, String> {
        let t: TrackersFile =
            serde_json::from_str(trackers).map_err(|e| format!("trackers: {e}"))?;
        let c: CompaniesFile =
            serde_json::from_str(companies).map_err(|e| format!("companies: {e}"))?;
        let mut out = Catalog::default();
        let mut index: HashMap<&str, u32> = HashMap::new();
        // Firmen mit Diensten, die man direkt nutzt: Audio/Video, Kundenkontakt, Soziale Medien, Sonstiges, E-Mail.
        let mut consumer: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for rec in t.trackers.values() {
            if matches!(rec.category, Some(0 | 2 | 7 | 8 | 13))
                && let Some(c) = rec.company.as_deref().or(rec.name.as_deref())
            {
                consumer.insert(c);
            }
        }
        for (domain, id) in &t.domains {
            let Some(rec) = t.trackers.get(id) else {
                continue;
            };
            let Some(name) = rec
                .company
                .as_deref()
                .map(|id| c.companies.get(id).map_or(id, |c| c.name.as_str()))
                .or(rec.name.as_deref())
                .filter(|n| !n.is_empty())
            else {
                continue;
            };
            let i = *index.entry(name).or_insert_with(|| {
                out.companies.push(name.into());
                (out.companies.len() - 1) as u32
            });
            out.domains.insert(
                domain.to_ascii_lowercase().into(),
                Tracker {
                    company: i,
                    category: rec.category.unwrap_or(11),
                    shared: rec
                        .company
                        .as_deref()
                        .or(rec.name.as_deref())
                        .is_some_and(|c| consumer.contains(c)),
                },
            );
        }
        if out.domains.is_empty() {
            return Err("Datenbank ist leer".into());
        }
        Ok(out)
    }
}

/// Hauptseiten und Dienste, die man direkt aufruft. Die companiesdb führt manche davon als Werbung (google.com,
/// bing.com, yahoo.com, ebay.com), sie dürfen nie zum Blocken vorgeschlagen werden, auch nicht in Länderversionen
/// (google.de, amazon.co.uk). Verglichen wird jedes Label vor der Endung.
const DESTINATIONS: &[&str] = &[
    "google",
    "bing",
    "yahoo",
    "ebay",
    "amazon",
    "facebook",
    "instagram",
    "whatsapp",
    "messenger",
    "meta",
    "twitter",
    "linkedin",
    "microsoft",
    "live",
    "msn",
    "office",
    "outlook",
    "skype",
    "apple",
    "icloud",
    "yandex",
    "vk",
    "mail",
    "baidu",
    "paypal",
    "tiktok",
    "youtube",
    "reddit",
    "pinterest",
    "snapchat",
    "netflix",
    "spotify",
    "wikipedia",
    "github",
    "dropbox",
    "zoom",
    "telegram",
    "discord",
    "twitch",
    "aol",
    "duckduckgo",
    "ecosia",
    "qwant",
    "ya",
];

fn is_destination(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    labels[..labels.len().saturating_sub(1)]
        .iter()
        .any(|l| DESTINATIONS.contains(l))
}

/// Zweck zu einer Kategorie der companiesdb. Leer für „Sonstiges“ und „Unbekannt“.
fn category_purpose(id: u8) -> &'static str {
    match id {
        0 => tx("Audio und Video"),
        1 => tx("Kommentare"),
        2 => tx("Kundenkontakt"),
        3 | 4 => tx("Werbung"),
        5 => tx("Technisch notwendig"),
        6 => tx("Webanalyse"),
        7 => tx("Soziale Medien"),
        9 => tx("Auslieferungsnetz (CDN)"),
        10 => tx("Hosting"),
        12 => tx("Erweiterungen"),
        13 => tx("E-Mail"),
        14 => tx("Cookie-Einwilligung"),
        15 => tx("Telemetrie"),
        101 => tx("App-Analyse"),
        _ => "",
    }
}

/// Registrierbare Domain (eTLD+1) als Näherung: die letzten zwei Labels, bei `co.uk`, `com.au` und ähnlichen drei.
/// Eine vollständige Public-Suffix-Liste wäre genauer, hier reicht die Näherung, weil das Ergebnis nur zum
/// Gruppieren und für die KI-Abfrage dient.
pub fn registrable(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    let n = labels.len();
    let second = labels[n - 2];
    let take = if n >= 3
        && labels[n - 1].len() == 2
        && matches!(
            second,
            "co" | "com" | "org" | "net" | "gov" | "ac" | "edu" | "or" | "ne"
        ) {
        3
    } else {
        2
    };
    Some(labels[n - take..].join("."))
}

/// Eignet sich dieser Name für die KI-Abfrage? Nur öffentlich wirkende Namen, keine lokalen und keine eigene Domain.
pub fn askable(domain: &str, own_host: &str) -> bool {
    const LOCAL: [&str; 11] = [
        "local",
        "lan",
        "internal",
        "home",
        "arpa",
        "localhost",
        "localdomain",
        "corp",
        "intranet",
        "onion",
        "i2p",
    ];
    let Some(tld) = domain.rsplit('.').next() else {
        return false;
    };
    if !domain.contains('.')
        || domain.len() > 80
        || LOCAL.contains(&tld)
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return false;
    }
    if !own_host.is_empty() {
        let own = registrable(own_host).unwrap_or_default();
        if !own.is_empty() && domain == own {
            return false;
        }
    }
    true
}

pub struct Services {
    labels: HashMap<&'static str, Label>,
    catalog: ArcSwap<Catalog>,
    pub ai: crate::ai::Ai,
}

impl Services {
    pub fn new(data_dir: &Path) -> Arc<Services> {
        let mut labels = HashMap::new();
        for line in LABELS
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        {
            let f: Vec<&'static str> = line.split('\t').collect();
            if let [suffix, service, company, de, en] = f[..] {
                labels.insert(
                    suffix,
                    Label {
                        service,
                        company,
                        purpose_de: de,
                        purpose_en: en,
                    },
                );
            }
        }
        Arc::new(Services {
            labels,
            catalog: ArcSwap::from_pointee(Catalog::default()),
            ai: crate::ai::Ai::open(data_dir),
        })
    }

    /// Einträge der geladenen companiesdb (0 = noch nicht geladen).
    pub fn catalog_len(&self) -> usize {
        self.catalog.load().domains.len()
    }

    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    /// Dienst, Firma und Zweck zu einem Hostnamen, oder `None`.
    pub fn lookup(&self, host: &str) -> Option<Info> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let suffixes: Vec<&str> = std::iter::successors(Some(host.as_str()), |h| {
            h.split_once('.')
                .map(|(_, rest)| rest)
                .filter(|r| r.contains('.'))
        })
        .collect();
        for s in &suffixes {
            if let Some(l) = self.labels.get(s) {
                let purpose = if lang() == Lang::En {
                    l.purpose_en
                } else {
                    l.purpose_de
                };
                return Some(Info {
                    service: l.service.into(),
                    company: l.company.into(),
                    purpose: purpose.into(),
                    src: Src::Own,
                });
            }
        }
        let cat = self.catalog.load();
        for s in &suffixes {
            if let Some(t) = cat.domains.get(*s) {
                return Some(Info {
                    service: String::new(),
                    company: cat.companies[t.company as usize].to_string(),
                    purpose: category_purpose(t.category).into(),
                    src: Src::AdGuard,
                });
            }
        }
        // Die KI-Einordnung gilt für die registrierbare Domain und damit für alle ihre Subdomains.
        let reg = registrable(&host)?;
        self.ai.get(&reg, lang() == Lang::En)
    }

    /// Wäre das Blocken dieses Namens sinnvoll? Nur Treffer der companiesdb mit Werbung, Webanalyse, Telemetrie
    /// oder App-Analyse.
    /// Liefert die gefundene Domain (die gilt als Regel samt Subdomains), die Firma und den Zweck.
    pub fn block_candidate(&self, host: &str) -> Option<BlockHit> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let suffixes: Vec<&str> = std::iter::successors(Some(host.as_str()), |h| {
            h.split_once('.')
                .map(|(_, rest)| rest)
                .filter(|r| r.contains('.'))
        })
        .collect();
        let cat = self.catalog.load();
        suffixes.iter().find_map(|s| {
            let t = cat.domains.get(*s)?;
            (matches!(t.category, 3 | 4 | 6 | 15 | 101) && !t.shared && !is_destination(s)).then(
                || BlockHit {
                    domain: (*s).to_string(),
                    company: cat.companies[t.company as usize].to_string(),
                    purpose: category_purpose(t.category).to_string(),
                    category: t.category,
                },
            )
        })
    }

    /// Hat die Datenbank (ohne KI) etwas zu diesem Namen? Wird für die Auswahl der KI-Kandidaten gebraucht.
    pub fn known(&self, host: &str) -> bool {
        self.lookup(host).is_some()
    }

    /// Zeile für das Log: Text, Quelle. Nicht escaped.
    pub fn describe(&self, host: &str) -> Option<(String, Src)> {
        let i = self.lookup(host)?;
        let t = i.text();
        (!t.is_empty()).then_some((t, i.src))
    }

    /// Companiesdb laden: vorhandene Dateien sofort, danach bei Bedarf neu herunterladen (höchstens alle 7 Tage).
    /// Läuft im Hintergrund und wiederholt sich täglich.
    pub async fn run_catalog(
        self: Arc<Self>,
        dir: std::path::PathBuf,
        base: String,
        client: crate::upstream::HttpsClient,
    ) {
        let dir = dir.join("services");
        let _ = std::fs::create_dir_all(&dir);
        let (tf, cf) = (
            dir.join("adguard-trackers.json"),
            dir.join("adguard-companies.json"),
        );
        loop {
            self.load_files(&tf, &cf).await;
            let fresh = |p: &Path| {
                std::fs::metadata(p)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|a| a.as_secs() < MAX_AGE_SECS)
            };
            if !(fresh(&tf) && fresh(&cf) && self.catalog_len() > 0) {
                let base = base.trim_end_matches('/');
                let mut ok = true;
                for (name, path) in [("trackers.json", &tf), ("companies.json", &cf)] {
                    let url = format!("{base}/{name}");
                    let tmp = path.with_extension("tmp");
                    match crate::upstream::fetch_to_file(&client, &url, MAX_FILE, &tmp).await {
                        Ok(n) if n > 1000 => {
                            ok &= std::fs::rename(&tmp, path).is_ok();
                        }
                        Ok(_) => {
                            eprintln!("dienste: {url}: Antwort zu klein");
                            ok = false;
                        }
                        Err(e) => {
                            eprintln!("dienste: {url}: {e}");
                            ok = false;
                        }
                    }
                    let _ = std::fs::remove_file(&tmp);
                }
                if ok {
                    self.load_files(&tf, &cf).await;
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(86400)).await;
        }
    }

    async fn load_files(self: &Arc<Self>, tf: &Path, cf: &Path) {
        let (tf, cf) = (tf.to_path_buf(), cf.to_path_buf());
        let parsed = tokio::task::spawn_blocking(move || -> Result<Catalog, String> {
            let t = std::fs::read_to_string(&tf).map_err(|e| format!("{tf:?}: {e}"))?;
            let c = std::fs::read_to_string(&cf).map_err(|e| format!("{cf:?}: {e}"))?;
            Catalog::parse(&t, &c)
        })
        .await;
        match parsed {
            Ok(Ok(cat)) => {
                eprintln!(
                    "dienste: {} Domains von {} Firmen geladen",
                    cat.domains.len(),
                    cat.companies.len()
                );
                self.catalog.store(Arc::new(cat));
            }
            Ok(Err(e)) if self.catalog_len() == 0 => eprintln!("dienste: {e}"),
            Ok(Err(_)) | Err(_) => {}
        }
    }

    #[cfg(test)]
    #[cfg(test)]
    pub(crate) fn install_for_test(&self, trackers: &str, companies: &str) {
        self.catalog
            .store(Arc::new(Catalog::parse(trackers, companies).unwrap()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACKERS: &str = r#"{"categories":{},"trackers":{
        "mixpanel":{"name":"mixpanel","categoryId":6,"companyId":"mixpanel"},
        "apple":{"name":"apple","categoryId":8,"companyId":"apple"},
        "ohnefirma":{"name":"Ohne Firma","categoryId":4,"companyId":null},
        "ohnekat":{"name":"ohnekat"}},
        "trackerDomains":{"mixpanel.com":"mixpanel","apple-dns.net":"apple","x.example.org":"apple","lücke.example":"ohnefirma","k.example":"ohnekat","weg.example":"gibtsnicht"}}"#;
    const COMPANIES: &str = r#"{"companies":{"mixpanel":{"name":"Mixpanel","websiteUrl":"","description":"Lange Beschreibung"},"apple":{"name":"Apple","websiteUrl":"","description":""}}}"#;

    fn svc() -> Arc<Services> {
        let dir = std::env::temp_dir().join(format!("ostrich-svc-{}", std::process::id()));
        let s = Services::new(&dir);
        s.install_for_test(TRACKERS, COMPANIES);
        s
    }

    #[test]
    fn eigene_beschriftung_gewinnt_und_laengster_suffix_zaehlt() {
        let s = svc();
        let i = s.lookup("ocsp2.apple.com").unwrap();
        assert_eq!((i.service.as_str(), i.src), ("Apple", Src::Own));
        assert_eq!(i.purpose, "Zertifikatsprüfung");
        assert_eq!(
            s.lookup("bag.itunes.apple.com").unwrap().service,
            "App Store"
        );
        assert_eq!(
            s.lookup("x.mask.icloud.com").unwrap().purpose,
            "iCloud Privatrelais"
        );
    }

    #[test]
    fn firmendaten_aus_der_companiesdb() {
        let s = svc();
        let i = s.lookup("gateway.fe2.apple-dns.net").unwrap();
        assert_eq!(i.src, Src::Own, "eigene Beschriftung vor AdGuard");
        let i = s.lookup("api.mixpanel.com").unwrap();
        assert_eq!(i.src, Src::Own);
        let i = s.lookup("a.x.example.org").unwrap();
        assert_eq!((i.company.as_str(), i.src), ("Apple", Src::AdGuard));
        assert_eq!(i.purpose, "", "Kategorie „Sonstiges“ hat keinen Zweck");
        assert_eq!(
            s.lookup("a.lücke.example").unwrap().company,
            "Ohne Firma",
            "fehlende Firma: Trackername"
        );
        assert_eq!(s.lookup("k.example").unwrap().company, "ohnekat");
        assert!(s.lookup("weg.example").is_none(), "Tracker fehlt ganz");
        assert!(s.lookup("unbekannt.example.net").is_none());
        assert!(s.lookup("localhost").is_none());
    }

    #[test]
    fn text_ohne_doppelte_teile() {
        let i = Info {
            service: "Apple".into(),
            company: "Apple".into(),
            purpose: "Updates".into(),
            src: Src::Own,
        };
        assert_eq!(i.text(), "Apple · Updates");
        let i = Info {
            service: String::new(),
            company: "Sentry".into(),
            purpose: String::new(),
            src: Src::AdGuard,
        };
        assert_eq!(i.text(), "Sentry");
    }

    #[test]
    fn registrierbare_domain() {
        assert_eq!(
            registrable("a.b.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(registrable("www.bbc.co.uk.").as_deref(), Some("bbc.co.uk"));
        assert_eq!(registrable("example.de").as_deref(), Some("example.de"));
        assert_eq!(registrable("localhost"), None);
    }

    #[test]
    fn nur_oeffentliche_namen_gehen_an_die_ki() {
        assert!(askable("signal.org", ""));
        assert!(!askable("drucker.local", ""));
        assert!(!askable("nas", ""));
        assert!(
            !askable("Beispiel.de", ""),
            "Großbuchstaben: nicht normalisiert"
        );
        assert!(!askable("obivan.org", "dns.obivan.org"), "eigene Domain");
        assert!(askable("example.org", "dns.obivan.org"));
        assert!(!askable("1.0.0.127.in-addr.arpa", ""));
    }

    #[test]
    fn labels_sind_wohlgeformt() {
        let n = LABELS
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .inspect(|l| assert_eq!(l.split('\t').count(), 5, "{l}"))
            .count();
        assert!(n > 100);
        assert_eq!(svc().label_count(), n, "doppelter Suffix in labels.tsv");
    }

    const SHARED_T: &str = r#"{"categories":{},"trackers":{
        "google":{"name":"Google","categoryId":4,"companyId":"google"},
        "youtube":{"name":"YouTube","categoryId":0,"companyId":"google"},
        "meta":{"name":"Facebook","categoryId":4,"companyId":"meta"},
        "metasocial":{"name":"Insta","categoryId":7,"companyId":"meta"},
        "ebay":{"name":"eBay","categoryId":4,"companyId":"ebayp"},
        "criteo":{"name":"Criteo","categoryId":4,"companyId":"criteo"},
        "mixpanel":{"name":"mixpanel","categoryId":6,"companyId":"mixpanel"}},
        "trackerDomains":{"google.com":"google","google.de":"google","doubleclick.net":"google","youtube.com":"youtube",
        "facebook.com":"meta","instagram.com":"metasocial","ebay.com":"ebay","ebay.de":"ebay","criteo.com":"criteo","mixpanel.com":"mixpanel"}}"#;
    const SHARED_C: &str = r#"{"companies":{"google":{"name":"Google"},"meta":{"name":"Meta"},"ebayp":{"name":"eBay"},"criteo":{"name":"Criteo"},"mixpanel":{"name":"Mixpanel"}}}"#;

    #[test]
    fn hauptseiten_werden_nie_zum_blocken_vorgeschlagen() {
        let dir = std::env::temp_dir().join(format!("ostrich-svc-shared-{}", std::process::id()));
        let s = Services::new(&dir);
        s.install_for_test(SHARED_T, SHARED_C);
        // Firma mit direkt genutzten Diensten (Google, Meta) und bekannte Hauptseiten (eBay): nie.
        for host in [
            "google.com",
            "www.google.com",
            "google.de",
            "doubleclick.net",
            "ads.doubleclick.net",
            "facebook.com",
            "www.ebay.com",
            "ebay.de",
        ] {
            assert!(s.block_candidate(host).is_none(), "{host}");
        }
        // Reine Werbe- und Analysefirmen: ja, mit der Domain, die als Regel eingetragen würde.
        assert_eq!(
            s.block_candidate("static.criteo.com").unwrap().domain,
            "criteo.com"
        );
        assert_eq!(
            s.block_candidate("api.mixpanel.com").unwrap().domain,
            "mixpanel.com"
        );
    }

    /// Prüft die echte companiesdb: `OSTRICH_COMPANIESDB=/pfad cargo test --lib echte_datenbank -- --ignored --nocapture`
    /// (Ordner mit `trackers.json` und `companies.json`). Bekannte Hauptseiten dürfen nie Kandidaten sein.
    #[test]
    #[ignore]
    fn echte_datenbank_schlaegt_keine_hauptseiten_vor() {
        let Ok(dir) = std::env::var("OSTRICH_COMPANIESDB") else {
            return;
        };
        let read = |n: &str| std::fs::read_to_string(format!("{dir}/{n}")).unwrap();
        let tmp = std::env::temp_dir().join(format!("ostrich-svc-real-{}", std::process::id()));
        let s = Services::new(&tmp);
        s.install_for_test(&read("trackers.json"), &read("companies.json"));
        for d in [
            "google.com",
            "google.de",
            "bing.com",
            "yahoo.com",
            "ebay.com",
            "amazon.com",
            "facebook.com",
            "instagram.com",
            "whatsapp.com",
            "twitter.com",
            "linkedin.com",
            "microsoft.com",
            "live.com",
            "msn.com",
            "yandex.ru",
            "yandex.com",
            "vk.com",
            "mail.ru",
            "baidu.com",
            "paypal.com",
            "youtube.com",
            "reddit.com",
            "pinterest.com",
            "snapchat.com",
            "doubleclick.net",
            "google-analytics.com",
            "googlesyndication.com",
            "apple.com",
        ] {
            assert!(s.block_candidate(d).is_none(), "{d}");
            assert!(s.block_candidate(&format!("www.{d}")).is_none(), "www.{d}");
        }
        let cat = s.catalog.load();
        let n = cat
            .domains
            .keys()
            .filter(|d| s.block_candidate(d).is_some())
            .count();
        println!(
            "{} von {} Domains der Datenbank wären Kandidaten",
            n,
            cat.domains.len()
        );
        assert!(n > 500, "zu wenige Kandidaten: {n}");
    }
}
