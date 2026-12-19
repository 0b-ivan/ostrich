//! Standorte für die Karte: Stadt/Land zu einer IP aus DB-IP Lite City (CC BY 4.0, https://db-ip.com).
//! Nur mit dem Feature `map`. Ohne Feature (z. B. Pi-Zero-Build) bleibt `GeoHandle` ein leerer Platzhalter.
//! Ohne DNS-Filter-Daten wie Client-IPs zu speichern: pro Gerät merken wir nur die grobe Stadt, nie die IP.
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Ist das Karten-Modul in diesem Build enthalten?
pub const AVAILABLE: bool = cfg!(feature = "map");

/// Für die Navigation: Reiter „Karte“ nur zeigen, wenn die Karte an ist.
static VISIBLE: AtomicBool = AtomicBool::new(false);
pub fn map_visible() -> bool {
    AVAILABLE && VISIBLE.load(Ordering::Relaxed)
}

const EVENT_CAP: usize = 50_000;

pub type Cc = [u8; 2];

/// Ein Ort. Stadt kann leer sein (nur Land bekannt, dann Länder-Mittelpunkt).
#[derive(Debug, PartialEq)]
pub struct Loc {
    pub cc: Cc,
    pub city: String,
    pub lat: f32,
    pub lon: f32,
}

impl Loc {
    pub fn cc_str(&self) -> &str {
        std::str::from_utf8(&self.cc).unwrap_or("??")
    }
    /// Schlüssel für Gruppierung und Links, z. B. `Frankfurt|DE`.
    pub fn key(&self) -> String {
        format!("{}|{}", self.city, self.cc_str())
    }
    /// Anzeigename: Stadt, sonst Land.
    pub fn label(&self) -> String {
        if !self.city.is_empty() {
            return self.city.clone();
        }
        crate::countries::lookup(self.cc_str())
            .map(|c| c.0.to_string())
            .unwrap_or_else(|| self.cc_str().to_string())
    }
}

pub type LocRef = Arc<Loc>;

/// Eine erlaubte Anfrage mit dem Ort ihres Zielservers.
#[derive(Debug, Clone)]
pub struct Ev {
    /// Laufende Nummer, damit die Karte nur neue Anfragen abholt.
    pub seq: u64,
    /// Zeitpunkt in Millisekunden (Unix), für die Reihenfolge der Pulse.
    pub ms: u64,
    pub t: u64,
    /// Aus dem Cache beantwortet: der Zielserver wurde nicht gefragt.
    pub cached: bool,
    pub target: LocRef,
    pub device: Option<Arc<str>>,
    pub domain: Arc<str>,
}

#[derive(Debug, Clone)]
pub struct ServerLoc {
    /// Woher der Standort kommt: "aus der Konfiguration" oder "aus der IP deines Hostnamens".
    pub source: &'static str,
    pub name: String,
    pub lat: f32,
    pub lon: f32,
}

#[derive(Default)]
pub struct GeoHandle {
    enabled: AtomicBool,
    #[cfg(feature = "map")]
    db: arc_swap::ArcSwapOption<db::GeoDb>,
    events: Mutex<VecDeque<Ev>>,
    seq: AtomicU64,
    /// Gerät -> (Ort der Client-IP, zuletzt gesehen).
    clients: Mutex<HashMap<String, (LocRef, u64)>>,
    server: Mutex<Option<ServerLoc>>,
}

impl GeoHandle {
    pub fn new(enabled: bool) -> Self {
        let g = Self::default();
        g.set_enabled(enabled);
        g
    }

    pub fn enabled(&self) -> bool {
        AVAILABLE && self.enabled.load(Ordering::Relaxed)
    }

    /// Aus: Datenbank und Ereignisse werden sofort freigegeben.
    pub fn set_enabled(&self, on: bool) {
        self.enabled.store(on && AVAILABLE, Ordering::Relaxed);
        VISIBLE.store(on && AVAILABLE, Ordering::Relaxed);
        if !on {
            #[cfg(feature = "map")]
            self.db.store(None);
            self.events.lock().unwrap().clear();
            self.clients.lock().unwrap().clear();
        }
    }

    pub fn loaded(&self) -> bool {
        #[cfg(feature = "map")]
        return self.db.load().is_some();
        #[cfg(not(feature = "map"))]
        false
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<LocRef> {
        if !self.enabled() {
            return None;
        }
        #[cfg(feature = "map")]
        return self.db.load().as_ref()?.lookup(ip);
        #[cfg(not(feature = "map"))]
        {
            let _ = ip;
            None
        }
    }

    pub fn record(
        &self,
        now: u64,
        target: LocRef,
        device: Option<&str>,
        domain: &str,
        cached: bool,
    ) {
        let mut g = self.events.lock().unwrap();
        if g.len() == EVENT_CAP {
            g.pop_front();
        }
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(now * 1000, |d| d.as_millis() as u64);
        g.push_back(Ev {
            seq: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            ms,
            t: now,
            cached,
            target,
            device: device.map(Arc::from),
            domain: Arc::from(domain),
        });
    }

    /// Standort eines Geräts aus seiner Client-IP merken (nur die Stadt, nie die IP).
    /// Private und lokale Adressen haben keinen Standort.
    pub fn note_client(&self, now: u64, device: Option<&str>, ip: Option<IpAddr>) {
        let (Some(dev), Some(ip)) = (device, ip) else {
            return;
        };
        if !is_public(ip) {
            return;
        }
        let Some(loc) = self.lookup(ip) else {
            return;
        };
        let mut c = self.clients.lock().unwrap();
        if c.len() < 256 || c.contains_key(dev) {
            c.insert(dev.to_string(), (loc, now));
        }
    }

    pub fn clients(&self) -> Vec<(String, LocRef, u64)> {
        self.clients
            .lock()
            .unwrap()
            .iter()
            .map(|(d, (l, t))| (d.clone(), l.clone(), *t))
            .collect()
    }

    pub fn server(&self) -> Option<ServerLoc> {
        self.server.lock().unwrap().clone()
    }

    pub fn set_server(&self, s: Option<ServerLoc>) {
        *self.server.lock().unwrap() = s;
    }

    /// Ereignisse im Zeitfenster, neueste zuletzt.
    pub fn events_since(&self, now: u64, window_secs: u64) -> Vec<Ev> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.t + window_secs >= now)
            .cloned()
            .collect()
    }

    /// Aktuelle laufende Nummer und alle Anfragen danach (höchstens `cap`, die neuesten), älteste zuerst.
    pub fn since_seq(&self, after: u64, cap: usize) -> (u64, Vec<Ev>) {
        let g = self.events.lock().unwrap();
        let mut out: Vec<Ev> = g
            .iter()
            .rev()
            .take_while(|e| e.seq > after)
            .take(cap)
            .cloned()
            .collect();
        out.reverse();
        (self.seq.load(Ordering::Relaxed), out)
    }

    /// Die letzten `n` Anfragen mit Ort, neueste zuerst.
    pub fn recent(&self, n: usize) -> Vec<Ev> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .rev()
            .take(n)
            .cloned()
            .collect()
    }

    #[cfg(feature = "map")]
    pub fn install(&self, db: db::GeoDb) {
        if self.enabled.load(Ordering::Relaxed) {
            self.db.store(Some(Arc::new(db)));
        }
    }
}

/// Öffentliche Adresse? Loopback, private, Link-Local und ULA haben keinen Standort.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64) // CGNAT 100.64/10
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

#[cfg(feature = "map")]
pub mod db {
    use super::{Cc, Loc, LocRef};
    use std::collections::HashMap;
    use std::io::BufRead;
    use std::net::IpAddr;
    use std::sync::Arc;

    #[derive(Default)]
    pub struct GeoDb {
        locs: Vec<LocRef>,
        v4: Vec<(u32, u32, u32)>,
        /// IPv6 nur nach den oberen 64 Bit (reicht für Städte, spart Speicher).
        v6: Vec<(u64, u64, u32)>,
    }

    /// CSV-Zeile in Felder teilen, mit Anführungszeichen.
    fn split(line: &str) -> Vec<String> {
        let mut out = vec![];
        let mut cur = String::new();
        let mut q = false;
        for ch in line.chars() {
            match ch {
                '"' => q = !q,
                ',' if !q => out.push(std::mem::take(&mut cur)),
                _ => cur.push(ch),
            }
        }
        out.push(cur);
        out
    }

    impl GeoDb {
        pub fn len(&self) -> usize {
            self.v4.len() + self.v6.len()
        }
        pub fn is_empty(&self) -> bool {
            self.len() == 0
        }
        pub fn places(&self) -> usize {
            self.locs.len()
        }

        /// DB-IP City: `start,end,Kontinent,Land,Region,Stadt,Breite,Länge`.
        /// Auch erlaubt: DB-IP Country `start,end,Land` (Ort = Länder-Mittelpunkt).
        /// Unbrauchbare Zeilen werden übersprungen.
        pub fn parse(reader: impl BufRead) -> Self {
            let mut db = Self::default();
            let mut index: HashMap<(Cc, String, u32, u32), u32> = HashMap::new();
            for line in reader.lines().map_while(Result::ok) {
                let f = split(&line);
                if f.len() < 3 {
                    continue;
                }
                let (cc, city, lat, lon) = if f.len() >= 8 {
                    let n = f.len();
                    let (Ok(la), Ok(lo)) = (
                        f[n - 2].trim().parse::<f32>(),
                        f[n - 1].trim().parse::<f32>(),
                    ) else {
                        continue;
                    };
                    (f[3].trim(), f[n - 3].trim().to_string(), la, lo)
                } else if f.len() == 3 {
                    let Some((_, la, lo)) = crate::countries::lookup(f[2].trim()) else {
                        continue;
                    };
                    (f[2].trim(), String::new(), la, lo)
                } else {
                    continue;
                };
                let b = cc.as_bytes();
                if b.len() != 2 || !b.iter().all(u8::is_ascii_uppercase) {
                    continue;
                }
                if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
                    continue;
                }
                let cc = [b[0], b[1]];
                let key = (cc, city.clone(), lat.to_bits(), lon.to_bits());
                let id = *index.entry(key).or_insert_with(|| {
                    db.locs.push(Arc::new(Loc { cc, city, lat, lon }));
                    (db.locs.len() - 1) as u32
                });
                match (f[0].trim().parse::<IpAddr>(), f[1].trim().parse::<IpAddr>()) {
                    (Ok(IpAddr::V4(s)), Ok(IpAddr::V4(e))) => {
                        let (s, e) = (u32::from(s), u32::from(e));
                        match db.v4.last_mut() {
                            Some(l) if l.2 == id && l.1.checked_add(1) == Some(s) => l.1 = e,
                            _ => db.v4.push((s, e, id)),
                        }
                    }
                    (Ok(IpAddr::V6(s)), Ok(IpAddr::V6(e))) => {
                        let (s, e) = ((u128::from(s) >> 64) as u64, (u128::from(e) >> 64) as u64);
                        match db.v6.last_mut() {
                            Some(l) if l.2 == id && l.1.checked_add(1).is_some_and(|x| x >= s) => {
                                l.1 = l.1.max(e)
                            }
                            _ => db.v6.push((s, e, id)),
                        }
                    }
                    _ => {}
                }
            }
            db.v4.sort_unstable_by_key(|r| r.0);
            db.v6.sort_unstable_by_key(|r| r.0);
            db.v4.shrink_to_fit();
            db.v6.shrink_to_fit();
            db.locs.shrink_to_fit();
            db
        }

        pub fn lookup(&self, ip: IpAddr) -> Option<LocRef> {
            let id = match ip {
                IpAddr::V4(v4) => find(&self.v4, u32::from(v4)),
                IpAddr::V6(v6) => find(&self.v6, (u128::from(v6) >> 64) as u64),
            }?;
            self.locs.get(id as usize).cloned()
        }
    }

    fn find<T: Copy + Ord>(v: &[(T, T, u32)], key: T) -> Option<u32> {
        let i = v.partition_point(|r| r.0 <= key);
        let r = v.get(i.checked_sub(1)?)?;
        (key <= r.1).then_some(r.2)
    }

    /// Datei (gzip-CSV) laden.
    pub fn load_file(path: &std::path::Path) -> Result<GeoDb, String> {
        let f = std::fs::File::open(path).map_err(|e| format!("{path:?}: {e}"))?;
        let db = GeoDb::parse(std::io::BufReader::new(flate2::read::MultiGzDecoder::new(
            f,
        )));
        if db.is_empty() {
            return Err("Standort-Datenbank ist leer oder kaputt".into());
        }
        Ok(db)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_city_and_country_rows() {
            let csv = "\"1.0.0.0\",\"1.0.0.255\",\"OC\",\"AU\",\"Queensland\",\"South Brisbane\",\"-27.47\",\"153.02\"\n1.0.1.0,1.0.1.255,AS,CN,\"Fujian, Prov\",Fuzhou,26.06,119.3\n1.0.2.0,1.0.2.255,AS,CN,\"Fujian, Prov\",Fuzhou,26.06,119.3\n2001:db8::,2001:db8:ffff:ffff::,EU,DE,Hessen,Frankfurt,50.11,8.68\n8.8.8.0,8.8.8.255,US\nmüll\n9.9.9.0,9.9.9.255,usa\n";
            let db = GeoDb::parse(csv.as_bytes());
            let au = db.lookup("1.0.0.77".parse().unwrap()).unwrap();
            assert_eq!((au.cc, au.city.as_str()), (*b"AU", "South Brisbane"));
            let cn = db.lookup("1.0.2.1".parse().unwrap()).unwrap();
            assert_eq!(cn.city, "Fuzhou");
            assert_eq!(
                db.v4.len(),
                3,
                "benachbarte Bereiche gleicher Stadt werden verschmolzen"
            );
            let de = db.lookup("2001:db8:1::1".parse().unwrap()).unwrap();
            assert_eq!(de.city, "Frankfurt");
            let us = db.lookup("8.8.8.8".parse().unwrap()).unwrap();
            assert_eq!((us.city.as_str(), us.cc_str()), ("", "US")); // Länder-Mittelpunkt
            assert!(db.lookup("9.9.9.9".parse().unwrap()).is_none()); // ungültiger Code
            assert!(db.lookup("0.0.0.1".parse().unwrap()).is_none());
        }

        #[test]
        fn public_addresses() {
            use super::super::is_public;
            for p in ["8.8.8.8", "2606:4700::1"] {
                assert!(is_public(p.parse().unwrap()), "{p}");
            }
            for p in [
                "10.0.0.1",
                "192.168.1.5",
                "127.0.0.1",
                "169.254.1.1",
                "100.64.0.1",
                "::1",
                "fd00::1",
                "fe80::1",
            ] {
                assert!(!is_public(p.parse().unwrap()), "{p}");
            }
        }
    }
}

/// Datenbank herunterladen (höchstens alle 30 Tage), laden und einbauen. Läuft im Hintergrund.
#[cfg(feature = "map")]
pub async fn load_in_background(
    handle: std::sync::Arc<GeoHandle>,
    cfg: crate::config::Config,
    client: crate::upstream::HttpsClient,
) {
    use crate::querylog::{date_string, now_secs};
    let dir = cfg.data_dir.join("geo");
    let file = dir.join("dbip-city-lite.csv.gz");
    let _ = std::fs::create_dir_all(&dir);
    let fresh = std::fs::metadata(&file)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age < std::time::Duration::from_secs(30 * 86400));
    if !fresh {
        let now = now_secs();
        let months: Vec<String> = if cfg.map_db_url.is_empty() {
            [now, now.saturating_sub(31 * 86400)]
                .iter()
                .map(|t| {
                    format!(
                        "https://download.db-ip.com/free/dbip-city-lite-{}.csv.gz",
                        &date_string(*t)[..7]
                    )
                })
                .collect()
        } else {
            vec![cfg.map_db_url.clone()]
        };
        for url in months {
            // Stückweise auf die Platte: die Datei ist über 100 MB, das gehört nicht in den RAM.
            let tmp = file.with_extension("tmp");
            match crate::upstream::fetch_to_file(&client, &url, 600 << 20, &tmp).await {
                Ok(n) if n > 1000 => {
                    if std::fs::rename(&tmp, &file).is_ok() {
                        eprintln!("karte: Standort-Datenbank geladen ({} MB)", n >> 20);
                        break;
                    }
                }
                Ok(_) => eprintln!("karte: {url}: Antwort zu klein"),
                Err(e) => eprintln!("karte: {url}: {e}"),
            }
            let _ = std::fs::remove_file(&tmp);
        }
    }
    let f2 = file.clone();
    match tokio::task::spawn_blocking(move || db::load_file(&f2)).await {
        Ok(Ok(db)) => {
            eprintln!(
                "karte: {} Bereiche, {} Orte im Speicher",
                db.len(),
                db.places()
            );
            handle.install(db);
        }
        Ok(Err(e)) => eprintln!("karte: {e}"),
        Err(e) => eprintln!("karte: {e}"),
    }
    locate_server(&handle, &cfg).await;
}

/// Eigenen Standort bestimmen: Überschreibung aus der Config, sonst die IP des öffentlichen Hostnamens.
/// Es wird kein Dienst von Dritten gefragt.
pub async fn locate_server(handle: &GeoHandle, cfg: &crate::config::Config) {
    let named = |auto: String| {
        if cfg.server_name.is_empty() {
            auto
        } else {
            cfg.server_name.clone()
        }
    };
    if let (Some(lat), Some(lon)) = (cfg.server_lat, cfg.server_lon) {
        eprintln!("karte: Server-Standort aus server_lat/server_lon ({lat}, {lon})");
        handle.set_server(Some(ServerLoc {
            source: "aus der Konfiguration",
            name: named("Server".into()),
            lat,
            lon,
        }));
        return;
    }
    let Some(host) = [&cfg.public_host, &cfg.acme_domain, &cfg.dot_domain]
        .into_iter()
        .find(|h| !h.is_empty())
    else {
        eprintln!("karte: Server-Standort unbekannt. Setze public_host oder server_lat/server_lon in der Config.");
        return;
    };
    let host = host.trim_start_matches("*.").to_string();
    let Ok(addrs) = tokio::net::lookup_host((host.as_str(), 443)).await else {
        eprintln!("karte: {host} lässt sich nicht auflösen, Server-Standort unbekannt");
        return;
    };
    let loc = addrs
        .map(|a| a.ip())
        .filter(|ip| is_public(*ip))
        .find_map(|ip| handle.lookup(ip));
    match loc {
        Some(l) if l.lat != 0.0 || l.lon != 0.0 => {
            eprintln!("karte: Server-Standort {} aus der IP von {host}", l.label());
            handle.set_server(Some(ServerLoc {
                source: if cfg.server_name.is_empty() {
                    "aus der IP deines Hostnamens"
                } else {
                    "aus der IP deines Hostnamens, Name aus der Konfiguration"
                },
                name: named(l.label()),
                lat: l.lat,
                lon: l.lon,
            }))
        }
        _ => eprintln!("karte: kein Standort für {host} gefunden"),
    }
}

#[cfg(not(feature = "map"))]
pub async fn load_in_background(
    _: std::sync::Arc<GeoHandle>,
    _: crate::config::Config,
    _: crate::upstream::HttpsClient,
) {
}

#[cfg(test)]
mod seq_tests {
    use super::*;

    #[test]
    fn events_come_with_sequence_numbers() {
        let g = GeoHandle::new(true);
        let loc: LocRef = Arc::new(Loc {
            cc: *b"DE",
            city: "Frankfurt".into(),
            lat: 50.1,
            lon: 8.7,
        });
        assert_eq!(g.since_seq(0, 10).0, 0);
        for i in 0..5 {
            g.record(
                100 + i,
                loc.clone(),
                Some("iphone"),
                "a.example",
                i % 2 == 0,
            );
        }
        let (seq, all) = g.since_seq(0, 10);
        assert_eq!(seq, 5);
        assert_eq!(
            all.iter().map(|e| e.seq).collect::<Vec<_>>(),
            [1, 2, 3, 4, 5]
        );
        let (_, new) = g.since_seq(3, 10);
        assert_eq!(new.iter().map(|e| e.seq).collect::<Vec<_>>(), [4, 5]);
        // Deckel: die neuesten, älteste zuerst
        let (_, cap) = g.since_seq(0, 2);
        assert_eq!(cap.iter().map(|e| e.seq).collect::<Vec<_>>(), [4, 5]);
    }
}
