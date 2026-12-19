//! Standort der Zielserver: Land zu einer IP, aus DB-IP Lite Country (CC BY 4.0, https://db-ip.com).
//! Nur mit dem Feature `map`. Ohne Feature (z. B. Pi-Zero-Build) bleibt `GeoHandle` ein leerer Platzhalter.
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Ist das Karten-Modul in diesem Build enthalten?
pub const AVAILABLE: bool = cfg!(feature = "map");

const EVENT_CAP: usize = 50_000;

pub type Cc = [u8; 2];

#[derive(Default)]
pub struct GeoHandle {
    enabled: AtomicBool,
    #[cfg(feature = "map")]
    db: arc_swap::ArcSwapOption<db::GeoDb>,
    events: Mutex<VecDeque<(u64, Cc)>>,
    /// Letzte Domains mit Land für die Live-Liste.
    last: Mutex<VecDeque<(u64, Cc, String)>>,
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
        if !on {
            #[cfg(feature = "map")]
            self.db.store(None);
            self.events.lock().unwrap().clear();
            self.last.lock().unwrap().clear();
        }
    }

    pub fn loaded(&self) -> bool {
        #[cfg(feature = "map")]
        return self.db.load().is_some();
        #[cfg(not(feature = "map"))]
        false
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<Cc> {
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

    pub fn record(&self, now: u64, cc: Cc, name: &str) {
        {
            let mut l = self.last.lock().unwrap();
            if l.len() == 20 {
                l.pop_front();
            }
            l.push_back((now, cc, name.to_string()));
        }
        let mut g = self.events.lock().unwrap();
        if g.len() == EVENT_CAP {
            g.pop_front();
        }
        g.push_back((now, cc));
    }

    /// Anzahl je Land im Zeitfenster, größte zuerst.
    pub fn counts(&self, now: u64, window_secs: u64) -> Vec<(String, u64)> {
        let mut m: std::collections::HashMap<Cc, u64> = Default::default();
        for (t, cc) in self.events.lock().unwrap().iter() {
            if *t + window_secs >= now {
                *m.entry(*cc).or_insert(0) += 1;
            }
        }
        let mut v: Vec<(String, u64)> = m
            .into_iter()
            .map(|(cc, n)| (String::from_utf8_lossy(&cc).into_owned(), n))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v
    }

    /// Die letzten `n` Anfragen mit Land, neueste zuerst: (Zeit, Land, Domain).
    pub fn recent(&self, n: usize) -> Vec<(u64, String, String)> {
        self.last
            .lock()
            .unwrap()
            .iter()
            .rev()
            .take(n)
            .map(|(t, cc, d)| (*t, String::from_utf8_lossy(cc).into_owned(), d.clone()))
            .collect()
    }

    #[cfg(feature = "map")]
    pub fn install(&self, db: db::GeoDb) {
        if self.enabled.load(Ordering::Relaxed) {
            self.db.store(Some(std::sync::Arc::new(db)));
        }
    }
}

#[cfg(feature = "map")]
pub mod db {
    use super::Cc;
    use std::io::BufRead;
    use std::net::IpAddr;

    #[derive(Default)]
    pub struct GeoDb {
        v4: Vec<(u32, u32, Cc)>,
        /// IPv6 nur nach den oberen 64 Bit (reicht für Länder, spart Speicher).
        v6: Vec<(u64, u64, Cc)>,
    }

    impl GeoDb {
        pub fn len(&self) -> usize {
            self.v4.len() + self.v6.len()
        }
        pub fn is_empty(&self) -> bool {
            self.len() == 0
        }

        /// CSV-Zeilen `start,end,CC` (mit oder ohne Anführungszeichen). Unbrauchbare Zeilen werden übersprungen.
        pub fn parse(reader: impl BufRead) -> Self {
            let mut db = Self::default();
            for line in reader.lines().map_while(Result::ok) {
                let mut f = line.split(',').map(|x| x.trim().trim_matches('"'));
                let (Some(a), Some(b), Some(c)) = (f.next(), f.next(), f.next()) else {
                    continue;
                };
                let cc = c.as_bytes();
                if cc.len() != 2 || !cc.iter().all(u8::is_ascii_uppercase) {
                    continue;
                }
                let cc = [cc[0], cc[1]];
                match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
                    (Ok(IpAddr::V4(s)), Ok(IpAddr::V4(e))) => {
                        db.v4.push((u32::from(s), u32::from(e), cc))
                    }
                    (Ok(IpAddr::V6(s)), Ok(IpAddr::V6(e))) => db.v6.push((
                        (u128::from(s) >> 64) as u64,
                        (u128::from(e) >> 64) as u64,
                        cc,
                    )),
                    _ => {}
                }
            }
            db.v4.sort_unstable_by_key(|r| r.0);
            db.v6.sort_unstable_by_key(|r| r.0);
            db.v4.shrink_to_fit();
            db.v6.shrink_to_fit();
            db
        }

        pub fn lookup(&self, ip: IpAddr) -> Option<Cc> {
            match ip {
                IpAddr::V4(v4) => find(&self.v4, u32::from(v4)),
                IpAddr::V6(v6) => find(&self.v6, (u128::from(v6) >> 64) as u64),
            }
        }
    }

    fn find<T: Copy + Ord>(v: &[(T, T, Cc)], key: T) -> Option<Cc> {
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
        fn parse_and_lookup() {
            let csv = "\"1.0.0.0\",\"1.0.0.255\",\"AU\"\n1.0.1.0,1.0.3.255,CN\n::,::ffff,ZZ\n2001:db8::,2001:db8:ffff:ffff::,DE\nmüll\n8.8.8.0,8.8.8.255,usa\n";
            let db = GeoDb::parse(csv.as_bytes());
            assert_eq!(db.lookup("1.0.0.77".parse().unwrap()), Some(*b"AU"));
            assert_eq!(db.lookup("1.0.2.1".parse().unwrap()), Some(*b"CN"));
            assert_eq!(db.lookup("1.0.4.1".parse().unwrap()), None);
            assert_eq!(db.lookup("8.8.8.8".parse().unwrap()), None); // ungültiger Code übersprungen
            assert_eq!(db.lookup("2001:db8:1::1".parse().unwrap()), Some(*b"DE"));
            assert_eq!(db.lookup("0.0.0.1".parse().unwrap()), None);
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
    let file = dir.join("dbip-country-lite.csv.gz");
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
                        "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz",
                        &date_string(*t)[..7]
                    )
                })
                .collect()
        } else {
            vec![cfg.map_db_url.clone()]
        };
        for url in months {
            match crate::upstream::fetch_bytes(&client, &url, 200 << 20).await {
                Ok(b) if b.len() > 1000 => {
                    let tmp = file.with_extension("tmp");
                    if std::fs::write(&tmp, &b)
                        .and_then(|_| std::fs::rename(&tmp, &file))
                        .is_ok()
                    {
                        eprintln!("karte: Standort-Datenbank geladen ({} KB)", b.len() / 1024);
                        break;
                    }
                }
                Ok(_) => eprintln!("karte: {url}: Antwort zu klein"),
                Err(e) => eprintln!("karte: {url}: {e}"),
            }
        }
    }
    match tokio::task::spawn_blocking(move || db::load_file(&file)).await {
        Ok(Ok(db)) => {
            eprintln!("karte: {} Bereiche im Speicher", db.len());
            handle.install(db);
        }
        Ok(Err(e)) => eprintln!("karte: {e}"),
        Err(e) => eprintln!("karte: {e}"),
    }
}

#[cfg(not(feature = "map"))]
pub async fn load_in_background(
    _: std::sync::Arc<GeoHandle>,
    _: crate::config::Config,
    _: crate::upstream::HttpsClient,
) {
}
