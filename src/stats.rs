//! Statistik: Zähler und Top-Listen je Tag (in der konfigurierten Zeitzone, Standard UTC), alle 5 Minuten als JSON gesichert. Keine Datenbank.
use crate::querylog::date_string as utc_date;
use crate::tz::local;

/// Tag in der konfigurierten Zeitzone.
fn date_string(ts: u64) -> String {
    utc_date(local(ts))
}
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;

/// Obergrenze je Top-Liste und Tag: schützt den Speicher bei Zufallsdomains.
const TOP_CAP: usize = 2000;

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Day {
    pub total: u64,
    pub blocked: u64,
    pub cache_hits: u64,
    pub upstream_errors: u64,
    /// Fehler bei Hintergrund-Erneuerungen (Prefetch, Vorwärmen): keine Anfrage ist daran gescheitert.
    pub refresh_errors: u64,
    pub stale_served: u64,
    pub prefetches: u64,
    /// Blockierte Werbe-/Tracker-Anfragen (Grundlage der Schätzung eingesparter Daten, siehe `savings`).
    pub ads: u64,
    /// Dasselbe je Profil (Kennung), nach dem Profil zur Zeit der Anfrage.
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub ads_prof: HashMap<String, u64>,
    pub top_blocked: HashMap<String, u64>,
    pub top_allowed: HashMap<String, u64>,
    pub devices: HashMap<String, u64>,
    /// Stunde für Stunde (Ortszeit, 24 Einträge), für Zeitverläufe und Antwortzeiten.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hours: Vec<Hour>,
    /// Je Gerät: Anfragen, Blocks, Protokolle, zuletzt gesehen und Antwortzeit-Eimer.
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub dev: HashMap<String, DevDay>,
}

/// Ein Gerät an einem Tag.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DevDay {
    pub q: u32,
    pub blocked: u32,
    /// Davon Werbe-/Tracker-Blocks.
    pub ads: u32,
    pub doh: u32,
    pub dot: u32,
    pub doq: u32,
    pub dns: u32,
    /// Zeitpunkt der letzten Anfrage (UTC-Sekunden).
    pub last: u64,
    /// Antwortzeit-Eimer aller beantworteten Anfragen (Cache und Upstream zusammen).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hist: Vec<u32>,
    /// Anfragen und Blocks je Stunde der Ortszeit (24 Einträge), für den 24-Stunden-Verlauf je Nutzer.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hq: Vec<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hb: Vec<u32>,
}

/// Obergrenzen der Zeit-Eimer in Mikrosekunden. Der letzte Eimer (über 1 s) hat keine Obergrenze.
pub const BOUNDS_US: [u64; 13] = [
    100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
    1_000_000,
];
pub const BUCKETS: usize = BOUNDS_US.len() + 1;

/// Eine Stunde: Zähler und Antwortzeit-Verteilung (nur Eimer, nie einzelne Anfragen).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Hour {
    pub q: u32,
    pub blocked: u32,
    pub errors: u32,
    /// Antwortzeit bei Cache-Treffern und bei Antworten vom Upstream.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cache: Vec<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub up: Vec<u32>,
}

fn bucket_of(us: u64) -> usize {
    BOUNDS_US
        .iter()
        .position(|b| us <= *b)
        .unwrap_or(BUCKETS - 1)
}

fn hist_add(into: &mut Vec<u32>, from: &[u32]) {
    if into.len() < from.len() {
        into.resize(from.len(), 0);
    }
    for (a, b) in into.iter_mut().zip(from) {
        *a += b;
    }
}

/// Schätzwert (Mikrosekunden) für das p-Quantil: Mitte (geometrisch) des Eimers, in dem es liegt.
pub fn quantile_us(h: &[u32], p: f64) -> Option<u64> {
    let total: u64 = h.iter().map(|c| *c as u64).sum();
    if total == 0 {
        return None;
    }
    let target = ((total as f64) * p).ceil().max(1.0) as u64;
    let mut seen = 0u64;
    for (i, c) in h.iter().enumerate() {
        seen += *c as u64;
        if seen >= target {
            let hi = BOUNDS_US.get(i).copied().unwrap_or(2_000_000);
            let lo = if i == 0 { 50 } else { BOUNDS_US[i - 1] };
            return Some(((lo * hi) as f64).sqrt() as u64);
        }
    }
    None
}

/// Stunde der Ortszeit (0 bis 23).
fn hour_of(ts: u64) -> usize {
    ((local(ts) % 86400) / 3600) as usize
}

fn hour_mut(d: &mut Day, ts: u64) -> &mut Hour {
    if d.hours.len() < 24 {
        d.hours.resize(24, Hour::default());
    }
    &mut d.hours[hour_of(ts)]
}

/// Ein Gerät über mehrere Tage.
#[derive(Debug, Default, Clone)]
pub struct DevAgg {
    pub ads: u64,
    pub q: u64,
    pub today: u64,
    pub blocked: u64,
    pub doh: u64,
    pub dot: u64,
    pub doq: u64,
    pub dns: u64,
    pub last: u64,
    pub hist: Vec<u32>,
}

/// Ein Punkt im Zeitverlauf (eine Stunde oder ein Tag).
#[derive(Debug, Default, Clone)]
pub struct Point {
    pub label: String,
    pub q: u64,
    pub blocked: u64,
    pub errors: u64,
    pub cache: Vec<u32>,
    pub up: Vec<u32>,
}

fn bump(m: &mut HashMap<String, u64>, k: &str) {
    if let Some(c) = m.get_mut(k) {
        *c += 1;
    } else if m.len() < TOP_CAP {
        m.insert(k.to_string(), 1);
    }
}

fn merge(into: &mut HashMap<String, u64>, from: &HashMap<String, u64>) {
    for (k, v) in from {
        *into.entry(k.clone()).or_insert(0) += v;
    }
}

/// Live-Zahlen eines Ausschnitts (siehe `Stats::live`).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Live {
    /// Anfragen pro Minute, Mittel der letzten 5 Minuten.
    pub per_min: f64,
    /// Geräte mit einer Anfrage in den letzten 5 Minuten.
    pub active: Vec<String>,
}

/// So lange gilt ein Gerät als aktiv.
const ACTIVE_MIN: u64 = 5;

pub struct Stats {
    path: Option<PathBuf>,
    days: Mutex<BTreeMap<String, Day>>,
    /// Anfragen je Gerät und Minute (Minute, Anfragen). Nur im Speicher, nur die letzten Minuten: kein Inhalt, nur Zähler.
    pulse: Mutex<HashMap<String, VecDeque<(u64, u32)>>>,
}

impl Stats {
    /// Mit Datei: lädt vorhandene Zahlen. Ohne Pfad (Tests): nur im Speicher.
    pub fn open(path: Option<PathBuf>) -> Self {
        let days = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            days: Mutex::new(days),
            pulse: Mutex::new(HashMap::new()),
        }
    }

    pub fn record(
        &self,
        now: u64,
        device: Option<&str>,
        proto: &str,
        name: &str,
        blocked: bool,
        cached: bool,
    ) {
        let mut g = self.days.lock().unwrap();
        let d = g.entry(date_string(now)).or_default();
        d.total += 1;
        {
            let x = d
                .dev
                .entry(device.unwrap_or("(ohne Namen)").to_string())
                .or_default();
            x.q += 1;
            x.blocked += u32::from(blocked);
            match proto {
                "DoH" => x.doh += 1,
                "DoT" => x.dot += 1,
                "DoQ" => x.doq += 1,
                _ => x.dns += 1,
            }
            x.last = now;
            if x.hq.len() < 24 {
                x.hq.resize(24, 0);
                x.hb.resize(24, 0);
            }
            let hi = hour_of(now);
            x.hq[hi] += 1;
            x.hb[hi] += u32::from(blocked);
        }
        self.pulse_add(now, device.unwrap_or("(ohne Namen)"));
        let h = hour_mut(d, now);
        h.q += 1;
        if blocked {
            h.blocked += 1;
        }
        if blocked {
            d.blocked += 1;
            bump(&mut d.top_blocked, name);
        } else {
            bump(&mut d.top_allowed, name);
        }
        if cached {
            d.cache_hits += 1;
        }
        bump(&mut d.devices, device.unwrap_or("(ohne Namen)"));
    }

    fn pulse_add(&self, now: u64, device: &str) {
        let minute = now / 60;
        let mut p = self.pulse.lock().unwrap();
        let q = p.entry(device.to_string()).or_default();
        match q.back_mut() {
            Some((m, n)) if *m == minute => *n += 1,
            _ => q.push_back((minute, 1)),
        }
        while q.front().is_some_and(|(m, _)| m + 10 < minute) {
            q.pop_front();
        }
    }

    /// Live-Zahlen der Geräte, für die `keep` wahr ist: Anfragen pro Minute und aktive Geräte (letzte 5 Minuten).
    pub fn live(&self, now: u64, keep: &dyn Fn(&str) -> bool) -> Live {
        let min = (now / 60).saturating_sub(ACTIVE_MIN - 1);
        let p = self.pulse.lock().unwrap();
        let (mut total, mut active) = (0u64, vec![]);
        for (dev, q) in p.iter() {
            if !keep(dev) {
                continue;
            }
            let n: u64 = q
                .iter()
                .filter(|(m, _)| *m >= min)
                .map(|(_, n)| *n as u64)
                .sum();
            if n > 0 {
                total += n;
                active.push(dev.clone());
            }
        }
        active.sort();
        Live {
            per_min: total as f64 / ACTIVE_MIN as f64,
            active,
        }
    }

    /// Die letzten 24 Stunden (rollierend, älteste zuerst) nur für Geräte, für die `keep` wahr ist.
    pub fn series_scoped(&self, now: u64, keep: &dyn Fn(&str) -> bool) -> Vec<Point> {
        let g = self.days.lock().unwrap();
        let mut out: Vec<Point> = vec![];
        for i in (0..24u64).rev() {
            let ts = now.saturating_sub(i * 3600);
            let key = date_string(ts);
            let h = hour_of(ts);
            let (mut q, mut b) = (0u64, 0u64);
            if let Some(day) = g.get(&key) {
                for (name, x) in &day.dev {
                    if keep(name) {
                        q += x.hq.get(h).copied().unwrap_or(0) as u64;
                        b += x.hb.get(h).copied().unwrap_or(0) as u64;
                    }
                }
            }
            out.push(Point {
                label: format!("{}.{}. {h:02}:00", &key[8..10], &key[5..7]),
                q,
                blocked: b,
                ..Default::default()
            });
        }
        out
    }

    /// Ein geblockter Werbe-/Tracker-Treffer (zusätzlich zu `record`), für Gerät und Profil.
    pub fn note_ads(&self, now: u64, device: Option<&str>, profile: &str) {
        let mut g = self.days.lock().unwrap();
        let d = g.entry(date_string(now)).or_default();
        d.ads += 1;
        bump(&mut d.ads_prof, profile);
        d.dev
            .entry(device.unwrap_or("(ohne Namen)").to_string())
            .or_default()
            .ads += 1;
    }

    pub fn record_upstream_error(&self, now: u64) {
        let mut g = self.days.lock().unwrap();
        let d = g.entry(date_string(now)).or_default();
        d.upstream_errors += 1;
        hour_mut(d, now).errors += 1;
    }

    pub fn record_refresh_error(&self, now: u64) {
        self.days
            .lock()
            .unwrap()
            .entry(date_string(now))
            .or_default()
            .refresh_errors += 1;
    }

    /// Antwortzeit einer beantworteten Anfrage: `cache` = aus dem Cache, sonst vom Upstream.
    pub fn record_time(&self, now: u64, device: Option<&str>, cache: bool, micros: u64) {
        let mut g = self.days.lock().unwrap();
        let day = g.entry(date_string(now)).or_default();
        {
            let x = day
                .dev
                .entry(device.unwrap_or("(ohne Namen)").to_string())
                .or_default();
            if x.hist.len() < BUCKETS {
                x.hist.resize(BUCKETS, 0);
            }
            x.hist[bucket_of(micros)] += 1;
        }
        let h = hour_mut(day, now);
        let v = if cache { &mut h.cache } else { &mut h.up };
        if v.len() < BUCKETS {
            v.resize(BUCKETS, 0);
        }
        v[bucket_of(micros)] += 1;
    }

    /// Geräte der letzten `days` Tage, zusammengefasst; `today` = nur heute.
    pub fn devices(&self, now: u64, days: u64) -> HashMap<String, DevAgg> {
        let g = self.days.lock().unwrap();
        let today = date_string(now);
        let mut out: HashMap<String, DevAgg> = HashMap::new();
        for i in 0..days {
            let key = date_string(now.saturating_sub(i * 86400));
            let Some(day) = g.get(&key) else { continue };
            for (name, x) in &day.dev {
                let a = out.entry(name.clone()).or_default();
                a.q += x.q as u64;
                a.blocked += x.blocked as u64;
                a.ads += x.ads as u64;
                a.doh += x.doh as u64;
                a.dot += x.dot as u64;
                a.doq += x.doq as u64;
                a.dns += x.dns as u64;
                if key == today {
                    a.today = x.q as u64;
                }
                a.last = a.last.max(x.last);
                hist_add(&mut a.hist, &x.hist);
            }
        }
        out
    }

    /// Zeitverlauf: 1 Tag = die letzten 24 Stunden (rollierend), bis 7 Tage stündlich, darüber täglich.
    /// Älteste zuerst. Leere Punkte am Anfang entfallen (die Achse beginnt bei der ersten Stunde mit Daten).
    pub fn series(&self, now: u64, days: u64) -> Vec<Point> {
        let g = self.days.lock().unwrap();
        let hour_point = |ts: u64| {
            let key = date_string(ts);
            let h = hour_of(ts);
            let x = g
                .get(&key)
                .and_then(|d| d.hours.get(h))
                .cloned()
                .unwrap_or_default();
            Point {
                label: format!("{}.{}. {h:02}:00", &key[8..10], &key[5..7]),
                q: x.q as u64,
                blocked: x.blocked as u64,
                errors: x.errors as u64,
                cache: x.cache,
                up: x.up,
            }
        };
        let mut out: Vec<Point> = vec![];
        if days <= 1 {
            for i in (0..24u64).rev() {
                out.push(hour_point(now.saturating_sub(i * 3600)));
            }
        } else if days <= 7 {
            let cur = hour_of(now) as u64;
            // Von (days-1) Tage vor heute 00:00 bis zur aktuellen Stunde.
            let total = (days - 1) * 24 + cur + 1;
            for i in (0..total).rev() {
                out.push(hour_point(now.saturating_sub(i * 3600)));
            }
        } else {
            for back in (0..days).rev() {
                let key = date_string(now.saturating_sub(back * 86400));
                let mut p = Point {
                    label: format!("{}.{}.", &key[8..10], &key[5..7]),
                    ..Default::default()
                };
                for x in g.get(&key).map(|d| d.hours.as_slice()).unwrap_or(&[]) {
                    p.q += x.q as u64;
                    p.blocked += x.blocked as u64;
                    p.errors += x.errors as u64;
                    hist_add(&mut p.cache, &x.cache);
                    hist_add(&mut p.up, &x.up);
                }
                out.push(p);
            }
        }
        let empty = |p: &Point| p.q == 0 && p.errors == 0 && p.cache.is_empty() && p.up.is_empty();
        let first = out
            .iter()
            .position(|p| !empty(p))
            .unwrap_or(out.len().saturating_sub(1));
        out.drain(..first);
        out
    }

    /// Antwortzeit-Eimer (Cache, Upstream) der letzten `days` Kalendertage inklusive heute.
    pub fn latency_hists(&self, now: u64, days: u64) -> (Vec<u32>, Vec<u32>) {
        let g = self.days.lock().unwrap();
        let (mut c, mut u) = (vec![], vec![]);
        for i in 0..days {
            if let Some(d) = g.get(&date_string(now.saturating_sub(i * 86400))) {
                for h in &d.hours {
                    hist_add(&mut c, &h.cache);
                    hist_add(&mut u, &h.up);
                }
            }
        }
        (c, u)
    }

    /// Eine abgelaufene Antwort wurde ausgeliefert (Serve-Stale).
    pub fn record_stale(&self, now: u64) {
        self.days
            .lock()
            .unwrap()
            .entry(date_string(now))
            .or_default()
            .stale_served += 1;
    }

    /// Ein Eintrag wurde im Hintergrund erneuert (Prefetch).
    pub fn record_prefetch(&self, now: u64) {
        self.days
            .lock()
            .unwrap()
            .entry(date_string(now))
            .or_default()
            .prefetches += 1;
    }

    /// Summe der letzten `days` Tage inklusive heute.
    pub fn summary(&self, now: u64, days: u64) -> Day {
        let g = self.days.lock().unwrap();
        let mut out = Day::default();
        for i in 0..days {
            if let Some(d) = g.get(&date_string(now.saturating_sub(i * 86400))) {
                out.total += d.total;
                out.blocked += d.blocked;
                out.cache_hits += d.cache_hits;
                out.upstream_errors += d.upstream_errors;
                out.refresh_errors += d.refresh_errors;
                out.stale_served += d.stale_served;
                out.prefetches += d.prefetches;
                out.ads += d.ads;
                merge(&mut out.ads_prof, &d.ads_prof);
                merge(&mut out.top_blocked, &d.top_blocked);
                merge(&mut out.top_allowed, &d.top_allowed);
                merge(&mut out.devices, &d.devices);
            }
        }
        out
    }

    /// Alle Zahlen löschen (auch die Datei).
    pub fn clear(&self) -> Result<(), String> {
        self.days.lock().unwrap().clear();
        self.save()
    }

    /// Zahlen zu diesen Geräten (interne Kennungen) und Profilen aus allen Tagen entfernen und sichern. Die
    /// Gesamtzähler (Anfragen, Blocks, Ranglisten) haben keine Zuordnung und bleiben.
    pub fn forget(&self, devices: &[String], profiles: &[String]) -> Result<(), String> {
        for d in self.days.lock().unwrap().values_mut() {
            for n in devices {
                d.dev.remove(n);
                d.devices.remove(n);
            }
            for p in profiles {
                d.ads_prof.remove(p);
            }
        }
        self.save()
    }

    /// Tage älter als `keep_days` entfernen.
    pub fn prune(&self, now: u64, keep_days: u64) {
        let cutoff = date_string(now.saturating_sub(keep_days * 86400));
        self.days
            .lock()
            .unwrap()
            .retain(|day, _| day.as_str() >= cutoff.as_str());
    }

    /// Atomar sichern (tmp + rename).
    pub fn save(&self) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let text = serde_json::to_string(&*self.days.lock().unwrap()).map_err(|e| e.to_string())?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }
}

/// Die `n` größten Einträge, bei Gleichstand alphabetisch.
pub fn top(m: &HashMap<String, u64>, n: usize) -> Vec<(String, u64)> {
    let mut v: Vec<_> = m.iter().map(|(k, c)| (k.clone(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_766_131_200; // 2025-12-19 00:00 UTC

    #[test]
    fn counts_summary_prune_persist() {
        let p = std::env::temp_dir().join(format!("ostrich-stats-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let s = Stats::open(Some(p.clone()));
        s.record(T, Some("tv"), "DoH", "ads.com", true, false);
        s.record(T + 5, Some("tv"), "DoH", "ads.com", true, false);
        s.record(T + 9, None, "DoH", "ok.com", false, true);
        s.record(T - 86400, Some("tv"), "DoH", "ok.com", false, false); // gestern
        s.record_upstream_error(T);
        let today = s.summary(T, 1);
        assert_eq!(
            (
                today.total,
                today.blocked,
                today.cache_hits,
                today.upstream_errors
            ),
            (3, 2, 1, 1)
        );
        assert_eq!(top(&today.top_blocked, 5), vec![("ads.com".to_string(), 2)]);
        let two = s.summary(T, 2);
        assert_eq!(two.total, 4);
        assert_eq!(two.top_allowed["ok.com"], 2);
        assert_eq!(two.devices["tv"], 3);
        s.save().unwrap();
        let again = Stats::open(Some(p.clone()));
        assert_eq!(again.summary(T, 2), two);
        again.prune(T, 0);
        assert_eq!(again.summary(T, 2).total, 3);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn top_list_is_capped() {
        let s = Stats::open(None);
        for i in 0..(TOP_CAP + 50) {
            s.record(T, None, "DoH", &format!("d{i}.com"), true, false);
        }
        let d = s.summary(T, 1);
        assert_eq!(d.top_blocked.len(), TOP_CAP);
        assert_eq!(d.total as usize, TOP_CAP + 50);
    }

    #[test]
    fn quantile_und_buckets() {
        let mut h = vec![0u32; BUCKETS];
        h[bucket_of(300)] += 90; // 250..500 µs
        h[bucket_of(150_000)] += 10; // 100..250 ms
        let med = quantile_us(&h, 0.5).unwrap();
        assert!((250..=500).contains(&med));
        let p95 = quantile_us(&h, 0.95).unwrap();
        assert!((100_000..=250_000).contains(&p95));
        assert_eq!(quantile_us(&[0; BUCKETS], 0.5), None);
    }

    #[test]
    fn verlauf_rollierend_stuendlich_und_taeglich() {
        let s = Stats::open(None);
        let t = T + 3600 * 5;
        s.record(t, None, "DoH", "a.com", false, true);
        s.record_time(t, None, true, 300);
        s.record(t + 1, None, "DoH", "b.com", true, false);
        let now = T + 3600 * 6;
        // Heute: letzte 24 Stunden, leere Stunden am Anfang entfallen.
        let h = s.series(now, 1);
        assert_eq!(h.len(), 2); // Stunde mit Daten und die danach
        assert_eq!((h[0].q, h[0].blocked), (2, 1));
        assert_eq!(h[0].cache.iter().sum::<u32>(), 1);
        // 7 Tage: ebenfalls erst ab der ersten Stunde mit Daten.
        assert_eq!(s.series(now, 7).len(), 2);
        // 30 Tage: täglich, bis zum ersten Tag mit Daten.
        let d = s.series(now, 30);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].q, 2);
        let (c, u) = s.latency_hists(now, 1);
        assert_eq!((c.iter().sum::<u32>(), u.iter().sum::<u32>()), (1, 0));
    }
}

#[cfg(test)]
mod dev_tests {
    #[test]
    fn zuruecksetzen() {
        let s = super::Stats::open(None);
        s.record(1_800_000_000, Some("a"), "DoH", "x.de", false, false);
        assert_eq!(s.devices(1_800_000_000, 7).len(), 1);
        s.clear().unwrap();
        assert!(s.devices(1_800_000_000, 7).is_empty());
    }

    use super::*;

    #[test]
    fn geraete_summe() {
        let s = Stats::open(None);
        let now = 1_800_000_000;
        s.record(now, Some("a"), "DoH", "x.de", false, false);
        s.record(now, Some("a"), "DoT", "y.de", true, false);
        s.record(now, Some("b"), "DoH", "x.de", false, true);
        let d = s.devices(now, 7);
        assert_eq!(d["a"].q, 2);
        assert_eq!(d["a"].blocked, 1);
        assert_eq!((d["a"].doh, d["a"].dot), (1, 1));
        assert_eq!(d["b"].today, 1);
    }

    #[test]
    fn vergessen_entfernt_geraete_und_profilzaehler() {
        let s = Stats::open(None);
        const NOW: u64 = 1_800_000_000;
        s.record(NOW, Some("a1"), "DoH", "ads.com", true, false);
        s.record(NOW, Some("t1"), "DoH", "ok.com", false, false);
        s.note_ads(NOW, Some("a1"), "anna");
        s.note_ads(NOW, Some("t1"), "tom");
        s.forget(&["a1".into()], &["anna".into()]).unwrap();
        let dev = s.devices(NOW, 1);
        assert!(!dev.contains_key("a1") && dev.contains_key("t1"));
        let day = s.summary(NOW, 1);
        assert!(!day.devices.contains_key("a1") && day.devices.contains_key("t1"));
        assert!(!day.ads_prof.contains_key("anna") && day.ads_prof.contains_key("tom"));
    }
}
