//! Statistik: Zähler und Top-Listen je Tag (in der konfigurierten Zeitzone, Standard UTC), alle 5 Minuten als JSON gesichert. Keine Datenbank.
use crate::querylog::date_string as utc_date;
use crate::tz::local;

/// Tag in der konfigurierten Zeitzone.
fn date_string(ts: u64) -> String {
    utc_date(local(ts))
}
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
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
    pub top_blocked: HashMap<String, u64>,
    pub top_allowed: HashMap<String, u64>,
    pub devices: HashMap<String, u64>,
    /// Stunde für Stunde (Ortszeit, 24 Einträge), für Zeitverläufe und Antwortzeiten.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hours: Vec<Hour>,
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

pub struct Stats {
    path: Option<PathBuf>,
    days: Mutex<BTreeMap<String, Day>>,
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
        }
    }

    pub fn record(&self, now: u64, device: Option<&str>, name: &str, blocked: bool, cached: bool) {
        let mut g = self.days.lock().unwrap();
        let d = g.entry(date_string(now)).or_default();
        d.total += 1;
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
    pub fn record_time(&self, now: u64, cache: bool, micros: u64) {
        let mut g = self.days.lock().unwrap();
        let h = hour_mut(g.entry(date_string(now)).or_default(), now);
        let v = if cache { &mut h.cache } else { &mut h.up };
        if v.len() < BUCKETS {
            v.resize(BUCKETS, 0);
        }
        v[bucket_of(micros)] += 1;
    }

    /// Zeitverlauf der letzten `days` Tage: bis 7 Tage stündlich, darüber täglich. Älteste zuerst, ohne
    /// Stunden, die noch nicht begonnen haben.
    pub fn series(&self, now: u64, days: u64) -> Vec<Point> {
        let g = self.days.lock().unwrap();
        let cur = hour_of(now);
        let mut out = vec![];
        for back in (0..days).rev() {
            let key = date_string(now.saturating_sub(back * 86400));
            let day = g.get(&key);
            let md = format!("{}.{}.", &key[8..10], &key[5..7]);
            let hours: &[Hour] = day.map(|d| d.hours.as_slice()).unwrap_or(&[]);
            if days <= 7 {
                for h in 0..24usize {
                    if back == 0 && h > cur {
                        break;
                    }
                    let x = hours.get(h).cloned().unwrap_or_default();
                    out.push(Point {
                        label: format!("{md} {h:02}:00"),
                        q: x.q as u64,
                        blocked: x.blocked as u64,
                        errors: x.errors as u64,
                        cache: x.cache,
                        up: x.up,
                    });
                }
            } else {
                let mut p = Point {
                    label: md,
                    ..Default::default()
                };
                for x in hours {
                    p.q += x.q as u64;
                    p.blocked += x.blocked as u64;
                    p.errors += x.errors as u64;
                    hist_add(&mut p.cache, &x.cache);
                    hist_add(&mut p.up, &x.up);
                }
                out.push(p);
            }
        }
        out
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
                merge(&mut out.top_blocked, &d.top_blocked);
                merge(&mut out.top_allowed, &d.top_allowed);
                merge(&mut out.devices, &d.devices);
            }
        }
        out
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
        s.record(T, Some("tv"), "ads.com", true, false);
        s.record(T + 5, Some("tv"), "ads.com", true, false);
        s.record(T + 9, None, "ok.com", false, true);
        s.record(T - 86400, Some("tv"), "ok.com", false, false); // gestern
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
            s.record(T, None, &format!("d{i}.com"), true, false);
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
    fn verlauf_stuendlich_und_taeglich() {
        let s = Stats::open(None);
        s.record(T + 3600 * 5, None, "a.com", false, true);
        s.record_time(T + 3600 * 5, true, 300);
        s.record(T + 3600 * 5 + 1, None, "b.com", true, false);
        let now = T + 3600 * 6;
        let h = s.series(now, 1);
        // Von 00:00 bis zur aktuellen Stunde (Ortszeit; die Zeitzone ist global).
        assert_eq!(h.len(), hour_of(now) + 1);
        let i = hour_of(T + 3600 * 5);
        assert_eq!((h[i].q, h[i].blocked), (2, 1));
        assert_eq!(h[i].cache.iter().sum::<u32>(), 1);
        let d = s.series(now, 30);
        assert_eq!(d.len(), 30);
        assert_eq!(d[29].q, 2);
    }
}
