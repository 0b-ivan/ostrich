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
    pub stale_served: u64,
    pub prefetches: u64,
    pub top_blocked: HashMap<String, u64>,
    pub top_allowed: HashMap<String, u64>,
    pub devices: HashMap<String, u64>,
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
        self.days
            .lock()
            .unwrap()
            .entry(date_string(now))
            .or_default()
            .upstream_errors += 1;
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
}
