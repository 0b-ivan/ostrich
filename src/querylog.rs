//! Query-Log: RAM-Ringpuffer (für die UI) + Tagesdatei NDJSON+gzip (Retention) + Zähler.
//! Dateien: `<dir>/log-YYYY-MM-DD.ndjson.gz`. Jeder Flush hängt ein gzip-Member an (gültig laut RFC 1952).
use flate2::{write::GzEncoder, Compression};
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogMode {
    Aus,
    Geblockt,
    Alles,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub ts: u64, // Unix-Sekunden UTC
    pub device: Option<String>,
    pub qname: String,
    pub qtype: String,
    pub blocked: bool,
    pub reason: &'static str,
}

#[derive(Debug, Default, Clone)]
pub struct Counters {
    pub total: u64,
    pub blocked: u64,
}

struct Inner {
    ring: VecDeque<Event>,
    pending: Vec<Event>,
    counters: Counters,
    top: HashMap<String, u64>,
}

pub struct QueryLog {
    mode: LogMode,
    ring_cap: usize,
    dir: PathBuf,
    inner: Mutex<Inner>,
}

const TOP_CAP: usize = 20_000;

impl QueryLog {
    pub fn new(mode: LogMode, ring_cap: usize, dir: PathBuf) -> Self {
        Self {
            mode,
            ring_cap,
            dir,
            inner: Mutex::new(Inner {
                ring: VecDeque::with_capacity(ring_cap.min(4096)),
                pending: vec![],
                counters: Counters::default(),
                top: HashMap::new(),
            }),
        }
    }

    pub fn record(&self, ev: Event) {
        let mut g = self.inner.lock().unwrap();
        // Zähler laufen immer, auch wenn das Log aus ist.
        g.counters.total += 1;
        if ev.blocked {
            g.counters.blocked += 1;
        }
        if g.top.len() < TOP_CAP || g.top.contains_key(&ev.qname) {
            *g.top.entry(ev.qname.clone()).or_insert(0) += 1;
        }
        let keep = match self.mode {
            LogMode::Aus => false,
            LogMode::Geblockt => ev.blocked,
            LogMode::Alles => true,
        };
        if !keep {
            return;
        }
        if g.ring.len() == self.ring_cap {
            g.ring.pop_front();
        }
        g.ring.push_back(ev.clone());
        g.pending.push(ev);
    }

    /// Neueste zuerst.
    pub fn recent(&self, n: usize) -> Vec<Event> {
        self.inner
            .lock()
            .unwrap()
            .ring
            .iter()
            .rev()
            .take(n)
            .cloned()
            .collect()
    }

    pub fn counters(&self) -> Counters {
        self.inner.lock().unwrap().counters.clone()
    }

    pub fn top_domains(&self, n: usize, blocked_only: bool) -> Vec<(String, u64)> {
        let g = self.inner.lock().unwrap();
        let mut v: Vec<(String, u64)> = if blocked_only {
            let mut m: HashMap<&str, u64> = HashMap::new();
            for e in g.ring.iter().filter(|e| e.blocked) {
                *m.entry(&e.qname).or_insert(0) += 1;
            }
            m.into_iter().map(|(k, c)| (k.to_string(), c)).collect()
        } else {
            g.top.iter().map(|(k, c)| (k.clone(), *c)).collect()
        };
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }

    /// Schreibt ausstehende Events als ein gzip-Member in die Datei des jeweiligen Tages.
    pub fn flush(&self) -> std::io::Result<usize> {
        let pending = std::mem::take(&mut self.inner.lock().unwrap().pending);
        if pending.is_empty() {
            return Ok(0);
        }
        std::fs::create_dir_all(&self.dir)?;
        let mut by_day: HashMap<String, Vec<&Event>> = HashMap::new();
        for e in &pending {
            by_day.entry(date_string(e.ts)).or_default().push(e);
        }
        for (day, evs) in by_day {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            for e in evs {
                enc.write_all(to_json(e).as_bytes())?;
                enc.write_all(b"\n")?;
            }
            let bytes = enc.finish()?;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dir.join(format!("log-{day}.ndjson.gz")))?;
            f.write_all(&bytes)?;
        }
        Ok(pending.len())
    }

    /// Löscht Tagesdateien, die älter als `days` Tage sind.
    pub fn prune(&self, now: u64, days: u64) -> usize {
        prune_dir(&self.dir, now, days)
    }
}

pub fn prune_dir(dir: &Path, now: u64, days: u64) -> usize {
    let cutoff = date_string(now.saturating_sub(days * 86400));
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(day) = name
                .strip_prefix("log-")
                .and_then(|r| r.strip_suffix(".ndjson.gz"))
            {
                if day < cutoff.as_str() && std::fs::remove_file(e.path()).is_ok() {
                    n += 1;
                }
            }
        }
    }
    n
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// (Jahr, Monat, Tag) aus Unix-Sekunden, UTC (Algorithmus von H. Hinnant).
fn civil(ts: u64) -> (i64, u32, u32) {
    let z = (ts / 86400) as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

pub fn date_string(ts: u64) -> String {
    let (y, m, d) = civil(ts);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn time_string(ts: u64) -> String {
    let s = ts % 86400;
    format!("{:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

pub fn to_json(e: &Event) -> String {
    format!(
        "{{\"ts\":{},\"device\":{},\"qname\":\"{}\",\"qtype\":\"{}\",\"action\":\"{}\",\"reason\":\"{}\"}}",
        e.ts,
        match &e.device {
            Some(d) => format!("\"{}\"", esc(d)),
            None => "null".into(),
        },
        esc(&e.qname),
        esc(&e.qtype),
        if e.blocked { "block" } else { "allow" },
        e.reason
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn ev(ts: u64, name: &str, blocked: bool) -> Event {
        Event {
            ts,
            device: Some("pixel".into()),
            qname: name.into(),
            qtype: "A".into(),
            blocked,
            reason: if blocked { "liste" } else { "" },
        }
    }

    #[test]
    fn dates() {
        assert_eq!(date_string(0), "1970-01-01");
        assert_eq!(date_string(1_766_131_200), "2025-12-19");
        assert_eq!(time_string(3661), "01:01:01");
    }

    #[test]
    fn ring_modes_counters() {
        let l = QueryLog::new(LogMode::Geblockt, 2, "/nonexistent".into());
        l.record(ev(1, "a.com", false));
        l.record(ev(2, "b.com", true));
        l.record(ev(3, "c.com", true));
        l.record(ev(4, "d.com", true));
        let r = l.recent(10);
        assert_eq!(
            r.iter().map(|e| e.qname.as_str()).collect::<Vec<_>>(),
            ["d.com", "c.com"]
        );
        let c = l.counters();
        assert_eq!((c.total, c.blocked), (4, 3));
        let off = QueryLog::new(LogMode::Aus, 2, "/nonexistent".into());
        off.record(ev(1, "a.com", true));
        assert!(off.recent(5).is_empty());
        assert_eq!(off.counters().total, 1);
    }

    #[test]
    fn flush_gzip_members_and_prune() {
        let dir = std::env::temp_dir().join(format!(
            "ostrich-ql-{}",
            now_secs() ^ std::process::id() as u64
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let l = QueryLog::new(LogMode::Alles, 10, dir.clone());
        let t = 1_766_131_200;
        l.record(ev(t, "a.com", false));
        assert_eq!(l.flush().unwrap(), 1);
        l.record(ev(t + 1, "b\"x.com", true));
        assert_eq!(l.flush().unwrap(), 1);
        let f = dir.join("log-2025-12-19.ndjson.gz");
        let mut s = String::new();
        flate2::read::MultiGzDecoder::new(std::fs::File::open(&f).unwrap())
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s.lines().count(), 2);
        assert!(s.contains("b\\\"x.com") && s.contains("\"action\":\"block\""));
        // Retention: 7 Tage später bleibt die Datei, 9 Tage später nicht
        assert_eq!(l.prune(t + 7 * 86400, 7), 0);
        assert_eq!(l.prune(t + 9 * 86400, 7), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
