//! Query-Log: RAM-Ringpuffer (für die UI) + Tagesdatei NDJSON+gzip (Retention) + Zähler.
//! Dateien: `<dir>/log-YYYY-MM-DD.ndjson.gz`. Jeder Flush hängt ein gzip-Member an (gültig laut RFC 1952).
use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogMode {
    Aus,
    Geblockt,
    Alles,
}

impl LogMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aus => "aus",
            Self::Geblockt => "geblockt",
            Self::Alles => "alles",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "aus" => Some(Self::Aus),
            "geblockt" => Some(Self::Geblockt),
            "alles" => Some(Self::Alles),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Event {
    pub ts: u64, // Unix-Sekunden UTC
    pub device: Option<String>,
    pub qname: String,
    pub qtype: String,
    pub blocked: bool,
    pub reason: &'static str,
    pub detail: Detail,
}

/// Zusatzangaben zu einer Anfrage für die Detailansicht. Nur im Speicher-Ring und in der Tagesdatei.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Detail {
    /// DoH, DoT oder DNS (Port 53).
    pub proto: &'static str,
    /// filter, cache, cache-veraltet oder upstream.
    pub src: &'static str,
    /// Dauer der Upstream-Anfrage in Millisekunden (0 = keine).
    pub ms: u32,
    /// Kleinste TTL der Antwort in Sekunden.
    pub ttl: u32,
    /// Antwortcode, z. B. NOERROR.
    pub rcode: &'static str,
    /// Kurzfassung der Antwort (Adressen, CNAME), gekürzt.
    pub answer: String,
    /// Ort der ersten Adresse (Stadt, Land), wenn die Karte an ist.
    pub place: String,
    /// Blockquelle: Name der Liste, Kategorie oder des Dienstes (nur bei Treffern aus Listen).
    pub list: String,
}

/// Höchstzahl noch nicht geschriebener Einträge.
const PENDING_MAX: usize = 100_000;

struct Inner {
    ring: VecDeque<Event>,
    pending: Vec<Event>,
}

pub struct QueryLog {
    mode: AtomicU8,
    ring_cap: usize,
    dir: PathBuf,
    inner: Mutex<Inner>,
}

impl QueryLog {
    pub fn new(mode: LogMode, ring_cap: usize, dir: PathBuf) -> Self {
        Self {
            mode: AtomicU8::new(mode as u8),
            ring_cap,
            dir,
            inner: Mutex::new(Inner {
                ring: VecDeque::with_capacity(ring_cap.min(4096)),
                pending: vec![],
            }),
        }
    }

    pub fn record(&self, ev: Event) {
        let mut g = self.inner.lock().unwrap();
        let keep = match self.mode() {
            LogMode::Aus => false,
            LogMode::Geblockt => ev.blocked,
            LogMode::Alles => true,
        };
        if !keep {
            return;
        }
        // `log_ring = 0` heißt: kein Puffer im RAM (früher wuchs er dann ohne Grenze).
        if self.ring_cap > 0 {
            while g.ring.len() >= self.ring_cap {
                g.ring.pop_front();
            }
            g.ring.push_back(ev.clone());
        }
        // Lässt sich nicht auf die Platte schreiben (voll, keine Rechte), darf der Rest nicht ewig wachsen.
        if g.pending.len() >= PENDING_MAX {
            g.pending.drain(..PENDING_MAX / 10);
        }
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

    pub fn mode(&self) -> LogMode {
        match self.mode.load(Ordering::Relaxed) {
            1 => LogMode::Geblockt,
            2 => LogMode::Alles,
            _ => LogMode::Aus,
        }
    }

    pub fn set_mode(&self, m: LogMode) {
        self.mode.store(m as u8, Ordering::Relaxed);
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

    /// Alles löschen: RAM-Puffer, noch nicht geschriebene Einträge und alle Tagesdateien.
    /// Gibt die Zahl der gelöschten Dateien zurück.
    pub fn clear(&self) -> usize {
        {
            let mut g = self.inner.lock().unwrap();
            g.ring.clear();
            g.pending.clear();
        }
        let mut n = 0;
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with("log-")
                    && name.ends_with(".ndjson.gz")
                    && std::fs::remove_file(e.path()).is_ok()
                {
                    n += 1;
                }
            }
        }
        n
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
                && day < cutoff.as_str()
                && std::fs::remove_file(e.path()).is_ok()
            {
                n += 1;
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
pub(crate) fn civil(ts: u64) -> (i64, u32, u32) {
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

/// Uhrzeit in der konfigurierten Zeitzone (siehe `tz`).
pub fn time_string(ts: u64) -> String {
    let s = crate::tz::local(ts) % 86400;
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
        "{{\"ts\":{},\"device\":{},\"qname\":\"{}\",\"qtype\":\"{}\",\"action\":\"{}\",\"reason\":\"{}\",\"proto\":\"{}\",\"src\":\"{}\",\"ms\":{},\"ttl\":{},\"rcode\":\"{}\",\"answer\":\"{}\",\"list\":\"{}\"}}",
        e.ts,
        match &e.device {
            Some(d) => format!("\"{}\"", esc(d)),
            None => "null".into(),
        },
        esc(&e.qname),
        esc(&e.qtype),
        if e.blocked { "block" } else { "allow" },
        e.reason,
        e.detail.proto,
        e.detail.src,
        e.detail.ms,
        e.detail.ttl,
        e.detail.rcode,
        esc(&e.detail.answer),
        esc(&e.detail.list)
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
            ..Default::default()
        }
    }

    #[test]
    fn dates() {
        assert_eq!(date_string(0), "1970-01-01");
        assert_eq!(date_string(1_766_131_200), "2025-12-19");
        assert_eq!(time_string(3661), "01:01:01");
    }

    #[test]
    fn ring_and_modes() {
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
        let off = QueryLog::new(LogMode::Aus, 2, "/nonexistent".into());
        off.record(ev(1, "a.com", true));
        assert!(off.recent(5).is_empty());
        off.set_mode(LogMode::Alles);
        off.record(ev(2, "b.com", false));
        assert_eq!(off.recent(5).len(), 1);
    }

    #[test]
    fn ring_null_haelt_nichts_im_ram_und_pending_ist_begrenzt() {
        let l = QueryLog::new(LogMode::Alles, 0, "/nonexistent".into());
        for i in 0..(PENDING_MAX as u64 + 50) {
            l.record(ev(i, "a.com", false));
        }
        assert!(l.recent(10).is_empty());
        assert!(l.inner.lock().unwrap().pending.len() <= PENDING_MAX);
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
