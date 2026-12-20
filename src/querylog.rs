//! Query-Log: RAM-Ringpuffer (für die Live-Ansicht) + SQLite (`logdb`, durchsuchbar, Retention).
//! `record` liegt im DNS-Pfad und tut nur Speicherarbeit; ein Hintergrundtask schreibt gebündelt (`flush`).
use crate::logdb::{LogDb, LogStore, Query, Row};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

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
    store: Arc<dyn LogStore>,
    inner: Mutex<Inner>,
}

impl QueryLog {
    /// `db`: Pfad der Log-Datenbank (wird beim ersten Schreiben angelegt).
    pub fn new(mode: LogMode, ring_cap: usize, db: PathBuf) -> Self {
        Self::with_store(mode, ring_cap, Arc::new(LogDb::new(db)))
    }

    pub fn with_store(mode: LogMode, ring_cap: usize, store: Arc<dyn LogStore>) -> Self {
        Self {
            mode: AtomicU8::new(mode as u8),
            ring_cap,
            store,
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
        // Lässt sich nicht schreiben (Platte voll, keine Rechte), darf der Rest nicht ewig wachsen.
        if g.pending.len() >= PENDING_MAX {
            g.pending.drain(..PENDING_MAX / 10);
        }
        g.pending.push(ev);
    }

    /// Neueste zuerst, nur aus dem RAM-Ring.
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

    /// Schreibt ausstehende Events in einer Transaktion in die Datenbank. Bei einem Fehler bleiben sie
    /// ausstehend (begrenzt durch `PENDING_MAX`) und der nächste Flush versucht es erneut.
    pub fn flush(&self) -> Result<usize, String> {
        let pending = std::mem::take(&mut self.inner.lock().unwrap().pending);
        if pending.is_empty() {
            return Ok(0);
        }
        if let Err(e) = self.store.append(&pending) {
            let mut g = self.inner.lock().unwrap();
            let newer = std::mem::take(&mut g.pending);
            g.pending = pending;
            g.pending.extend(newer);
            if g.pending.len() > PENDING_MAX {
                let cut = g.pending.len() - PENDING_MAX;
                g.pending.drain(..cut);
            }
            return Err(e);
        }
        Ok(pending.len())
    }

    /// Sucht im gespeicherten Log (neueste zuerst). Schreibt vorher alles Ausstehende, damit nichts fehlt.
    pub fn search(&self, q: &Query) -> Result<Vec<Row>, String> {
        let _ = self.flush();
        self.store.search(q)
    }

    /// Alles löschen: RAM-Puffer, noch nicht geschriebene Einträge und die Datenbank. Gibt die Zahl der
    /// gelöschten Zeilen zurück.
    pub fn clear(&self) -> usize {
        {
            let mut g = self.inner.lock().unwrap();
            g.ring.clear();
            g.pending.clear();
        }
        self.store.clear().unwrap_or(0)
    }

    /// Löscht alles zu diesen Geräten: RAM-Puffer, noch nicht geschriebene Einträge und die Datenbank.
    /// Gibt die Zahl der gelöschten Zeilen in der Datenbank zurück.
    pub fn forget_devices(&self, names: &[String]) -> usize {
        let hit = |e: &Event| e.device.as_ref().is_some_and(|d| names.contains(d));
        {
            let mut g = self.inner.lock().unwrap();
            g.ring.retain(|e| !hit(e));
            g.pending.retain(|e| !hit(e));
        }
        self.store.delete_devices(names).unwrap_or(0)
    }

    /// Löscht Einträge, die älter als `days` Tage sind.
    pub fn prune(&self, now: u64, days: u64) -> usize {
        self.store
            .prune(now.saturating_sub(days.saturating_mul(86400)))
            .unwrap_or(0)
    }

    /// (Zeilen, Bytes) der Log-Datenbank.
    pub fn disk_stats(&self) -> (u64, u64) {
        self.store.stats().unwrap_or((0, 0))
    }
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
        "{{\"ts\":{},\"device\":{},\"qname\":\"{}\",\"qtype\":\"{}\",\"action\":\"{}\",\"reason\":\"{}\",\"proto\":\"{}\",\"src\":\"{}\",\"ms\":{},\"ttl\":{},\"rcode\":\"{}\",\"answer\":\"{}\",\"place\":\"{}\",\"list\":\"{}\"}}",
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
        esc(&e.detail.place),
        esc(&e.detail.list)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logdb::Scope;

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
    fn flush_schreibt_in_die_datenbank_prune_und_clear() {
        let dir = std::env::temp_dir().join(format!(
            "ostrich-ql-{}",
            now_secs() ^ u64::from(std::process::id())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let l = QueryLog::new(LogMode::Alles, 10, dir.join("log.db"));
        let t = 1_766_131_200;
        l.record(ev(t, "a.com", false));
        assert_eq!(l.flush().unwrap(), 1);
        l.record(ev(t + 1, "b\"x.com", true));
        // search schreibt Ausstehendes selbst
        let all = l.search(&Query::default()).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].1.qname, "b\"x.com");
        assert!(all[0].1.blocked && all[0].1.reason == "liste");
        let blocked = l
            .search(&Query {
                blocked: Some(true),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(blocked.len(), 1);
        let by_text = l
            .search(&Query {
                text: "A.COM".into(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_text.len(), 1);
        // Seitenwechsel
        let page2 = l
            .search(&Query {
                before: all[0].0,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].1.qname, "a.com");
        // Retention: 7 Tage später bleibt der Eintrag, 9 Tage später nicht
        assert_eq!(l.prune(t + 7 * 86400, 7), 0);
        assert_eq!(l.prune(t + 9 * 86400, 7), 2);
        l.record(ev(t, "c.com", false));
        assert_eq!(l.flush().unwrap(), 1);
        assert_eq!(l.clear(), 1);
        assert!(l.search(&Query::default()).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn suche_beachtet_den_sichtbereich() {
        let dir = std::env::temp_dir().join(format!(
            "ostrich-ql2-{}",
            now_secs() ^ u64::from(std::process::id())
        ));
        let l = QueryLog::new(LogMode::Alles, 0, dir.join("log.db"));
        let mut a = ev(10, "a.com", false);
        a.device = Some("anna1".into());
        let mut b = ev(11, "b.com", false);
        b.device = Some("bob1".into());
        let mut n = ev(12, "n.com", false);
        n.device = None;
        for e in [a, b, n] {
            l.record(e);
        }
        let names = |s: Scope| {
            l.search(&Query {
                scope: s,
                ..Default::default()
            })
            .unwrap()
            .into_iter()
            .map(|r| r.1.qname)
            .collect::<Vec<_>>()
        };
        assert_eq!(names(Scope::All { hidden: vec![] }).len(), 3);
        assert_eq!(
            names(Scope::All {
                hidden: vec!["bob1".into()]
            }),
            ["n.com", "a.com"]
        );
        assert_eq!(names(Scope::Devices(vec!["anna1".into()])), ["a.com"]);
        assert!(names(Scope::Devices(vec![])).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
