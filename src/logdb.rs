//! Query-Log in SQLite (`data/log.db`): eine Tabelle mit Indizes für Zeit und Gerät, durchsuchbar.
//!
//! Geschrieben wird gebündelt (eine Transaktion je Flush, nie im DNS-Pfad). Die Schnittstelle ist `LogStore`,
//! damit später eine Postgres- oder ClickHouse-Umsetzung daneben passt.
use crate::querylog::{Detail, Event};
use flate2::read::MultiGzDecoder;
use rusqlite::{Connection, params, params_from_iter, types::Value as Sql};
use std::collections::HashMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Wer sucht, und damit was er sehen darf.
#[derive(Debug, Clone)]
pub enum Scope {
    /// Alles außer den Geräten in der Liste (Admin: Geräte, deren Nutzer das Log nicht teilt).
    All { hidden: Vec<String> },
    /// Nur diese Geräte (Nutzer: Geräte der eigenen Profile). Einträge ohne Gerät sind dann nie sichtbar.
    Devices(Vec<String>),
}

/// Suchanfrage. Leere Felder filtern nicht.
#[derive(Debug, Clone)]
pub struct Query {
    pub scope: Scope,
    /// Teil der Domain (ohne Beachtung der Groß-/Kleinschreibung).
    pub text: String,
    /// Genau dieses Gerät (interne Kennung).
    pub device: String,
    /// Weitere Geräte, deren Anzeigename zum Suchtext passt (die Suche nennt auch Labels).
    pub device_like: Vec<String>,
    pub blocked: Option<bool>,
    /// Nur Einträge ab dieser Zeit (Unix-Sekunden), 0 = alle.
    pub since: u64,
    /// Nur Einträge mit kleinerer Zeilennummer (Seitenwechsel), 0 = von vorn.
    pub before: i64,
    pub limit: usize,
}

impl Default for Query {
    fn default() -> Self {
        Self {
            scope: Scope::All { hidden: vec![] },
            text: String::new(),
            device: String::new(),
            device_like: vec![],
            blocked: None,
            since: 0,
            before: 0,
            limit: 200,
        }
    }
}

/// Treffer: Eintrag samt Zeilennummer (für `Query::before`).
pub type Row = (i64, Event);

pub trait LogStore: Send + Sync {
    fn append(&self, events: &[Event]) -> Result<(), String>;
    /// Neueste zuerst.
    fn search(&self, q: &Query) -> Result<Vec<Row>, String>;
    /// Löscht Einträge vor `cutoff` (Unix-Sekunden), gibt die Zahl zurück.
    fn prune(&self, cutoff: u64) -> Result<usize, String>;
    fn clear(&self) -> Result<usize, String>;
    /// Löscht alle Einträge dieser Geräte (interne Kennungen), gibt die Zahl zurück.
    fn delete_devices(&self, names: &[String]) -> Result<usize, String>;
    /// (Zeilen, Bytes auf der Platte)
    fn stats(&self) -> Result<(u64, u64), String>;
}

pub struct LogDb {
    path: PathBuf,
    conn: Mutex<Option<Connection>>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS log (
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, device TEXT, qname TEXT NOT NULL, qtype TEXT NOT NULL,
    blocked INTEGER NOT NULL, reason TEXT NOT NULL, proto TEXT NOT NULL, src TEXT NOT NULL,
    ms INTEGER NOT NULL, ttl INTEGER NOT NULL, rcode TEXT NOT NULL, answer TEXT NOT NULL,
    place TEXT NOT NULL, list TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS log_ts ON log (ts);
CREATE INDEX IF NOT EXISTS log_device_ts ON log (device, ts);
CREATE INDEX IF NOT EXISTS log_blocked_ts ON log (blocked, ts);
";

fn err(e: impl std::fmt::Display) -> String {
    format!("Log-Datenbank: {e}")
}

/// Texte aus der Datenbank als `&'static str` (Event hält nur feste Werte). Die Menge ist klein und endlich
/// (Gründe, Protokolle, Antwortcodes), jeder Wert wird nur einmal angelegt.
fn intern(s: &str) -> &'static str {
    static MAP: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    if s.is_empty() {
        return "";
    }
    let mut m = MAP.get_or_init(Default::default).lock().unwrap();
    if let Some(v) = m.get(s) {
        return v;
    }
    let v: &'static str = Box::leak(s.to_string().into_boxed_str());
    m.insert(s.to_string(), v);
    v
}

impl LogDb {
    /// Öffnet erst beim ersten Zugriff (oder mit `init`).
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            conn: Mutex::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn with<R>(&self, f: impl FnOnce(&mut Connection) -> Result<R, String>) -> Result<R, String> {
        let mut g = self.conn.lock().unwrap();
        if g.is_none() {
            let c = crate::sqlite::connect(&self.path)?;
            c.execute_batch(SCHEMA).map_err(err)?;
            *g = Some(c);
        }
        f(g.as_mut().unwrap())
    }

    /// Öffnet die Datenbank jetzt (Fehler früh melden) und übernimmt alte Tagesdateien `log-*.ndjson.gz` aus
    /// `legacy_dir`. Übernommene Dateien heißen danach `…ndjson.gz.imported`. Gibt die Zahl der Einträge zurück.
    pub fn init(&self, legacy_dir: &Path) -> Result<usize, String> {
        self.with(|_| Ok(()))?;
        let Ok(rd) = std::fs::read_dir(legacy_dir) else {
            return Ok(0);
        };
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("log-") && n.ends_with(".ndjson.gz"))
            })
            .collect();
        files.sort();
        let mut total = 0;
        for f in files {
            let events = read_legacy(&f)?;
            total += events.len();
            self.append(&events)?;
            let mut to = f.clone().into_os_string();
            to.push(".imported");
            std::fs::rename(&f, &to).map_err(|e| format!("{f:?}: {e}"))?;
        }
        Ok(total)
    }
}

/// Eine alte Tagesdatei (NDJSON, gzip-Member) lesen. Kaputte Zeilen werden übersprungen.
fn read_legacy(path: &Path) -> Result<Vec<Event>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{path:?}: {e}"))?;
    let mut out = vec![];
    for line in std::io::BufReader::new(MultiGzDecoder::new(f)).lines() {
        let Ok(line) = line else { break };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
        out.push(Event {
            ts: v["ts"].as_u64().unwrap_or(0),
            device: v["device"].as_str().map(str::to_string),
            qname: s("qname"),
            qtype: s("qtype"),
            blocked: v["action"] == "block",
            reason: intern(&s("reason")),
            detail: Detail {
                proto: intern(&s("proto")),
                src: intern(&s("src")),
                ms: v["ms"].as_u64().unwrap_or(0) as u32,
                ttl: v["ttl"].as_u64().unwrap_or(0) as u32,
                rcode: intern(&s("rcode")),
                answer: s("answer"),
                place: s("place"),
                list: s("list"),
            },
        });
    }
    Ok(out)
}

impl LogStore for LogDb {
    fn append(&self, events: &[Event]) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }
        self.with(|c| {
            let tx = c.transaction().map_err(err)?;
            {
                let mut st = tx
                    .prepare_cached(
                        "INSERT INTO log (ts, device, qname, qtype, blocked, reason, proto, src, ms, ttl, rcode, answer, place, list)
                         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                    )
                    .map_err(err)?;
                for e in events {
                    let d = &e.detail;
                    st.execute(params![
                        e.ts as i64,
                        e.device,
                        e.qname,
                        e.qtype,
                        e.blocked,
                        e.reason,
                        d.proto,
                        d.src,
                        d.ms,
                        d.ttl,
                        d.rcode,
                        d.answer,
                        d.place,
                        d.list
                    ])
                    .map_err(err)?;
                }
            }
            tx.commit().map_err(err)
        })
    }

    fn search(&self, q: &Query) -> Result<Vec<Row>, String> {
        let mut sql = String::from(
            "SELECT id, ts, device, qname, qtype, blocked, reason, proto, src, ms, ttl, rcode, answer, place, list FROM log WHERE 1=1",
        );
        let mut args: Vec<Sql> = vec![];
        let in_list = |names: &[String], args: &mut Vec<Sql>| {
            for n in names {
                args.push(Sql::Text(n.clone()));
            }
            vec!["?"; names.len()].join(",")
        };
        match &q.scope {
            Scope::All { hidden } if !hidden.is_empty() => {
                sql.push_str(" AND (device IS NULL OR device NOT IN (");
                sql.push_str(&in_list(hidden, &mut args));
                sql.push_str("))");
            }
            Scope::All { .. } => {}
            Scope::Devices(d) if d.is_empty() => sql.push_str(" AND 0"),
            Scope::Devices(d) => {
                sql.push_str(" AND device IN (");
                sql.push_str(&in_list(d, &mut args));
                sql.push(')');
            }
        }
        if !q.device.is_empty() {
            sql.push_str(" AND device = ?");
            args.push(Sql::Text(q.device.clone()));
        }
        if !q.text.is_empty() {
            sql.push_str(" AND (instr(lower(qname), ?) > 0 OR instr(lower(device), ?) > 0");
            args.push(Sql::Text(q.text.to_lowercase()));
            args.push(Sql::Text(q.text.to_lowercase()));
            if !q.device_like.is_empty() {
                sql.push_str(" OR device IN (");
                sql.push_str(&in_list(&q.device_like, &mut args));
                sql.push(')');
            }
            sql.push(')');
        }
        if let Some(b) = q.blocked {
            sql.push_str(" AND blocked = ?");
            args.push(Sql::Integer(i64::from(b)));
        }
        if q.since > 0 {
            sql.push_str(" AND ts >= ?");
            args.push(Sql::Integer(q.since as i64));
        }
        if q.before > 0 {
            sql.push_str(" AND id < ?");
            args.push(Sql::Integer(q.before));
        }
        sql.push_str(" ORDER BY id DESC LIMIT ?");
        args.push(Sql::Integer(q.limit.clamp(1, 100_000) as i64));
        self.with(|c| {
            let mut st = c.prepare(&sql).map_err(err)?;
            let rows = st
                .query_map(params_from_iter(args), |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        Event {
                            ts: r.get::<_, i64>(1)? as u64,
                            device: r.get(2)?,
                            qname: r.get(3)?,
                            qtype: r.get(4)?,
                            blocked: r.get(5)?,
                            reason: intern(&r.get::<_, String>(6)?),
                            detail: Detail {
                                proto: intern(&r.get::<_, String>(7)?),
                                src: intern(&r.get::<_, String>(8)?),
                                ms: r.get(9)?,
                                ttl: r.get(10)?,
                                rcode: intern(&r.get::<_, String>(11)?),
                                answer: r.get(12)?,
                                place: r.get(13)?,
                                list: r.get(14)?,
                            },
                        },
                    ))
                })
                .map_err(err)?;
            rows.collect::<Result<_, _>>().map_err(err)
        })
    }

    fn prune(&self, cutoff: u64) -> Result<usize, String> {
        self.with(|c| {
            c.execute("DELETE FROM log WHERE ts < ?1", [cutoff as i64])
                .map_err(err)
        })
    }

    fn clear(&self) -> Result<usize, String> {
        self.with(|c| {
            let n = c.execute("DELETE FROM log", []).map_err(err)?;
            // Platz zurückgeben und die Löschung auch aus der Datei entfernen.
            c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
                .map_err(err)?;
            Ok(n)
        })
    }

    fn delete_devices(&self, names: &[String]) -> Result<usize, String> {
        if names.is_empty() {
            return Ok(0);
        }
        self.with(|c| {
            let mut n = 0;
            for d in names {
                n += c
                    .execute("DELETE FROM log WHERE device = ?1", [d])
                    .map_err(err)?;
            }
            // Gelöschte Zeilen sollen auch nicht mehr in der Datei stehen.
            c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
                .map_err(err)?;
            Ok(n)
        })
    }

    fn stats(&self) -> Result<(u64, u64), String> {
        self.with(|c| {
            let n: i64 = c
                .query_row("SELECT COUNT(*) FROM log", [], |r| r.get(0))
                .map_err(err)?;
            let pages: i64 = c
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .map_err(err)?;
            let size: i64 = c
                .query_row("PRAGMA page_size", [], |r| r.get(0))
                .map_err(err)?;
            Ok((n as u64, (pages * size) as u64))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    #[test]
    fn alte_tagesdateien_werden_uebernommen() {
        let d = std::env::temp_dir().join(crate::auth::random_hex(8));
        let dir = d.join("log");
        std::fs::create_dir_all(&dir).unwrap();
        // Zwei gzip-Member hintereinander, dazu eine kaputte Zeile.
        let mut bytes = vec![];
        for text in [
            "{\"ts\":100,\"device\":\"pixel\",\"qname\":\"ads.example\",\"qtype\":\"A\",\"action\":\"block\",\"reason\":\"liste\",\"proto\":\"DoH\",\"src\":\"filter\",\"ms\":0,\"ttl\":0,\"rcode\":\"NXDOMAIN\",\"answer\":\"\",\"list\":\"OISD\"}\nkaputt\n",
            "{\"ts\":101,\"device\":null,\"qname\":\"ok.example\",\"qtype\":\"AAAA\",\"action\":\"allow\",\"reason\":\"\",\"proto\":\"DNS\",\"src\":\"upstream\",\"ms\":12,\"ttl\":60,\"rcode\":\"NOERROR\",\"answer\":\"1.2.3.4\",\"list\":\"\"}\n",
        ] {
            let mut e = GzEncoder::new(vec![], Compression::fast());
            e.write_all(text.as_bytes()).unwrap();
            bytes.extend(e.finish().unwrap());
        }
        let f = dir.join("log-2025-12-19.ndjson.gz");
        std::fs::write(&f, bytes).unwrap();
        let db = LogDb::new(d.join("log.db"));
        assert_eq!(db.init(&dir).unwrap(), 2);
        assert!(!f.exists() && dir.join("log-2025-12-19.ndjson.gz.imported").exists());
        let rows = db.search(&Query::default()).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1.qname, "ok.example");
        assert_eq!(rows[0].1.detail.ms, 12);
        assert_eq!(rows[1].1.detail.list, "OISD");
        assert!(rows[1].1.blocked && rows[1].1.device.as_deref() == Some("pixel"));
        // Zweiter Start importiert nichts mehr.
        assert_eq!(db.init(&dir).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn geraete_lassen_sich_aus_dem_log_loeschen() {
        let d = std::env::temp_dir().join(crate::auth::random_hex(8));
        std::fs::create_dir_all(&d).unwrap();
        let db = LogDb::new(d.join("log.db"));
        db.init(&d.join("log")).unwrap();
        let ev = |dev: &str| Event {
            ts: 100,
            device: Some(dev.into()),
            qname: "a.example".into(),
            qtype: "A".into(),
            blocked: false,
            reason: "",
            detail: Detail::default(),
        };
        db.append(&[ev("anna1"), ev("anna2"), ev("tom1")]).unwrap();
        assert_eq!(db.delete_devices(&[]).unwrap(), 0);
        assert_eq!(
            db.delete_devices(&["anna1".into(), "anna2".into()])
                .unwrap(),
            2
        );
        let rows = db.search(&Query::default()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1.device.as_deref(), Some("tom1"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
