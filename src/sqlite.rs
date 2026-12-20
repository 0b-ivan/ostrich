//! SQLite als Speicher für den Zustand (`State`). Eine Datei `ostrich.db`, WAL.
//!
//! Aufbau bewusst schlicht und für Postgres übertragbar: Sammlungen (Profile, Geräte, Nutzer, Zeitpläne) liegen
//! als eine Zeile je Eintrag mit JSON-Inhalt in `items`, alle übrigen Einstellungen als JSON je Schlüssel in
//! `settings`. Neue Felder in `State` brauchen so keine Schemaänderung. Jede Speicherung ist eine Transaktion.
use crate::state::{Backend, State};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Map, Value};
use std::path::Path;

/// Sammlungen in `State`, die zeilenweise gespeichert werden (Reihenfolge bleibt über `pos` erhalten).
const COLLECTIONS: [&str; 4] = ["profiles", "devices", "users", "schedules"];
/// Version des Tabellenaufbaus.
pub const SCHEMA_VERSION: i64 = 1;

pub struct SqliteBackend {
    conn: Connection,
}

/// Verbindung mit den Einstellungen, die für alle Zugriffe auf `ostrich.db` gelten.
pub fn connect(path: &Path) -> Result<Connection, String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{dir:?}: {e}"))?;
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("{path:?}: {e}"))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;",
    )
    .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(conn)
}

impl SqliteBackend {
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = connect(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS items (
                 kind TEXT NOT NULL, pos INTEGER NOT NULL, data TEXT NOT NULL,
                 PRIMARY KEY (kind, pos));
             CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )
        .map_err(|e| e.to_string())?;
        let v: Option<i64> = conn
            .query_row(
                "SELECT value FROM meta WHERE key='schema_version'",
                [],
                |r| r.get::<_, String>(0),
            )
            .ok()
            .and_then(|s| s.parse().ok());
        match v {
            None => {
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)",
                    [SCHEMA_VERSION.to_string()],
                )
                .map_err(|e| e.to_string())?;
            }
            Some(v) if v > SCHEMA_VERSION => {
                return Err(format!(
                    "{path:?}: Datenbank-Schema {v} ist neuer als dieses Ostrich ({SCHEMA_VERSION})"
                ));
            }
            Some(_) => {}
        }
        Ok(Self { conn })
    }
}

fn err(e: impl std::fmt::Display) -> String {
    format!("Datenbank: {e}")
}

impl Backend for SqliteBackend {
    fn load(&mut self) -> Result<Option<State>, String> {
        let initialized: bool = self
            .conn
            .query_row("SELECT 1 FROM meta WHERE key='initialized'", [], |_| Ok(()))
            .is_ok();
        if !initialized {
            return Ok(None);
        }
        let mut map = Map::new();
        let mut q = self
            .conn
            .prepare("SELECT key, value FROM settings")
            .map_err(err)?;
        for row in q
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(err)?
        {
            let (k, v) = row.map_err(err)?;
            let val = serde_json::from_str(&v).map_err(|e| format!("{k}: {e}"))?;
            map.insert(k, val);
        }
        for kind in COLLECTIONS {
            let mut q = self
                .conn
                .prepare("SELECT data FROM items WHERE kind = ?1 ORDER BY pos")
                .map_err(err)?;
            let mut list = vec![];
            for row in q
                .query_map([kind], |r| r.get::<_, String>(0))
                .map_err(err)?
            {
                list.push(
                    serde_json::from_str(&row.map_err(err)?).map_err(|e| format!("{kind}: {e}"))?,
                );
            }
            map.insert(kind.into(), Value::Array(list));
        }
        serde_json::from_value(Value::Object(map))
            .map(Some)
            .map_err(|e| format!("Zustand: {e}"))
    }

    fn save(&mut self, st: &State) -> Result<(), String> {
        let Value::Object(mut map) = serde_json::to_value(st).map_err(err)? else {
            return Err("Zustand ist kein Objekt".into());
        };
        let tx = self.conn.transaction().map_err(err)?;
        tx.execute("DELETE FROM items", []).map_err(err)?;
        for kind in COLLECTIONS {
            let Some(Value::Array(list)) = map.remove(kind) else {
                continue;
            };
            for (i, item) in list.iter().enumerate() {
                tx.execute(
                    "INSERT INTO items (kind, pos, data) VALUES (?1, ?2, ?3)",
                    params![kind, i as i64, item.to_string()],
                )
                .map_err(err)?;
            }
        }
        tx.execute("DELETE FROM settings", []).map_err(err)?;
        for (k, v) in &map {
            tx.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)",
                params![k, v.to_string()],
            )
            .map_err(err)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('initialized', '1')",
            [],
        )
        .map_err(err)?;
        tx.commit().map_err(err)
    }
}
