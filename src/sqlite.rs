//! SQLite als Speicher für den Zustand (`State`). Eine Datei `ostrich.db`, WAL.
//!
//! Echte Tabellen mit Schlüsseln: `profiles`, `devices`, `users`, `schedules`, je Profil `profile_rules`,
//! `profile_lists`, `profile_categories`, `profile_services`, `profile_timings`. Fremdschlüssel halten die
//! Verweise zusammen (Gerät → Profil, Profil → Besitzer), `UNIQUE` verhindert doppelte Namen und Regeln.
//! Einzelwerte (Upstream, Log, SSO …) stehen als JSON je Schlüssel in `settings`; sie haben keine Beziehungen.
//! Jede Speicherung ist eine Transaktion über den ganzen Zustand (er ist klein), der Rest des Programms
//! kennt nur `state::Backend`.
use crate::safesearch::SafeSearch;
use crate::state::{
    Backend, DeviceKey, ListSrc, Profile, Rule, RuleKind, STANDARD, Schedule, State, Timing, User,
};
use rusqlite::{Connection, OpenFlags, Transaction, params};
use serde_json::{Map, Value};
use std::path::Path;

/// Version des Tabellenaufbaus.
pub const SCHEMA_VERSION: i64 = 6;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dismissed (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY, pos INTEGER NOT NULL, name TEXT NOT NULL,
    days INTEGER NOT NULL, from_min INTEGER NOT NULL, to_min INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, pos INTEGER NOT NULL, hash TEXT NOT NULL, share_log INTEGER NOT NULL,
    oidc TEXT NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL,
    max_profiles INTEGER NOT NULL, max_devices INTEGER NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0,
    lang TEXT NOT NULL DEFAULT '');
CREATE UNIQUE INDEX IF NOT EXISTS users_oidc ON users (oidc) WHERE oidc <> '';
CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY, pos INTEGER NOT NULL, name TEXT NOT NULL,
    owner TEXT REFERENCES users (id) ON DELETE SET NULL, kid INTEGER NOT NULL,
    rebinding INTEGER, ss_google INTEGER NOT NULL, ss_bing INTEGER NOT NULL,
    ss_duckduckgo INTEGER NOT NULL, ss_youtube INTEGER NOT NULL, upstream TEXT, upstream_fallback TEXT,
    cname_guard INTEGER, idn_guard INTEGER);
CREATE INDEX IF NOT EXISTS profiles_owner ON profiles (owner);
CREATE TABLE IF NOT EXISTS devices (
    name TEXT PRIMARY KEY, pos INTEGER NOT NULL, hash TEXT NOT NULL, created INTEGER NOT NULL,
    profile TEXT NOT NULL REFERENCES profiles (id), label TEXT NOT NULL DEFAULT '',
    owner TEXT REFERENCES users (id) ON DELETE SET NULL);
-- Label je Besitzer eindeutig (Admin = kein Besitzer); leeres Label heißt: der Name gilt.
CREATE UNIQUE INDEX IF NOT EXISTS devices_label ON devices (COALESCE(owner, ''), label) WHERE label <> '';
CREATE INDEX IF NOT EXISTS devices_hash ON devices (hash);
CREATE INDEX IF NOT EXISTS devices_profile ON devices (profile);
CREATE TABLE IF NOT EXISTS profile_rules (
    profile TEXT NOT NULL REFERENCES profiles (id) ON DELETE CASCADE, pos INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('allow', 'deny')), pattern TEXT NOT NULL,
    PRIMARY KEY (profile, pos), UNIQUE (profile, kind, pattern));
CREATE TABLE IF NOT EXISTS profile_lists (
    profile TEXT NOT NULL REFERENCES profiles (id) ON DELETE CASCADE, pos INTEGER NOT NULL,
    name TEXT NOT NULL, url TEXT NOT NULL, enabled INTEGER NOT NULL,
    PRIMARY KEY (profile, pos));
CREATE TABLE IF NOT EXISTS profile_categories (
    profile TEXT NOT NULL REFERENCES profiles (id) ON DELETE CASCADE, pos INTEGER NOT NULL,
    category TEXT NOT NULL, PRIMARY KEY (profile, pos), UNIQUE (profile, category));
CREATE TABLE IF NOT EXISTS profile_services (
    profile TEXT NOT NULL REFERENCES profiles (id) ON DELETE CASCADE, pos INTEGER NOT NULL,
    service TEXT NOT NULL, PRIMARY KEY (profile, pos), UNIQUE (profile, service));
CREATE TABLE IF NOT EXISTS profile_timings (
    profile TEXT NOT NULL REFERENCES profiles (id) ON DELETE CASCADE, pos INTEGER NOT NULL,
    id TEXT NOT NULL, schedule TEXT NOT NULL, invert INTEGER NOT NULL,
    PRIMARY KEY (profile, pos), UNIQUE (profile, id));
";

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
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;",
    )
    .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(conn)
}

fn err(e: impl std::fmt::Display) -> String {
    format!("Datenbank: {e}")
}

impl SqliteBackend {
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = connect(path)?;
        conn.execute_batch(SCHEMA).map_err(err)?;
        // Schema 1 → 2: Spalte `is_admin` (Admin-Konten bei SSO).
        let has_admin: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('users') WHERE name='is_admin'")
            .and_then(|mut q| q.exists([]))
            .map_err(err)?;
        if !has_admin {
            conn.execute(
                "ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(err)?;
        }
        // Schema 2 → 3: Spalte `upstream` im Profil (eigener Upstream).
        let has_up: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('profiles') WHERE name='upstream'")
            .and_then(|mut q| q.exists([]))
            .map_err(err)?;
        if !has_up {
            conn.execute("ALTER TABLE profiles ADD COLUMN upstream TEXT", [])
                .map_err(err)?;
        }
        // Schema 3 → 4: Spalte `upstream_fallback` im Profil.
        let has_fb: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('profiles') WHERE name='upstream_fallback'")
            .and_then(|mut q| q.exists([]))
            .map_err(err)?;
        if !has_fb {
            conn.execute("ALTER TABLE profiles ADD COLUMN upstream_fallback TEXT", [])
                .map_err(err)?;
        }
        // Schema 4 → 5: Schalter `cname_guard`, `idn_guard` im Profil.
        for col in ["cname_guard", "idn_guard"] {
            let has: bool = conn
                .prepare(&format!(
                    "SELECT 1 FROM pragma_table_info('profiles') WHERE name='{col}'"
                ))
                .and_then(|mut q| q.exists([]))
                .map_err(err)?;
            if !has {
                conn.execute(
                    &format!("ALTER TABLE profiles ADD COLUMN {col} INTEGER"),
                    [],
                )
                .map_err(err)?;
            }
        }
        // Schema 5 → 6: Spalte `lang` beim Nutzer (Sprache der Oberfläche).
        let has_lang: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('users') WHERE name='lang'")
            .and_then(|mut q| q.exists([]))
            .map_err(err)?;
        if !has_lang {
            conn.execute(
                "ALTER TABLE users ADD COLUMN lang TEXT NOT NULL DEFAULT ''",
                [],
            )
            .map_err(err)?;
        }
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
                .map_err(err)?;
            }
            Some(v) if v > SCHEMA_VERSION => {
                return Err(format!(
                    "{path:?}: Datenbank-Schema {v} ist neuer als dieses Ostrich ({SCHEMA_VERSION})"
                ));
            }
            Some(v) if v < SCHEMA_VERSION => {
                conn.execute(
                    "UPDATE meta SET value=?1 WHERE key='schema_version'",
                    [SCHEMA_VERSION.to_string()],
                )
                .map_err(err)?;
            }
            Some(_) => {}
        }
        Ok(Self { conn })
    }

    fn strings(&self, sql: &str, profile: &str) -> Result<Vec<String>, String> {
        let mut q = self.conn.prepare_cached(sql).map_err(err)?;
        q.query_map([profile], |r| r.get(0))
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)
    }
}

/// Verweise reparieren, die die Datenbank sonst ablehnt: Gerät mit unbekanntem Profil geht ins Standardprofil,
/// Profil mit unbekanntem Besitzer gehört dem Admin (wie beim Löschen eines Nutzers), doppelte Regeln,
/// Kategorien, Dienste und Zeitsperren entfallen.
fn sanitize(st: &State) -> State {
    let mut st = st.clone();
    let users: Vec<String> = st.users.iter().map(|u| u.id.clone()).collect();
    let ids: Vec<String> = st.profiles.iter().map(|p| p.id.clone()).collect();
    for p in &mut st.profiles {
        if p.owner.as_ref().is_some_and(|o| !users.contains(o)) {
            p.owner = None;
        }
        let mut seen = std::collections::HashSet::new();
        p.rules
            .retain(|r| seen.insert((r.kind == RuleKind::Allow, r.pattern.clone())));
        let mut seen = std::collections::HashSet::new();
        p.categories.retain(|c| seen.insert(c.clone()));
        let mut seen = std::collections::HashSet::new();
        p.services.retain(|c| seen.insert(c.clone()));
        let mut seen = std::collections::HashSet::new();
        p.timings.retain(|t| seen.insert(t.id.clone()));
    }
    let mut names = std::collections::HashSet::new();
    st.devices.retain(|d| names.insert(d.name.clone()));
    let mut labels = std::collections::HashSet::new();
    for d in &mut st.devices {
        if !ids.contains(&d.profile) {
            d.profile = STANDARD.into();
        }
        // Gleiches Label beim selben Besitzer: das spätere bekommt eine Nummer.
        if !d.label.is_empty() {
            let owner = st
                .profiles
                .iter()
                .find(|p| p.id == d.profile)
                .and_then(|p| p.owner.clone());
            let base = d.label.clone();
            let mut n = 1;
            while !labels.insert((owner.clone(), d.label.clone())) {
                n += 1;
                d.label = format!("{base}-{n}");
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    st.schedules.retain(|s| seen.insert(s.id.clone()));
    let mut seen = std::collections::HashSet::new();
    st.users.retain(|u| seen.insert(u.id.clone()));
    let mut seen = std::collections::HashSet::new();
    for u in &mut st.users {
        if !u.oidc.is_empty() && !seen.insert(u.oidc.clone()) {
            u.oidc.clear();
        }
    }
    st
}

fn save_settings(tx: &Transaction, st: &State) -> Result<(), String> {
    let Value::Object(mut map) = serde_json::to_value(st).map_err(err)? else {
        return Err("Zustand ist kein Objekt".into());
    };
    for k in ["profiles", "devices", "users", "schedules", "dismissed"] {
        map.remove(k);
    }
    for (k, v) in &map {
        tx.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)",
            params![k, v.to_string()],
        )
        .map_err(err)?;
    }
    for d in &st.dismissed {
        tx.execute("INSERT OR IGNORE INTO dismissed (id) VALUES (?1)", [d])
            .map_err(err)?;
    }
    Ok(())
}

impl Backend for SqliteBackend {
    fn load(&mut self) -> Result<Option<State>, String> {
        if self
            .conn
            .query_row("SELECT 1 FROM meta WHERE key='initialized'", [], |_| Ok(()))
            .is_err()
        {
            return Ok(None);
        }
        let mut map = Map::new();
        {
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
        }
        let mut st: State =
            serde_json::from_value(Value::Object(map)).map_err(|e| format!("Zustand: {e}"))?;
        st.dismissed = self
            .conn
            .prepare("SELECT id FROM dismissed ORDER BY rowid")
            .map_err(err)?
            .query_map([], |r| r.get(0))
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        st.schedules = self
            .conn
            .prepare("SELECT id, name, days, from_min, to_min FROM schedules ORDER BY pos")
            .map_err(err)?
            .query_map([], |r| {
                Ok(Schedule {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    days: r.get(2)?,
                    from: r.get(3)?,
                    to: r.get(4)?,
                })
            })
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        st.users = self
            .conn
            .prepare(
                "SELECT id, hash, share_log, oidc, name, email, max_profiles, max_devices, is_admin, lang FROM users ORDER BY pos",
            )
            .map_err(err)?
            .query_map([], |r| {
                Ok(User {
                    id: r.get(0)?,
                    hash: r.get(1)?,
                    share_log: r.get(2)?,
                    oidc: r.get(3)?,
                    name: r.get(4)?,
                    email: r.get(5)?,
                    max_profiles: r.get(6)?,
                    max_devices: r.get(7)?,
                    is_admin: r.get(8)?,
                    lang: r.get(9)?,
                })
            })
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        st.devices = self
            .conn
            .prepare("SELECT name, hash, created, profile, label FROM devices ORDER BY pos")
            .map_err(err)?
            .query_map([], |r| {
                Ok(DeviceKey {
                    name: r.get(0)?,
                    hash: r.get(1)?,
                    created: r.get::<_, i64>(2)? as u64,
                    profile: r.get(3)?,
                    label: r.get(4)?,
                })
            })
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        let mut profiles = vec![];
        {
            let mut q = self
                .conn
                .prepare(
                    "SELECT id, name, owner, kid, rebinding, ss_google, ss_bing, ss_duckduckgo, ss_youtube, upstream, upstream_fallback, cname_guard, idn_guard
                     FROM profiles ORDER BY pos",
                )
                .map_err(err)?;
            for row in q
                .query_map([], |r| {
                    Ok(Profile {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        owner: r.get(2)?,
                        kid: r.get(3)?,
                        rebinding: r.get(4)?,
                        safesearch: SafeSearch {
                            google: r.get(5)?,
                            bing: r.get(6)?,
                            duckduckgo: r.get(7)?,
                            youtube: r.get(8)?,
                        },
                        upstream: r.get(9)?,
                        upstream_fallback: r.get(10)?,
                        cname_guard: r.get(11)?,
                        idn_guard: r.get(12)?,
                        ..Default::default()
                    })
                })
                .map_err(err)?
            {
                profiles.push(row.map_err(err)?);
            }
        }
        for p in &mut profiles {
            let id = p.id.clone();
            p.rules = {
                let mut q = self
                    .conn
                    .prepare_cached(
                        "SELECT kind, pattern FROM profile_rules WHERE profile = ?1 ORDER BY pos",
                    )
                    .map_err(err)?;
                q.query_map([&id], |r| {
                    Ok(Rule {
                        kind: if r.get::<_, String>(0)? == "allow" {
                            RuleKind::Allow
                        } else {
                            RuleKind::Deny
                        },
                        pattern: r.get(1)?,
                    })
                })
                .map_err(err)?
                .collect::<Result<_, _>>()
                .map_err(err)?
            };
            p.lists = {
                let mut q = self
                    .conn
                    .prepare_cached("SELECT name, url, enabled FROM profile_lists WHERE profile = ?1 ORDER BY pos")
                    .map_err(err)?;
                q.query_map([&id], |r| {
                    Ok(ListSrc {
                        name: r.get(0)?,
                        url: r.get(1)?,
                        enabled: r.get(2)?,
                    })
                })
                .map_err(err)?
                .collect::<Result<_, _>>()
                .map_err(err)?
            };
            p.categories = self.strings(
                "SELECT category FROM profile_categories WHERE profile = ?1 ORDER BY pos",
                &id,
            )?;
            p.services = self.strings(
                "SELECT service FROM profile_services WHERE profile = ?1 ORDER BY pos",
                &id,
            )?;
            p.timings = {
                let mut q = self
                    .conn
                    .prepare_cached("SELECT id, schedule, invert FROM profile_timings WHERE profile = ?1 ORDER BY pos")
                    .map_err(err)?;
                q.query_map([&id], |r| {
                    Ok(Timing {
                        id: r.get(0)?,
                        schedule: r.get(1)?,
                        invert: r.get(2)?,
                    })
                })
                .map_err(err)?
                .collect::<Result<_, _>>()
                .map_err(err)?
            };
        }
        st.profiles = profiles;
        Ok(Some(st))
    }

    fn save(&mut self, st: &State) -> Result<(), String> {
        let st = sanitize(st);
        let tx = self.conn.transaction().map_err(err)?;
        // Verweise werden erst beim Commit geprüft, die Reihenfolge beim Einfügen ist dann egal.
        tx.execute_batch("PRAGMA defer_foreign_keys = ON;")
            .map_err(err)?;
        for t in [
            "settings",
            "dismissed",
            "devices",
            "profile_rules",
            "profile_lists",
            "profile_categories",
            "profile_services",
            "profile_timings",
            "profiles",
            "users",
            "schedules",
        ] {
            tx.execute(&format!("DELETE FROM {t}"), []).map_err(err)?;
        }
        save_settings(&tx, &st)?;
        for (i, s) in st.schedules.iter().enumerate() {
            tx.execute(
                "INSERT INTO schedules (id, pos, name, days, from_min, to_min) VALUES (?1,?2,?3,?4,?5,?6)",
                params![s.id, i as i64, s.name, s.days, s.from, s.to],
            )
            .map_err(err)?;
        }
        for (i, u) in st.users.iter().enumerate() {
            tx.execute(
                "INSERT INTO users (id, pos, hash, share_log, oidc, name, email, max_profiles, max_devices, is_admin, lang)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![u.id, i as i64, u.hash, u.share_log, u.oidc, u.name, u.email, u.max_profiles, u.max_devices, u.is_admin, u.lang],
            )
            .map_err(err)?;
        }
        for (i, p) in st.profiles.iter().enumerate() {
            tx.execute(
                "INSERT INTO profiles (id, pos, name, owner, kid, rebinding, ss_google, ss_bing, ss_duckduckgo, ss_youtube, upstream, upstream_fallback, cname_guard, idn_guard)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                params![
                    p.id, i as i64, p.name, p.owner, p.kid, p.rebinding, p.safesearch.google, p.safesearch.bing,
                    p.safesearch.duckduckgo, p.safesearch.youtube, p.upstream, p.upstream_fallback, p.cname_guard, p.idn_guard
                ],
            )
            .map_err(err)?;
            for (j, r) in p.rules.iter().enumerate() {
                let kind = if r.kind == RuleKind::Allow {
                    "allow"
                } else {
                    "deny"
                };
                tx.execute(
                    "INSERT INTO profile_rules (profile, pos, kind, pattern) VALUES (?1,?2,?3,?4)",
                    params![p.id, j as i64, kind, r.pattern],
                )
                .map_err(err)?;
            }
            for (j, l) in p.lists.iter().enumerate() {
                tx.execute(
                    "INSERT INTO profile_lists (profile, pos, name, url, enabled) VALUES (?1,?2,?3,?4,?5)",
                    params![p.id, j as i64, l.name, l.url, l.enabled],
                )
                .map_err(err)?;
            }
            for (j, c) in p.categories.iter().enumerate() {
                tx.execute(
                    "INSERT INTO profile_categories (profile, pos, category) VALUES (?1,?2,?3)",
                    params![p.id, j as i64, c],
                )
                .map_err(err)?;
            }
            for (j, c) in p.services.iter().enumerate() {
                tx.execute(
                    "INSERT INTO profile_services (profile, pos, service) VALUES (?1,?2,?3)",
                    params![p.id, j as i64, c],
                )
                .map_err(err)?;
            }
            for (j, t) in p.timings.iter().enumerate() {
                tx.execute(
                    "INSERT INTO profile_timings (profile, pos, id, schedule, invert) VALUES (?1,?2,?3,?4,?5)",
                    params![p.id, j as i64, t.id, t.schedule, t.invert],
                )
                .map_err(err)?;
            }
        }
        for (i, d) in st.devices.iter().enumerate() {
            tx.execute(
                "INSERT INTO devices (name, pos, hash, created, profile, label, owner) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![
                    d.name,
                    i as i64,
                    d.hash,
                    d.created as i64,
                    d.profile,
                    d.label,
                    st.profiles
                        .iter()
                        .find(|p| p.id == d.profile)
                        .and_then(|p| p.owner.clone())
                ],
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

#[cfg(test)]
mod tests {
    use super::*;

    fn voll() -> State {
        let mut st: State = toml::from_str(
            r#"
legacy_off = true
upstream = "quad9"
dismissed = ["a", "b"]
block_response = "null"
[oidc]
issuer = "https://auth"
[[users]]
id = "anna"
hash = "h"
oidc = "sub1"
max_profiles = 3
[[schedules]]
id = "abends"
name = "Abends"
days = 31
from = 1080
to = 1200
[[profiles]]
id = "standard"
name = "Standard"
categories = ["ads", "malware"]
services = ["tiktok"]
rebinding = true
rules = [{ kind = "deny", pattern = "x.com" }, { kind = "allow", pattern = "y.com" }]
lists = [{ name = "L", url = "https://l", enabled = true }]
timings = [{ id = "tiktok", schedule = "abends", invert = true }]
[profiles.safesearch]
google = true
youtube = 2
[[profiles]]
id = "kind"
name = "Kind"
owner = "anna"
kid = true
[[devices]]
name = "pixel"
hash = "ab"
created = 5
profile = "kind"
label = "handy"
[[devices]]
name = "x1"
hash = "cd"
created = 6
profile = "standard"
label = "handy"
"#,
        )
        .unwrap();
        st.migrate();
        st
    }

    #[test]
    fn roundtrip_ueber_echte_tabellen() {
        let d = std::env::temp_dir().join(crate::auth::random_hex(8));
        let mut b = SqliteBackend::open(&d.join("t.db")).unwrap();
        assert!(b.load().unwrap().is_none());
        let st = voll();
        b.save(&st).unwrap();
        let back = b.load().unwrap().unwrap();
        assert_eq!(
            toml::to_string(&back).unwrap(),
            toml::to_string(&st).unwrap()
        );
        let n: i64 = b
            .conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(n, 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn kaputte_verweise_werden_repariert_statt_abgelehnt() {
        let d = std::env::temp_dir().join(crate::auth::random_hex(8));
        let mut b = SqliteBackend::open(&d.join("t.db")).unwrap();
        let mut st = voll();
        st.devices[0].profile = "gibt-es-nicht".into();
        st.profiles[1].owner = Some("niemand".into());
        let dup = st.profiles[0].rules[0].clone();
        st.profiles[0].rules.push(dup);
        b.save(&st).unwrap();
        let back = b.load().unwrap().unwrap();
        assert_eq!(back.devices[0].profile, "standard");
        assert_eq!(back.profiles[1].owner, None);
        assert_eq!(back.profiles[0].rules.len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn datenbank_lehnt_doppelte_namen_ab() {
        let d = std::env::temp_dir().join(crate::auth::random_hex(8));
        let b = SqliteBackend::open(&d.join("t.db")).unwrap();
        b.conn
            .execute("INSERT INTO profiles (id,pos,name,kid,ss_google,ss_bing,ss_duckduckgo,ss_youtube) VALUES ('p',0,'P',0,0,0,0,0)", [])
            .unwrap();
        let ins = "INSERT INTO devices (name,pos,hash,created,profile) VALUES ('d',0,'h',0,'p')";
        let lab = |n: &str, o: &str| {
            let owner = if o.is_empty() {
                "NULL".into()
            } else {
                format!("'{o}'")
            };
            b.conn.execute(
                &format!("INSERT INTO devices (name,pos,hash,created,profile,label,owner) VALUES ('{n}',9,'h',0,'p','x',{owner})"),
                [],
            )
        };
        b.conn.execute(ins, []).unwrap();
        assert!(b.conn.execute(ins, []).is_err());
        b.conn.execute("INSERT INTO users (id,pos,hash,share_log,oidc,name,email,max_profiles,max_devices) VALUES ('u',0,'',0,'','','',0,0)", []).unwrap();
        lab("l1", "u").unwrap();
        assert!(
            lab("l2", "u").is_err(),
            "gleiches Label beim selben Besitzer"
        );
        lab("l3", "").unwrap();
        assert!(lab("l4", "").is_err(), "auch beim Admin eindeutig");
        assert!(
            b.conn
                .execute("INSERT INTO devices (name,pos,hash,created,profile) VALUES ('e',1,'h',0,'weg')", [])
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn altes_schema_wird_aktualisiert() {
        let d = std::env::temp_dir().join(format!("ostrich-mig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("o.db");
        {
            let c = Connection::open(&f).unwrap();
            c.execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO meta VALUES ('schema_version','1');
                 CREATE TABLE users (id TEXT PRIMARY KEY, pos INTEGER NOT NULL, hash TEXT NOT NULL, share_log INTEGER NOT NULL,
                   oidc TEXT NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL, max_profiles INTEGER NOT NULL, max_devices INTEGER NOT NULL);
                 INSERT INTO users VALUES ('a',0,'',0,'s','','',0,0);",
            )
            .unwrap();
        }
        let b = SqliteBackend::open(&f).unwrap();
        let (v, a): (String, i64) = (
            b.conn
                .query_row(
                    "SELECT value FROM meta WHERE key='schema_version'",
                    [],
                    |r| r.get(0),
                )
                .unwrap(),
            b.conn
                .query_row("SELECT is_admin FROM users WHERE id='a'", [], |r| r.get(0))
                .unwrap(),
        );
        assert_eq!((v.as_str(), a), ("6", 0));
        let lang: String = b
            .conn
            .query_row("SELECT lang FROM users WHERE id='a'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(lang, "", "Sprache ist nach der Aktualisierung leer");
        let _ = std::fs::remove_dir_all(&d);
    }
}
