//! Veränderlicher Zustand (Regeln, Listen, Admin-Passwort). Ein Schreiber (Mutex), Persistenz als TOML.
use crate::live::BlockResponse;
use crate::querylog::LogMode;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub kind: RuleKind,
    pub pattern: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSrc {
    pub name: String,
    /// URL (http/https) oder lokaler Pfad.
    pub url: String,
    pub enabled: bool,
}

/// Zeitfenster: Wochentage als Bitmaske (Bit 0 = Montag) und Minuten ab Mitternacht. `from` > `to` geht über Mitternacht.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    pub id: String,
    pub name: String,
    pub days: u8,
    pub from: u16,
    pub to: u16,
}

/// Zeitplan für eine Kategorie oder einen Dienst: gesperrt nur im Fenster, oder (`invert`) gesperrt außer im Fenster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timing {
    pub id: String,
    pub schedule: String,
    pub invert: bool,
}

/// Ein Gerät mit eigenem Schlüssel. Gespeichert wird nur der Hash, der Schlüssel selbst nie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKey {
    pub name: String,
    pub hash: String,
    pub created: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub devices: Vec<DeviceKey>,
    /// Eingeschaltete Kategorien (Kennungen aus `catalog`).
    pub categories: Vec<String>,
    /// Gesperrte Dienste (Kennungen aus `catalog::SERVICES`).
    pub services: Vec<String>,
    pub safesearch: crate::safesearch::SafeSearch,
    /// Schutz vor DNS-Rebinding (private Adressen für öffentliche Namen). Leer = Wert aus der Config.
    pub rebinding: Option<bool>,
    pub schedules: Vec<Schedule>,
    pub timings: Vec<Timing>,
    /// Der alte gemeinsame Schlüssel ist abgeschaltet.
    pub legacy_off: bool,
    pub admin_hash: Option<String>,
    pub rules: Vec<Rule>,
    pub lists: Vec<ListSrc>,
    /// Einstellungen, die die Konfigurationsdatei übersteuern (leer = Wert aus der Config).
    pub block_response: Option<BlockResponse>,
    pub log_mode: Option<LogMode>,
    pub log_retention_days: Option<u64>,
    pub map_enabled: Option<bool>,
    /// Upstream aus der Oberfläche (übersteuert die Config). `upstream_fallback`: Some(leer) = bewusst keiner.
    pub upstream: Option<String>,
    pub upstream_fallback: Option<Vec<String>>,
    /// Pfad-Schlüssel der DoH-Adresse; der vorige gilt bis `old_slug_until` weiter.
    pub slug: Option<String>,
    pub old_slug: Option<String>,
    pub old_slug_until: u64,
}

pub struct Store {
    path: PathBuf,
    inner: Mutex<State>,
}

/// Domain normalisieren: klein, ohne `*.`-Präfix und Punkt am Ende. `None` bei Unsinn.
pub fn normalize_pattern(p: &str) -> Option<String> {
    let p = p
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let ok = !p.is_empty()
        && p.len() <= 253
        && p.contains('.')
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    ok.then_some(p)
}

impl Store {
    /// Lädt `state.toml`; fehlt sie, wird mit `seed` begonnen (Config-Werte beim ersten Start).
    pub fn open(path: PathBuf, seed: State) -> Result<Self, String> {
        let st = match std::fs::read_to_string(&path) {
            Ok(s) => toml::from_str(&s).map_err(|e| format!("{path:?}: {e}"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => seed,
            Err(e) => return Err(format!("{path:?}: {e}")),
        };
        Ok(Self {
            path,
            inner: Mutex::new(st),
        })
    }

    pub fn snapshot(&self) -> State {
        self.inner.lock().unwrap().clone()
    }

    /// Änderung anwenden und atomar speichern (tmp + rename). Bei Fehler bleibt der alte Stand.
    pub fn update<R>(&self, f: impl FnOnce(&mut State) -> R) -> Result<R, String> {
        let mut g = self.inner.lock().unwrap();
        let mut next = g.clone();
        let r = f(&mut next);
        let text = toml::to_string(&next).map_err(|e| e.to_string())?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let tmp = self.path.with_extension("toml.tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        *g = next;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalize() {
        assert_eq!(
            normalize_pattern(" *.Ads.Example.com. "),
            Some("ads.example.com".into())
        );
        assert_eq!(normalize_pattern("localhost"), None);
        assert_eq!(normalize_pattern("a b.com"), None);
    }
    #[test]
    fn persist_roundtrip() {
        let p = std::env::temp_dir().join(format!("ostrich-st-{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let s = Store::open(p.clone(), State::default()).unwrap();
        s.update(|st| {
            st.rules.push(Rule {
                kind: RuleKind::Deny,
                pattern: "x.com".into(),
            })
        })
        .unwrap();
        s.update(|st| {
            st.lists.push(ListSrc {
                name: "L".into(),
                url: "https://l".into(),
                enabled: true,
            })
        })
        .unwrap();
        let s2 = Store::open(p.clone(), State::default()).unwrap();
        let st = s2.snapshot();
        assert_eq!(st.rules.len(), 1);
        assert_eq!(st.lists[0].name, "L");
        let _ = std::fs::remove_file(&p);
    }
}
