//! Veränderlicher Zustand (Profile, Geräte, Nutzer, Einstellungen). Ein Schreiber (Mutex), Persistenz über `Backend` (SQLite).
use crate::live::BlockResponse;
use crate::querylog::LogMode;
use serde::{Deserialize, Serialize};
use std::path::Path;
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
    /// Profil, nach dem das Gerät gefiltert wird.
    #[serde(default = "standard_id")]
    pub profile: String,
    /// Anzeigename. Leer bei Geräten des Admins und aus der Zeit davor: dann gilt `name`. Bei Geräten von
    /// Mitgliedern ist `name` eine zufällige Kennung (steht in Log und Statistik) und das Label der gewählte Name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
}

/// Kennung des Vorgabe-Profils. Es ist immer das erste und lässt sich nicht löschen.
pub const STANDARD: &str = "standard";

fn standard_id() -> String {
    STANDARD.into()
}

/// Ein Satz Einstellungen, der für die Geräte des Profils gilt. Zeitpläne (Fenster) sind global und werden
/// nur über ihre Kennung referenziert.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub rules: Vec<Rule>,
    pub lists: Vec<ListSrc>,
    /// Eingeschaltete Kategorien (Kennungen aus `catalog`).
    pub categories: Vec<String>,
    /// Gesperrte Dienste (Kennungen aus `catalog::SERVICES`).
    pub services: Vec<String>,
    pub safesearch: crate::safesearch::SafeSearch,
    /// Schutz vor DNS-Rebinding. Leer = Wert aus der Config.
    pub rebinding: Option<bool>,
    /// Tracker hinter First-Party-CNAME erkennen. Leer = an.
    #[serde(default)]
    pub cname_guard: Option<bool>,
    /// Gefälschte Umlaut-/Fremdschrift-Domains (IDN-Homographen) blocken. Leer = an.
    #[serde(default)]
    pub idn_guard: Option<bool>,
    pub timings: Vec<Timing>,
    /// Nutzer, dem das Profil gehört (Kennung aus `State.users`). Leer = Admin.
    pub owner: Option<String>,
    /// Kinderprofil: nur der Admin ändert es, und der Admin sieht sein Log immer.
    pub kid: bool,
    /// Eigener Upstream (Kennung aus `views::UPSTREAM_PRESETS`). Leer = Vorgabe des Servers.
    pub upstream: Option<String>,
    /// Eigener Ausweich-Upstream (Kennung wie bei `upstream`). Leer = nur die Kette des Servers.
    pub upstream_fallback: Option<String>,
}

/// Ein Nutzer mit eigenem Login. Der Admin steht nicht hier, sondern in der Config (`admin_user`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct User {
    /// Kennung und Anmeldename (klein, a-z, 0-9, „-“).
    pub id: String,
    pub hash: String,
    /// Darf der Admin das Log dieses Nutzers sehen? (Kinderprofile sieht er immer.)
    pub share_log: bool,
    /// Bei Anmeldung per OIDC: die `sub` des Anmeldeservers. Leer = Passwort-Nutzer.
    pub oidc: String,
    /// Anzeigename und Mail aus dem Anmeldeserver (nur Anzeige).
    pub name: String,
    pub email: String,
    /// Eigene Grenzen aus dem Anmeldeserver (`ostrich_max_profiles`, `ostrich_max_devices`); 0 = Vorgabe.
    pub max_profiles: u32,
    pub max_devices: u32,
    /// Konto eines Admins, der sich per SSO anmeldet (Rolle, kein eigener Nutzertyp). Sein Log sieht jeder Admin.
    pub is_admin: bool,
    /// Sprache der Oberfläche (`de`, `en`); leer = nach Browser.
    pub lang: String,
}

/// SSO-Einstellungen aus der Oberfläche. Sind sie gesetzt, gelten sie statt der Werte in der Konfigurationsdatei.
/// Das Client-Secret steht nie hier, nur in der Umgebung.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct OidcSettings {
    pub issuer: String,
    pub client_id: String,
    pub admin_group: String,
    pub user_group: String,
    pub groups_claim: String,
    /// Angeforderte Bereiche (leer = `openid profile email`).
    pub scopes: String,
    pub admin_email: String,
    pub redirect_url: String,
    /// Admin nur mit zweitem Faktor (`amr` im Token).
    pub require_mfa: bool,
}

/// Benachrichtigungen per ntfy und Webhook (Seite „Überwachung“). Topic, Token und Webhook-Adresse sind Geheimnisse:
/// Die Oberfläche gibt sie nie wieder aus, und sie stehen nicht in der Sicherungsdatei.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NotifySettings {
    /// ntfy-Server (leer = `https://ntfy.sh`).
    pub ntfy_server: String,
    /// ntfy-Topic. Leer = ntfy aus.
    pub ntfy_topic: String,
    /// Zugriffstoken des ntfy-Servers (leer = ohne Anmeldung).
    pub ntfy_token: String,
    /// Webhook-Adresse (leer = aus).
    pub webhook_url: String,
    /// Sprache der Meldungen (`de`, `en`; leer = Deutsch).
    pub lang: String,
    /// Abgeschaltete Ereignisarten (Kennungen aus `notify::KINDS`). Neue Arten sind standardmäßig an.
    pub off: Vec<String>,
    /// Schon gemeldete einmalige Ereignisse (z. B. „update-0.12.0“), damit ein Neustart nichts doppelt meldet.
    pub sent: Vec<String>,
}

/// Eine Sperre auf Probe: Die Deny-Regel gilt bis `until` und wird dann von selbst aufgehoben, wenn niemand
/// sie behalten hat. `ended` > 0: abgelaufen und aufgehoben (der Eintrag bleibt kurz, damit Ostrich nachfragen kann).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Trial {
    pub profile: String,
    pub pattern: String,
    pub until: u64,
    pub ended: u64,
}

/// Ein Fund der Anomalie-Erkennung (`kind`: nxdomain, tunnel, outlier). `domain` ist leer, wenn keine bekannt ist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Anomaly {
    pub ts: u64,
    pub device: String,
    pub kind: String,
    pub count: u32,
    pub domain: String,
}

/// Ländersperre eines Profils (standardmäßig keine). `tlds`: Endungen ohne Punkt (`ru`), gesperrt nach dem Namen.
/// `countries`: Ländercodes (`RU`), gesperrt nach dem Standort der Antwortadresse (braucht die Geo-Datenbank).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoBlock {
    pub profile: String,
    pub tlds: Vec<String>,
    pub countries: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub devices: Vec<DeviceKey>,
    /// Profile; das erste ist immer „Standard“.
    pub profiles: Vec<Profile>,
    pub schedules: Vec<Schedule>,
    pub users: Vec<User>,
    /// Der alte gemeinsame Schlüssel ist abgeschaltet.
    pub legacy_off: bool,
    pub admin_hash: Option<String>,
    /// Einstellungen, die die Konfigurationsdatei übersteuern (leer = Wert aus der Config).
    pub block_response: Option<BlockResponse>,
    pub log_mode: Option<LogMode>,
    pub log_retention_days: Option<u64>,
    pub map_enabled: Option<bool>,
    /// Passwort-Login der Weboberfläche abgeschaltet (nur SSO und der lokale Notzugang). Die API ist nicht betroffen.
    pub password_login_off: bool,
    /// Bei „nur SSO“ trotzdem die Anmeldeseite zeigen, statt gleich zum Anmeldeserver weiterzuleiten.
    #[serde(default)]
    pub sso_direct_off: bool,
    /// SSO aus der Oberfläche (übersteuert die Config).
    pub oidc: Option<OidcSettings>,
    /// Auf neue Version prüfen (übersteuert die Config).
    pub update_check: Option<bool>,
    /// Benachrichtigungen (ntfy, Webhook).
    pub notify: Option<NotifySettings>,
    /// Sprache der Oberfläche für den Passwort-Admin (`de`, `en`); leer = nach Browser.
    pub lang: Option<String>,
    /// Weggeklickte Meldungen (Kennungen).
    pub dismissed: Vec<String>,
    /// Probesperren aus den Block-Empfehlungen (laufend oder gerade abgelaufen).
    pub trials: Vec<Trial>,
    /// Ländersperren je Profil (Endung und Serverstandort).
    pub geo_blocks: Vec<GeoBlock>,
    /// Beginn der Anomalie-Erkennung (0 = noch nicht gestartet), Funde und Zahl der Funde in der stillen Phase.
    pub anomaly_since: u64,
    pub anomalies: Vec<Anomaly>,
    pub anomaly_quiet: u32,
    /// Upstream aus der Oberfläche (übersteuert die Config). `upstream_fallback`: Some(leer) = bewusst keiner.
    pub upstream: Option<String>,
    pub upstream_fallback: Option<Vec<String>>,
    /// Pfad-Schlüssel der DoH-Adresse; der vorige gilt bis `old_slug_until` weiter.
    pub slug: Option<String>,
    pub old_slug: Option<String>,
    pub old_slug_until: u64,
    /// Nur zum Einlesen alter Dateien (vor den Profilen); `migrate` schiebt sie ins Profil „Standard“.
    #[serde(default, rename = "rules", skip_serializing)]
    pub(crate) legacy_rules: Vec<Rule>,
    #[serde(default, rename = "lists", skip_serializing)]
    pub(crate) legacy_lists: Vec<ListSrc>,
    #[serde(default, rename = "categories", skip_serializing)]
    pub(crate) legacy_categories: Vec<String>,
    #[serde(default, rename = "services", skip_serializing)]
    pub(crate) legacy_services: Vec<String>,
    #[serde(default, rename = "safesearch", skip_serializing)]
    pub(crate) legacy_safesearch: Option<crate::safesearch::SafeSearch>,
    #[serde(default, rename = "rebinding", skip_serializing)]
    pub(crate) legacy_rebinding: Option<bool>,
    #[serde(default, rename = "timings", skip_serializing)]
    pub(crate) legacy_timings: Vec<Timing>,
}

static EMPTY: std::sync::LazyLock<Profile> = std::sync::LazyLock::new(Profile::default);

impl State {
    /// Alte Einstellungen ins Profil „Standard“ übernehmen und dafür sorgen, dass es als erstes Profil existiert.
    pub fn migrate(&mut self) {
        if self.profiles.first().is_none_or(|p| p.id != STANDARD) {
            self.profiles.insert(
                0,
                Profile {
                    id: STANDARD.into(),
                    name: "Standard".into(),
                    ..Default::default()
                },
            );
        }
        let std = &mut self.profiles[0];
        if !self.legacy_rules.is_empty() {
            std.rules.append(&mut self.legacy_rules);
        }
        if !self.legacy_lists.is_empty() {
            std.lists.append(&mut self.legacy_lists);
        }
        if !self.legacy_categories.is_empty() {
            std.categories.append(&mut self.legacy_categories);
        }
        if !self.legacy_services.is_empty() {
            std.services.append(&mut self.legacy_services);
        }
        if let Some(v) = self.legacy_safesearch.take() {
            std.safesearch = v;
        }
        if self.legacy_rebinding.is_some() {
            std.rebinding = self.legacy_rebinding.take();
        }
        if !self.legacy_timings.is_empty() {
            std.timings.append(&mut self.legacy_timings);
        }
        // Frühere Versionen nannten Listen aus der Config „<Host> <Nr>“. Das sagt im Log nichts über die Quelle.
        for l in self.profiles.iter_mut().flat_map(|p| p.lists.iter_mut()) {
            if is_generated_name(&l.name, &l.url) {
                l.name = list_name_from_url(&l.url);
            }
        }
    }

    /// Das Profil mit dieser Kennung, sonst „Standard“.
    pub fn profile(&self, id: &str) -> &Profile {
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .or(self.profiles.first())
            .unwrap_or(&EMPTY)
    }

    pub fn profile_mut(&mut self, id: &str) -> &mut Profile {
        if self.profiles.first().is_none_or(|p| p.id != STANDARD) {
            self.migrate();
        }
        let i = self.profiles.iter().position(|p| p.id == id).unwrap_or(0);
        &mut self.profiles[i]
    }

    /// Nur das, was `who` sehen darf: Profile, die ihm gehören, und deren Geräte. `None` = Admin, sieht alles.
    pub fn scoped(&self, who: Option<&str>) -> State {
        let Some(u) = who else {
            return self.clone();
        };
        let mut s = self.clone();
        // Zugangsdaten der Benachrichtigungen gehören dem Admin.
        s.notify = None;
        s.profiles.retain(|p| p.owner.as_deref() == Some(u));
        let ids: Vec<&str> = s.profiles.iter().map(|p| p.id.as_str()).collect();
        let keep: Vec<bool> = s
            .devices
            .iter()
            .map(|d| ids.contains(&d.profile.as_str()))
            .collect();
        let mut it = keep.into_iter();
        s.devices.retain(|_| it.next().unwrap_or(false));
        s
    }

    /// Das Profil mit genau dieser Kennung (ohne Ausweichen auf „Standard“).
    pub fn find_profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    /// Anzeigename eines Geräts: das Label, sonst der Name (auch für Geräte des Altzugangs).
    pub fn device_label(&self, name: &str) -> String {
        self.devices
            .iter()
            .find(|d| d.name == name)
            .map(|d| d.label.as_str())
            .filter(|l| !l.is_empty())
            .unwrap_or(name)
            .to_string()
    }

    /// Besitzer des Geräts (Nutzer-Kennung) oder `None` beim Admin.
    pub fn device_owner(&self, name: &str) -> Option<&str> {
        let d = self.devices.iter().find(|d| d.name == name)?;
        self.find_profile(&d.profile)?.owner.as_deref()
    }

    /// Darf der Admin das Log dieses Geräts sehen?
    pub fn admin_sees_device(&self, device: &str) -> bool {
        let Some(d) = self.devices.iter().find(|d| d.name == device) else {
            return true;
        };
        let Some(p) = self.find_profile(&d.profile) else {
            return true;
        };
        match p.owner.as_deref() {
            None => true,
            Some(u) => {
                p.kid
                    || self
                        .users
                        .iter()
                        .find(|x| x.id == u)
                        .is_none_or(|x| x.share_log || x.is_admin)
            }
        }
    }

    /// Das Vorgabe-Profil.
    pub fn std(&self) -> &Profile {
        self.profile(STANDARD)
    }

    pub fn std_mut(&mut self) -> &mut Profile {
        self.profile_mut(STANDARD)
    }
}

/// Speicher für den Zustand. Der Rest des Programms kennt nur diese Schnittstelle; SQLite ist die eine
/// Umsetzung (`sqlite::SqliteBackend`), eine für Postgres (mehrere Knoten) käme daneben.
pub trait Backend: Send {
    /// Gespeicherter Zustand, `None` bei einem leeren Speicher.
    fn load(&mut self) -> Result<Option<State>, String>;
    /// Ganzen Zustand atomar speichern.
    fn save(&mut self, st: &State) -> Result<(), String>;
}

struct Inner {
    state: State,
    backend: Box<dyn Backend>,
}

pub struct Store {
    inner: Mutex<Inner>,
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

/// Name der Datenbank im Datenverzeichnis.
pub const DB_FILE: &str = "ostrich.db";

impl Store {
    /// Öffnet `<data_dir>/ostrich.db`. Ist sie leer und liegt eine alte `state.toml` daneben, wird diese
    /// übernommen und in `state.toml.migrated` umbenannt (Rückweg: `ostrich state-export`). Sonst beginnt der
    /// Zustand mit `seed` (Config-Werte beim ersten Start).
    pub fn open(data_dir: &Path, seed: State) -> Result<Self, String> {
        let backend = crate::sqlite::SqliteBackend::open(&data_dir.join(DB_FILE))?;
        let legacy = data_dir.join("state.toml");
        Self::with_backend(Box::new(backend), seed, Some(&legacy))
    }

    /// Wie `open`, mit frei gewähltem Speicher. `legacy`: alte TOML-Datei zum Übernehmen.
    pub fn with_backend(
        mut backend: Box<dyn Backend>,
        seed: State,
        legacy: Option<&Path>,
    ) -> Result<Self, String> {
        let (mut st, fresh) = match backend.load()? {
            Some(st) => (st, false),
            None => match legacy.filter(|p| p.exists()) {
                Some(p) => {
                    let text = std::fs::read_to_string(p).map_err(|e| format!("{p:?}: {e}"))?;
                    (
                        toml::from_str(&text).map_err(|e| format!("{p:?}: {e}"))?,
                        true,
                    )
                }
                None => (seed, true),
            },
        };
        st.migrate();
        if fresh {
            backend.save(&st)?;
            if let Some(p) = legacy.filter(|p| p.exists()) {
                let to = p.with_extension("toml.migrated");
                std::fs::rename(p, &to).map_err(|e| format!("{p:?}: {e}"))?;
                eprintln!(
                    "state.toml in die Datenbank übernommen; die alte Datei liegt jetzt in {}",
                    to.display()
                );
            }
        }
        Ok(Self {
            inner: Mutex::new(Inner { state: st, backend }),
        })
    }

    pub fn snapshot(&self) -> State {
        self.inner.lock().unwrap().state.clone()
    }

    /// Änderung anwenden und in einer Transaktion speichern. Bei Fehler bleibt der alte Stand.
    pub fn update<R>(&self, f: impl FnOnce(&mut State) -> R) -> Result<R, String> {
        let mut g = self.inner.lock().unwrap();
        let mut next = g.state.clone();
        let r = f(&mut next);
        g.backend.save(&next)?;
        g.state = next;
        Ok(r)
    }
}

/// Zustand aus `<data_dir>/ostrich.db` als TOML schreiben (Rückweg zu älteren Versionen, Sicherung).
pub fn export_toml(data_dir: &Path, out: &Path) -> Result<(), String> {
    let mut b = crate::sqlite::SqliteBackend::open(&data_dir.join(DB_FILE))?;
    let st = b.load()?.ok_or("Datenbank ist leer")?;
    let text = toml::to_string(&st).map_err(|e| e.to_string())?;
    std::fs::write(out, text).map_err(|e| format!("{out:?}: {e}"))
}

/// TOML-Datei (alter `state.toml`-Stand oder Sicherung aus `data/backup/`) in die Datenbank einspielen und den
/// bisherigen Zustand ersetzen. Ostrich muss dabei beendet sein.
pub fn import_toml(data_dir: &Path, file: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file:?}: {e}"))?;
    let mut st: State = toml::from_str(&text).map_err(|e| format!("{file:?}: {e}"))?;
    st.migrate();
    crate::sqlite::SqliteBackend::open(&data_dir.join(DB_FILE))?.save(&st)
}

/// Name für eine Liste, die nur eine Adresse hat: bei GitHub „Eigentümer: Datei“, sonst „Host: Datei“.
pub fn list_name_from_url(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let mut parts = rest.split('/').filter(|p| !p.is_empty());
    let host = parts.next().unwrap_or("Liste");
    let path: Vec<&str> = parts.collect();
    let file = path
        .last()
        .map_or("", |f| f.rsplit_once('.').map_or(*f, |(n, _)| n));
    let origin = if host == "raw.githubusercontent.com" {
        path.first().copied().unwrap_or(host)
    } else {
        host
    };
    let name = if file.is_empty() {
        origin.to_string()
    } else {
        format!("{origin}: {file}")
    };
    name.chars().take(60).collect()
}

/// Ist der Name der alte, erzeugte „<Host> <Nr>“ (Host der Adresse, Leerzeichen, Zahl)?
fn is_generated_name(name: &str, url: &str) -> bool {
    let host = url.split('/').nth(2).unwrap_or("");
    !host.is_empty()
        && name
            .strip_prefix(host)
            .and_then(|r| r.strip_prefix(' '))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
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
    fn tmpdir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(crate::auth::random_hex(8));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn persist_roundtrip() {
        let d = tmpdir();
        let s = Store::open(&d, State::default()).unwrap();
        s.update(|st| {
            st.std_mut().rules.push(Rule {
                kind: RuleKind::Deny,
                pattern: "x.com".into(),
            });
            st.legacy_off = true;
            st.upstream = Some("quad9".into());
            st.dismissed.push("a".into());
        })
        .unwrap();
        s.update(|st| {
            st.std_mut().lists.push(ListSrc {
                name: "L".into(),
                url: "https://l".into(),
                enabled: true,
            });
            st.devices.push(DeviceKey {
                name: "d".into(),
                hash: "h".into(),
                created: 1,
                profile: "standard".into(),
                label: String::new(),
            });
        })
        .unwrap();
        let st = Store::open(&d, State::default()).unwrap().snapshot();
        assert_eq!(st.std().rules.len(), 1);
        assert_eq!(st.std().lists[0].name, "L");
        assert!(st.legacy_off);
        assert_eq!(st.upstream.as_deref(), Some("quad9"));
        assert_eq!(st.dismissed, ["a"]);
        assert_eq!(st.devices[0].name, "d");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn update_fehler_laesst_alten_stand() {
        struct Once(bool);
        impl Backend for Once {
            fn load(&mut self) -> Result<Option<State>, String> {
                Ok(Some(State::default()))
            }
            fn save(&mut self, _: &State) -> Result<(), String> {
                if self.0 { Err("voll".into()) } else { Ok(()) }
            }
        }
        // `load` liefert schon Stand, aber ohne Standardprofil: Öffnen speichert nicht (nicht frisch).
        let s = Store::with_backend(Box::new(Once(true)), State::default(), None).unwrap();
        assert!(s.update(|st| st.legacy_off = true).is_err());
        assert!(!s.snapshot().legacy_off);
    }

    #[test]
    fn alte_datei_wird_uebernommen_und_zum_profil_standard() {
        let d = tmpdir();
        let p = d.join("state.toml");
        std::fs::write(
            &p,
            r#"
categories = ["malware"]
services = ["tiktok"]
rules = [{ kind = "deny", pattern = "x.com" }]
lists = [{ name = "L", url = "https://l", enabled = true }]
timings = [{ id = "tiktok", schedule = "abends", invert = false }]
rebinding = false
[safesearch]
google = true
[[devices]]
name = "alt"
hash = "ab"
created = 1
"#,
        )
        .unwrap();
        let s = Store::open(&d, State::default()).unwrap();
        let st = s.snapshot();
        assert_eq!(st.profiles.len(), 1);
        let std = st.std();
        assert_eq!(
            (std.id.as_str(), std.name.as_str()),
            ("standard", "Standard")
        );
        assert_eq!(std.categories, ["malware"]);
        assert_eq!(std.services, ["tiktok"]);
        assert_eq!(std.rules.len(), 1);
        assert_eq!(std.lists.len(), 1);
        assert_eq!(std.timings.len(), 1);
        assert_eq!(std.rebinding, Some(false));
        assert!(std.safesearch.google);
        assert_eq!(st.devices[0].profile, "standard");
        // Die Datei ist weg (umbenannt), ein zweiter Start liest dieselben Daten aus der Datenbank.
        assert!(!p.exists() && d.join("state.toml.migrated").exists());
        let again = Store::open(&d, State::default()).unwrap().snapshot();
        assert_eq!(again.std().rules, st.std().rules);
        assert_eq!(again.profiles.len(), 1);
        // Rückweg: Export als TOML lässt sich wieder einlesen.
        let out = d.join("out.toml");
        export_toml(&d, &out).unwrap();
        let back: State = toml::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(back.devices.len(), 1);
        import_toml(&d, &out).unwrap();
        assert_eq!(
            Store::open(&d, State::default())
                .unwrap()
                .snapshot()
                .devices
                .len(),
            1
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn geraetelabel_faellt_auf_den_namen_zurueck() {
        let alt: State = toml::from_str(
            "[[devices]]\nname = \"laptop\"\nhash = \"h\"\ncreated = 1\n\n[[devices]]\nname = \"x7k2m9qp3d4a\"\nhash = \"h2\"\ncreated = 2\nlabel = \"handy\"\n",
        )
        .unwrap();
        assert_eq!(alt.device_label("laptop"), "laptop");
        assert_eq!(alt.device_label("x7k2m9qp3d4a"), "handy");
        assert_eq!(alt.device_label("unbekannt"), "unbekannt");
        let aus = toml::to_string(&alt).unwrap();
        assert!(
            aus.matches("label").count() == 1,
            "leeres Label wird nicht geschrieben"
        );
    }

    #[test]
    fn listennamen_aus_der_adresse() {
        assert_eq!(
            list_name_from_url("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
            "StevenBlack: hosts"
        );
        assert_eq!(
            list_name_from_url("https://example.org/lists/ads.txt?x=1"),
            "example.org: ads"
        );
        assert_eq!(list_name_from_url("https://example.org"), "example.org");
        assert!(is_generated_name(
            "raw.githubusercontent.com 1",
            "https://raw.githubusercontent.com/a/b/c.txt"
        ));
        assert!(!is_generated_name("OISD", "https://oisd.nl/list"));
        assert!(!is_generated_name("oisd.nl Extra", "https://oisd.nl/list"));
    }
}
