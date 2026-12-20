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
    pub timings: Vec<Timing>,
    /// Nutzer, dem das Profil gehört (Kennung aus `State.users`). Leer = Admin.
    pub owner: Option<String>,
    /// Kinderprofil: nur der Admin ändert es, und der Admin sieht sein Log immer.
    pub kid: bool,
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
    /// Weggeklickte Meldungen (Kennungen).
    pub dismissed: Vec<String>,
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
                        .is_none_or(|x| x.share_log)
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
        let mut st = st;
        st.migrate();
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
            st.std_mut().rules.push(Rule {
                kind: RuleKind::Deny,
                pattern: "x.com".into(),
            });
        })
        .unwrap();
        s.update(|st| {
            st.std_mut().lists.push(ListSrc {
                name: "L".into(),
                url: "https://l".into(),
                enabled: true,
            });
        })
        .unwrap();
        let s2 = Store::open(p.clone(), State::default()).unwrap();
        let st = s2.snapshot();
        assert_eq!(st.std().rules.len(), 1);
        assert_eq!(st.std().lists[0].name, "L");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn alte_datei_wird_zum_profil_standard() {
        let p = std::env::temp_dir().join(format!("ostrich-mig-{}.toml", std::process::id()));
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
        let s = Store::open(p.clone(), State::default()).unwrap();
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
        // Gespeichert wird nur noch im neuen Format; ein zweiter Start liest dasselbe.
        s.update(|_| ()).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("[[profiles]]") && !text.contains("\nrules ="));
        let again = Store::open(p.clone(), State::default()).unwrap().snapshot();
        assert_eq!(again.std().rules, st.std().rules);
        assert_eq!(again.profiles.len(), 1);
        let _ = std::fs::remove_file(&p);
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
}
