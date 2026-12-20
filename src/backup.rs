//! Export und Import der Konfiguration, um auf einem anderen Server neu zu starten (oder Teile zu übertragen).
//!
//! Format: JSON mit Kopf (`format`, `format_version`, `ostrich_version`, `created`, `parts`) und je Teil einem Abschnitt.
//! Teile: `profiles` (komplett, mit Regeln, Listen, Kategorien, Diensten, Zeitplänen), `rules`, `lists`
//! (nur diese aus den Profilen), `devices` (mit Geräteschlüssel-Hashes), `users` (mit Passwort-Hashes),
//! `settings` (Upstream, Log, Karte, SSO-Einstellungen ohne Secret) und `admin` (Admin-Passwort-Hash).
//! Nie enthalten: `.env`, OIDC-Secret, API-Token, Cloudflare-Token, Log, Statistik, Cache.
//! Der Import ersetzt nichts blind: Er rechnet erst einen neuen Stand aus (Vorschau) und sichert vor dem
//! Übernehmen den alten Stand in `backup/`.
use crate::live::BlockResponse;
use crate::querylog::LogMode;
use crate::state::{
    DeviceKey, ListSrc, OidcSettings, Profile, Rule, STANDARD, Schedule, State, Timing, User,
    normalize_pattern,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

pub const FORMAT: &str = "ostrich-export";
pub const VERSION: u32 = 1;
/// Alle Teile in der Reihenfolge der Oberfläche. Die Vorgabe für „Alles“ lässt `admin` weg.
pub const PARTS: [&str; 7] = [
    "profiles", "rules", "lists", "devices", "users", "settings", "admin",
];
/// Größte erlaubte Exportdatei (Bytes).
pub const MAX_BYTES: usize = 2 * 1024 * 1024;

const MAX_DEVICES: usize = 200;
const MAX_RULES: usize = 5000;
const MAX_LISTS: usize = 50;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub block_response: Option<BlockResponse>,
    pub log_mode: Option<LogMode>,
    pub log_retention_days: Option<u64>,
    pub map_enabled: Option<bool>,
    pub update_check: Option<bool>,
    pub upstream: Option<String>,
    pub upstream_fallback: Option<Vec<String>>,
    pub oidc: Option<OidcSettings>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Export {
    pub format: String,
    pub format_version: u32,
    pub ostrich_version: String,
    pub created: u64,
    pub parts: Vec<String>,
    pub profiles: Vec<Profile>,
    pub schedules: Vec<Schedule>,
    pub devices: Vec<DeviceKey>,
    /// Pfad-Schlüssel der DoH-Adresse und der Altzugang (gehören zu den Geräten).
    pub slug: Option<String>,
    pub legacy_off: Option<bool>,
    pub users: Vec<User>,
    pub settings: Option<Settings>,
    pub admin_hash: Option<String>,
}

/// Teile bereinigen: nur bekannte, ohne Doppelte. `profiles` deckt `rules` und `lists` ab.
pub fn clean_parts<S: AsRef<str>>(want: &[S]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in PARTS {
        if want.iter().any(|w| w.as_ref() == p) {
            out.push(p.to_string());
        }
    }
    if out.iter().any(|p| p == "profiles") {
        out.retain(|p| p != "rules" && p != "lists");
    }
    out
}

/// Standardauswahl: alles außer dem Admin-Passwort.
pub fn default_parts() -> Vec<String> {
    clean_parts(&["profiles", "devices", "users", "settings"])
}

/// Export bauen. `profile` schränkt Profile, Regeln, Listen und Geräte auf ein Profil ein.
pub fn export(st: &State, parts: &[String], profile: Option<&str>) -> Result<Export, String> {
    let parts = clean_parts(parts);
    if parts.is_empty() {
        return Err("Nichts ausgewählt".into());
    }
    if let Some(id) = profile
        && st.find_profile(id).is_none()
    {
        return Err(format!("Profil unbekannt: {id}"));
    }
    let has = |p: &str| parts.iter().any(|x| x == p);
    let sel: Vec<&Profile> = st
        .profiles
        .iter()
        .filter(|p| profile.is_none_or(|id| p.id == id))
        .collect();
    let mut ex = Export {
        format: FORMAT.into(),
        format_version: VERSION,
        ostrich_version: env!("CARGO_PKG_VERSION").into(),
        created: crate::querylog::now_secs(),
        parts: parts.clone(),
        ..Default::default()
    };
    if has("profiles") {
        ex.profiles = sel.iter().map(|p| (*p).clone()).collect();
        let used: HashSet<&str> = sel
            .iter()
            .flat_map(|p| p.timings.iter().map(|t| t.schedule.as_str()))
            .collect();
        ex.schedules = st
            .schedules
            .iter()
            .filter(|s| profile.is_none() || used.contains(s.id.as_str()))
            .cloned()
            .collect();
    } else if has("rules") || has("lists") {
        ex.profiles = sel
            .iter()
            .map(|p| Profile {
                id: p.id.clone(),
                name: p.name.clone(),
                rules: if has("rules") {
                    p.rules.clone()
                } else {
                    vec![]
                },
                lists: if has("lists") {
                    p.lists.clone()
                } else {
                    vec![]
                },
                ..Default::default()
            })
            .collect();
    }
    if has("devices") {
        ex.devices = st
            .devices
            .iter()
            .filter(|d| profile.is_none_or(|id| d.profile == id))
            .cloned()
            .collect();
        if profile.is_none() {
            ex.slug = st.slug.clone();
            ex.legacy_off = Some(st.legacy_off);
        }
    }
    if has("users") {
        ex.users = st.users.clone();
    }
    if has("settings") {
        ex.settings = Some(Settings {
            block_response: st.block_response,
            log_mode: st.log_mode,
            log_retention_days: st.log_retention_days,
            map_enabled: st.map_enabled,
            update_check: st.update_check,
            upstream: st.upstream.clone(),
            upstream_fallback: st.upstream_fallback.clone(),
            oidc: st.oidc.clone(),
        });
        if profile.is_none() {
            ex.schedules = st.schedules.clone();
        }
    }
    if has("admin") {
        ex.admin_hash = st.admin_hash.clone();
    }
    Ok(ex)
}

pub fn to_json(ex: &Export) -> String {
    serde_json::to_string_pretty(ex).unwrap_or_default()
}

pub fn parse(text: &str) -> Result<Export, String> {
    if text.len() > MAX_BYTES {
        return Err("Datei zu groß".into());
    }
    let ex: Export =
        serde_json::from_str(text).map_err(|e| format!("Keine gültige Exportdatei: {e}"))?;
    if ex.format != FORMAT {
        return Err("Das ist keine Ostrich-Exportdatei".into());
    }
    if ex.format_version != VERSION {
        return Err(format!(
            "Format {} wird nicht unterstützt (erwartet {VERSION})",
            ex.format_version
        ));
    }
    Ok(ex)
}

fn valid_pw_hash(h: &str) -> bool {
    let p: Vec<&str> = h.split('$').collect();
    p.len() == 4
        && p[0] == "pbkdf2"
        && p[1]
            .parse::<u32>()
            .is_ok_and(|n| (1..=2_000_000).contains(&n))
        && p[2..]
            .iter()
            .all(|x| !x.is_empty() && x.len() <= 128 && x.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn valid_profile_id(id: &str) -> bool {
    (1..=24).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
}

fn valid_device_name(n: &str) -> bool {
    (1..=32).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_list_url(u: &str) -> bool {
    u.len() <= 500 && (u.starts_with("https://") || u.starts_with("http://") || u.starts_with('/'))
}

/// Ergebnis der Prüfung: der neue Stand, was sich ändert, und was verworfen wurde.
#[derive(Debug)]
pub struct Plan {
    pub next: State,
    pub lines: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Default, Clone, Copy)]
struct Count {
    new: usize,
    replaced: usize,
    same: usize,
}

fn same<T: Serialize>(a: &T, b: &T) -> bool {
    serde_json::to_string(a).ok() == serde_json::to_string(b).ok()
}

fn line(name: &str, c: Count) -> String {
    let mut v = Vec::new();
    if c.new > 0 {
        v.push(format!("{} neu", c.new));
    }
    if c.replaced > 0 {
        v.push(format!("{} geändert", c.replaced));
    }
    if c.same > 0 {
        v.push(format!("{} unverändert", c.same));
    }
    if v.is_empty() {
        v.push("nichts".into());
    }
    format!("{name}: {}", v.join(", "))
}

/// Prüft die Datei und rechnet den Stand nach dem Import aus. `sel` = die Teile, die der Nutzer übernehmen will
/// (nur solche, die auch in der Datei stehen, zählen). Ändert nichts am laufenden Stand.
pub async fn plan(
    cur: &State,
    ex: &Export,
    sel: &[String],
    admin_user: &str,
) -> Result<Plan, String> {
    let parts: Vec<String> = clean_parts(sel)
        .into_iter()
        .filter(|p| {
            ex.parts.iter().any(|x| x == p)
                || (matches!(p.as_str(), "rules" | "lists")
                    && ex.parts.iter().any(|x| x == "profiles"))
        })
        .collect();
    if parts.is_empty() {
        return Err("Aus der Datei ist nichts ausgewählt".into());
    }
    let has = |p: &str| parts.iter().any(|x| x == p);
    let mut next = cur.clone();
    let mut lines = Vec::new();
    let mut warn: Vec<String> = Vec::new();
    // „Regeln“ oder „Listen“ aus einer vollständigen Datei: wie ein Teilexport behandeln.
    let full_profiles = has("profiles");

    // Zeitpläne vor den Profilen: Profile verweisen darauf.
    if full_profiles || has("settings") {
        let mut c = Count::default();
        for s in &ex.schedules {
            let ok = !s.id.is_empty()
                && s.id.len() <= 16
                && s.id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !s.name.is_empty()
                && s.name.chars().count() <= 30
                && s.days & 0x7f != 0
                && s.days <= 0x7f
                && s.from < 1440
                && s.to < 1440
                && s.from != s.to;
            if !ok {
                warn.push(format!("Zeitplan „{}“ übersprungen (ungültig)", s.name));
                continue;
            }
            match next.schedules.iter_mut().find(|x| x.id == s.id) {
                Some(x) => {
                    if *x != *s {
                        c.replaced += 1;
                    } else {
                        c.same += 1;
                    }
                    *x = s.clone();
                }
                None => {
                    if next.schedules.len() >= 20 {
                        warn.push(format!("Zeitplan „{}“ übersprungen (mehr als 20)", s.name));
                        continue;
                    }
                    next.schedules.push(s.clone());
                    c.new += 1;
                }
            }
        }
        if c.new + c.replaced > 0 {
            lines.push(line("Zeitpläne", c));
        }
    }

    // Nutzer vor den Profilen: Profile verweisen auf Besitzer.
    if has("users") {
        let mut c = Count::default();
        for u in &ex.users {
            let id = u.id.trim().to_string();
            if !crate::users::valid_id(&id, admin_user) || !valid_pw_hash(&u.hash) {
                warn.push(format!("Nutzer „{id}“ übersprungen (ungültig)"));
                continue;
            }
            let mut u = u.clone();
            u.id = id.clone();
            u.name.truncate(80);
            u.email.truncate(120);
            match next.users.iter_mut().find(|x| x.id == id) {
                Some(x) => {
                    if same(x, &u) {
                        c.same += 1;
                    } else {
                        c.replaced += 1;
                    }
                    *x = u;
                }
                None => {
                    if next.users.len() >= crate::users::MAX_USERS {
                        warn.push(format!(
                            "Nutzer „{id}“ übersprungen (mehr als {})",
                            crate::users::MAX_USERS
                        ));
                        continue;
                    }
                    next.users.push(u);
                    c.new += 1;
                }
            }
        }
        lines.push(line("Nutzer", c));
    }

    if full_profiles {
        let mut c = Count::default();
        for p in &ex.profiles {
            if !valid_profile_id(&p.id) {
                warn.push(format!(
                    "Profil „{}“ übersprungen (Kennung ungültig)",
                    p.name
                ));
                continue;
            }
            let mut q = sanitize_profile(p, &next, &mut warn);
            // Besitzer muss es geben (Nutzer vorhanden oder gerade importiert), sonst gehört das Profil dem Admin.
            if let Some(o) = q.owner.clone()
                && !next.users.iter().any(|u| u.id == o)
            {
                warn.push(format!(
                    "Profil „{}“: Besitzer „{o}“ fehlt, gehört jetzt dem Admin",
                    q.name
                ));
                q.owner = None;
            }
            match next.profiles.iter().position(|x| x.id == q.id) {
                Some(i) => {
                    if same(&next.profiles[i], &q) {
                        c.same += 1;
                    } else {
                        c.replaced += 1;
                    }
                    next.profiles[i] = q;
                }
                None => {
                    if next.profiles.len() >= crate::profui::MAX_PROFILES {
                        warn.push(format!(
                            "Profil „{}“ übersprungen (mehr als {})",
                            q.name,
                            crate::profui::MAX_PROFILES
                        ));
                        continue;
                    }
                    next.profiles.push(q);
                    c.new += 1;
                }
            }
        }
        lines.push(line("Profile (mit Regeln, Listen, Diensten)", c));
    } else if has("rules") || has("lists") {
        let (mut r_new, mut l_new, mut skipped) = (0usize, 0usize, 0usize);
        for p in &ex.profiles {
            let Some(t) = next.profiles.iter_mut().find(|x| x.id == p.id) else {
                skipped += 1;
                continue;
            };
            if has("rules") {
                for r in p.rules.iter().take(MAX_RULES) {
                    let Some(pat) = normalize_pattern(&r.pattern) else {
                        continue;
                    };
                    if t.rules.len() < MAX_RULES
                        && !t.rules.iter().any(|x| x.kind == r.kind && x.pattern == pat)
                    {
                        t.rules.push(Rule {
                            kind: r.kind,
                            pattern: pat,
                        });
                        r_new += 1;
                    }
                }
            }
            if has("lists") {
                for l in p.lists.iter().take(MAX_LISTS) {
                    if l.name.is_empty() || l.name.chars().count() > 60 || !valid_list_url(&l.url) {
                        continue;
                    }
                    if t.lists.len() < MAX_LISTS && !t.lists.iter().any(|x| x.url == l.url) {
                        t.lists.push(l.clone());
                        l_new += 1;
                    }
                }
            }
        }
        if has("rules") {
            lines.push(format!(
                "Regeln: {r_new} neu hinzugefügt (bestehende bleiben)"
            ));
        }
        if has("lists") {
            lines.push(format!(
                "Eigene Listen: {l_new} neu hinzugefügt (bestehende bleiben)"
            ));
        }
        if skipped > 0 {
            warn.push(format!("{skipped} Profil(e) aus der Datei gibt es hier nicht, dafür wurde nichts übernommen. Zuerst „Profile“ importieren"));
        }
    }

    if has("devices") {
        let mut c = Count::default();
        for d in &ex.devices {
            let hash_ok = d.hash.len() == 64
                && d.hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !valid_device_name(&d.name) || !hash_ok {
                warn.push(format!("Gerät „{}“ übersprungen (ungültig)", d.name));
                continue;
            }
            let mut d = d.clone();
            d.label = d
                .label
                .chars()
                .filter(|c| !c.is_control())
                .take(32)
                .collect();
            if !next.profiles.iter().any(|p| p.id == d.profile) {
                warn.push(format!(
                    "Gerät „{}“: Profil „{}“ fehlt, jetzt „Standard“",
                    d.name, d.profile
                ));
                d.profile = STANDARD.into();
            }
            match next.devices.iter_mut().find(|x| x.name == d.name) {
                Some(x) => {
                    if *x == d {
                        c.same += 1;
                    } else {
                        c.replaced += 1;
                    }
                    *x = d;
                }
                None => {
                    if next.devices.len() >= MAX_DEVICES {
                        warn.push(format!(
                            "Gerät „{}“ übersprungen (mehr als {MAX_DEVICES})",
                            d.name
                        ));
                        continue;
                    }
                    next.devices.push(d);
                    c.new += 1;
                }
            }
        }
        if let Some(s) = &ex.slug
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            next.slug = Some(s.clone());
        }
        if let Some(l) = ex.legacy_off {
            next.legacy_off = l;
        }
        lines.push(line("Geräte (mit Schlüsseln)", c));
    }

    if has("settings")
        && let Some(s) = &ex.settings
    {
        let mut n = 0;
        if let Some(v) = s.block_response {
            next.block_response = Some(v);
            n += 1;
        }
        if let Some(v) = s.log_mode {
            next.log_mode = Some(v);
            n += 1;
        }
        if let Some(v) = s.log_retention_days.filter(|d| matches!(d, 1 | 7 | 30)) {
            next.log_retention_days = Some(v);
            n += 1;
        }
        if let Some(v) = s.map_enabled {
            next.map_enabled = Some(v);
            n += 1;
        }
        if let Some(v) = s.update_check {
            next.update_check = Some(v);
            n += 1;
        }
        if let Some(u) = &s.upstream {
            match crate::upstream::validate_upstream(u, 200).await {
                Ok(u) => {
                    next.upstream = Some(u);
                    n += 1;
                }
                Err(_) => warn.push("Upstream aus der Datei ungültig, bisheriger bleibt".into()),
            }
        }
        if let Some(fbs) = &s.upstream_fallback {
            let mut ok = Vec::new();
            for f in fbs.iter().take(3) {
                match crate::upstream::validate_upstream(f, 200).await {
                    Ok(f) => ok.push(f),
                    Err(_) => {
                        warn.push("Ein Ausweichziel aus der Datei ist ungültig und fehlt".into());
                    }
                }
            }
            next.upstream_fallback = Some(ok);
            n += 1;
        }
        if let Some(o) = &s.oidc {
            let mut o = o.clone();
            for v in [
                &mut o.issuer,
                &mut o.client_id,
                &mut o.admin_group,
                &mut o.user_group,
                &mut o.groups_claim,
                &mut o.scopes,
                &mut o.admin_email,
                &mut o.redirect_url,
            ] {
                v.truncate(300);
            }
            next.oidc = Some(o);
            n += 1;
            warn.push("SSO-Einstellungen übernommen. Das Client-Secret gehört nicht zum Export: dort in `.env` (`OSTRICH_OIDC_SECRET`) oder unter Einstellungen → SSO setzen".into());
        }
        lines.push(format!("Einstellungen: {n} Werte übernommen"));
    }

    if has("admin")
        && let Some(h) = &ex.admin_hash
    {
        if valid_pw_hash(h) {
            next.admin_hash = Some(h.clone());
            lines.push("Admin-Passwort: wird ersetzt".into());
        } else {
            warn.push("Admin-Passwort-Hash ungültig, übersprungen".into());
        }
    }

    next.migrate();
    Ok(Plan {
        next,
        lines,
        warnings: warn,
    })
}

fn sanitize_profile(p: &Profile, st: &State, warn: &mut Vec<String>) -> Profile {
    let mut q = Profile {
        id: p.id.clone(),
        name: p.name.trim().chars().take(30).collect(),
        rebinding: p.rebinding,
        cname_guard: p.cname_guard,
        idn_guard: p.idn_guard,
        safesearch: p.safesearch,
        owner: p.owner.clone().filter(|o| !o.is_empty()),
        kid: p.kid,
        upstream: p
            .upstream
            .clone()
            .filter(|u| crate::views::preset_choice(u).is_some()),
        upstream_fallback: p
            .upstream_fallback
            .clone()
            .filter(|u| crate::views::preset_choice(u).is_some()),
        ..Default::default()
    };
    q.safesearch.youtube = q.safesearch.youtube.min(2);
    if q.name.is_empty() {
        q.name = q.id.clone();
    }
    let mut seen = HashSet::new();
    for r in p.rules.iter().take(MAX_RULES) {
        match normalize_pattern(&r.pattern) {
            Some(pat) if seen.insert((r.kind as u8, pat.clone())) => q.rules.push(Rule {
                kind: r.kind,
                pattern: pat,
            }),
            Some(_) => {}
            None => warn.push(format!(
                "Profil „{}“: Regel „{}“ verworfen",
                q.name,
                r.pattern.chars().take(40).collect::<String>()
            )),
        }
    }
    let mut urls = HashSet::new();
    for l in p.lists.iter().take(MAX_LISTS) {
        if l.name.is_empty() || l.name.chars().count() > 60 || !valid_list_url(&l.url) {
            warn.push(format!(
                "Profil „{}“: Liste „{}“ verworfen (Name oder Adresse ungültig)",
                q.name,
                l.name.chars().take(40).collect::<String>()
            ));
            continue;
        }
        if urls.insert(l.url.clone()) {
            if l.url.starts_with('/') {
                warn.push(format!("Profil „{}“: Liste „{}“ ist ein lokaler Dateipfad und muss auf dem neuen Server existieren", q.name, l.name));
            }
            q.lists.push(ListSrc {
                name: l.name.clone(),
                url: l.url.clone(),
                enabled: l.enabled,
            });
        }
    }
    for c in &p.categories {
        if crate::catalog::find(c).is_some() {
            if !q.categories.contains(c) {
                q.categories.push(c.clone());
            }
        } else {
            warn.push(format!(
                "Profil „{}“: Kategorie „{c}“ gibt es hier nicht",
                q.name
            ));
        }
    }
    for s in &p.services {
        if crate::catalog::service(s).is_some() {
            if !q.services.contains(s) {
                q.services.push(s.clone());
            }
        } else {
            warn.push(format!(
                "Profil „{}“: Dienst „{s}“ gibt es hier nicht",
                q.name
            ));
        }
    }
    for t in &p.timings {
        if st.schedules.iter().any(|s| s.id == t.schedule) {
            q.timings.push(Timing {
                id: t.id.clone(),
                schedule: t.schedule.clone(),
                invert: t.invert,
            });
        } else {
            warn.push(format!(
                "Profil „{}“: Zeitplan „{}“ fehlt, Zeitsperre für „{}“ verworfen",
                q.name, t.schedule, t.id
            ));
        }
    }
    q
}

/// Aktuellen Stand vor einem Import sichern: `<dir>/backup/state-<Zeit>.toml`. Behält die letzten 10.
pub fn backup_state(dir: &Path, st: &State) -> Result<String, String> {
    let d = dir.join("backup");
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    let name = format!("state-{}.toml", crate::querylog::now_secs());
    let path = d.join(&name);
    let text = toml::to_string(st).map_err(|e| e.to_string())?;
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    let mut all = list_backups(dir);
    all.sort();
    while all.len() > 10 {
        let _ = std::fs::remove_file(d.join(all.remove(0)));
    }
    Ok(name)
}

/// Namen der vorhandenen Sicherungen, neueste zuletzt.
pub fn list_backups(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir.join("backup"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("state-") && n.ends_with(".toml"))
        .collect();
    v.sort();
    v
}

/// Plan übernehmen: alten Stand sichern, neuen speichern, laufende Teile und Listen aktualisieren.
/// Gibt den Namen der Sicherung zurück.
pub async fn apply(app: &crate::app::App, plan: Plan) -> Result<String, String> {
    let cur = app.store.snapshot();
    let name = backup_state(std::path::Path::new(&app.cfg.data_dir), &cur)?;
    let next = plan.next;
    app.store.update(|s| *s = next)?;
    crate::sync::refresh_live(app);
    let st = app.store.snapshot();
    if let Some(b) = st.block_response {
        app.live.set_block(b);
    }
    if let Some(m) = st.log_mode {
        app.log.set_mode(m);
    }
    if let Some(d) = st.log_retention_days {
        app.live.set_retention_days(d);
    }
    if let Some(on) = st.map_enabled {
        app.geo.set_enabled(on);
    }
    app.reload_lists().await;
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ListSrc, RuleKind};

    fn sample() -> State {
        let mut st = State::default();
        st.migrate();
        st.std_mut().categories = vec!["werbung".into()];
        st.std_mut().rules.push(Rule {
            kind: RuleKind::Deny,
            pattern: "x.com".into(),
        });
        st.std_mut().lists.push(ListSrc {
            name: "L".into(),
            url: "https://l.example/a.txt".into(),
            enabled: true,
        });
        let mut kid = crate::templates::build(&mut st, "fokus").unwrap();
        kid.id = "fokus".into();
        kid.name = "Fokus".into();
        st.profiles.push(kid);
        st.devices.push(DeviceKey {
            label: String::new(),
            name: "pixel".into(),
            hash: "a".repeat(64),
            created: 1,
            profile: "fokus".into(),
        });
        st.users.push(User {
            id: "anna".into(),
            hash: crate::auth::hash_password("geheimgeheim"),
            ..Default::default()
        });
        st.block_response = Some(BlockResponse::default());
        st.admin_hash = Some(crate::auth::hash_password("adminadmin"));
        st
    }

    fn sel(p: &[&str]) -> Vec<String> {
        clean_parts(p)
    }

    #[tokio::test]
    async fn gesamtexport_auf_leeren_server() {
        let src = sample();
        let ex = export(&src, &default_parts(), None).unwrap();
        assert!(ex.admin_hash.is_none(), "Admin-Hash nur auf Wunsch");
        let json = to_json(&ex);
        let back = parse(&json).unwrap();
        let mut empty = State::default();
        empty.migrate();
        let plan = plan(&empty, &back, &default_parts(), "admin")
            .await
            .unwrap();
        let n = &plan.next;
        assert_eq!(n.profiles.len(), 2);
        assert_eq!(n.std().rules.len(), 1);
        assert_eq!(n.devices[0].hash, "a".repeat(64));
        assert_eq!(n.devices[0].profile, "fokus");
        assert_eq!(n.users.len(), 1);
        assert_eq!(n.schedules.len(), 1);
        assert!(
            n.profile("fokus")
                .timings
                .iter()
                .all(|t| n.schedules.iter().any(|s| s.id == t.schedule))
        );
        assert!(n.admin_hash.is_none());
        assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
    }

    #[tokio::test]
    async fn teilexport_regeln_fuegt_nur_hinzu() {
        let src = sample();
        let ex = export(&src, &sel(&["rules"]), Some("standard")).unwrap();
        assert_eq!(ex.profiles.len(), 1);
        assert!(ex.profiles[0].lists.is_empty() && ex.devices.is_empty() && ex.users.is_empty());
        let mut dst = State::default();
        dst.migrate();
        dst.std_mut().rules.push(Rule {
            kind: RuleKind::Allow,
            pattern: "y.com".into(),
        });
        let p = plan(&dst, &ex, &sel(&["rules"]), "admin").await.unwrap();
        assert_eq!(p.next.std().rules.len(), 2);
        assert!(p.next.std().lists.is_empty());
        // Zweiter Import ändert nichts mehr.
        let p2 = plan(&p.next, &ex, &sel(&["rules"]), "admin").await.unwrap();
        assert_eq!(p2.next.std().rules, p.next.std().rules);
    }

    #[tokio::test]
    async fn ein_profil_mit_geraeten() {
        let src = sample();
        let ex = export(&src, &sel(&["profiles", "devices"]), Some("fokus")).unwrap();
        assert_eq!(ex.profiles.len(), 1);
        assert_eq!(ex.devices.len(), 1);
        assert_eq!(ex.schedules.len(), 1);
        assert!(ex.slug.is_none());
        assert!(export(&src, &sel(&["profiles"]), Some("gibt-es-nicht")).is_err());
    }

    #[tokio::test]
    async fn schlechte_daten_werden_verworfen() {
        let mut ex = Export {
            format: FORMAT.into(),
            format_version: VERSION,
            parts: sel(&["profiles", "devices", "users"]),
            ..Default::default()
        };
        ex.profiles.push(Profile {
            id: "../etc".into(),
            name: "böse".into(),
            ..Default::default()
        });
        ex.profiles.push(Profile {
            id: "gut".into(),
            name: "Gut".into(),
            categories: vec!["gibt-es-nicht".into(), "werbung".into()],
            rules: vec![Rule {
                kind: RuleKind::Deny,
                pattern: "kein domain".into(),
            }],
            lists: vec![ListSrc {
                name: "x".into(),
                url: "ftp://x".into(),
                enabled: true,
            }],
            owner: Some("niemand".into()),
            ..Default::default()
        });
        ex.devices.push(DeviceKey {
            label: String::new(),
            name: "a b".into(),
            hash: "zz".into(),
            created: 0,
            profile: "x".into(),
        });
        ex.users.push(User {
            id: "admin".into(),
            hash: "klartext".into(),
            ..Default::default()
        });
        let mut cur = State::default();
        cur.migrate();
        let p = plan(&cur, &ex, &sel(&["profiles", "devices", "users"]), "admin")
            .await
            .unwrap();
        assert_eq!(p.next.profiles.len(), 2);
        let g = p.next.profile("gut");
        assert_eq!(g.categories, ["werbung"]);
        assert!(g.rules.is_empty() && g.lists.is_empty() && g.owner.is_none());
        assert!(p.next.devices.is_empty() && p.next.users.is_empty());
        assert!(p.warnings.len() >= 6, "{:?}", p.warnings);
    }

    #[test]
    fn dateien_pruefen() {
        assert!(parse("{}").is_err());
        assert!(parse("kein json").is_err());
        let ex = export(&sample(), &default_parts(), None).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&to_json(&ex)).unwrap();
        v["format_version"] = 99.into();
        assert!(parse(&v.to_string()).unwrap_err().contains("99"));
    }

    #[test]
    fn sicherung_behaelt_zehn() {
        let d = std::env::temp_dir().join(format!("ostrich-bk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("backup")).unwrap();
        for i in 0..12 {
            std::fs::write(d.join(format!("backup/state-{}.toml", 100 + i)), "").unwrap();
        }
        let name = backup_state(&d, &State::default()).unwrap();
        let all = list_backups(&d);
        assert_eq!(all.len(), 10);
        assert!(all.contains(&name));
        let _ = std::fs::remove_dir_all(&d);
    }
}
