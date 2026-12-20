//! REST-API (JSON) auf dem Admin-Port unter `/api/v1/`. Anmeldung nur per `Authorization: Bearer <api_token>`
//! (Config `api_token`, mindestens 32 Zeichen, sonst aus). Kein Cookie, daher kein CSRF-Thema.
use crate::app::App;
use crate::querylog::{now_secs, to_json};
use crate::state::{ListSrc, Rule, RuleKind, normalize_pattern};
use hyper::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;

pub const MIN_TOKEN: usize = 32;

pub fn token_ok(app: &App, bearer: &str) -> bool {
    let want = app.cfg.api_token.as_bytes();
    want.len() >= MIN_TOKEN
        && want.len() == bearer.len()
        && want
            .iter()
            .zip(bearer.bytes())
            .fold(0u8, |a, (x, y)| a | (x ^ y))
            == 0
}

fn err(code: StatusCode, msg: &str) -> (StatusCode, String) {
    (code, json!({ "error": msg }).to_string())
}

#[allow(clippy::needless_pass_by_value)] // Aufrufer übergeben fast immer ein frisches `json!`
fn ok(v: Value) -> (StatusCode, String) {
    (StatusCode::OK, v.to_string())
}

#[derive(Deserialize)]
struct NewRule {
    kind: String,
    pattern: String,
}

#[derive(Deserialize)]
struct NewList {
    name: String,
    url: String,
}

#[derive(Deserialize)]
struct Url {
    url: String,
}

/// Alle Aufrufe der REST-API mit Beispiel und Zweck. Daraus entsteht die Tabelle in `docs/api.md`
/// (`UPDATE_DOCS=1 cargo test --test docs`); ein Test stellt sicher, dass jeder Pfad hier steht.
pub const ROUTES: &[(&str, &str, &str)] = &[
    ("GET", "/api/v1/status", "Zähler von heute, Version"),
    (
        "GET",
        "/api/v1/stats?days=1..30",
        "Zähler, Top-Domains und geschätzte Ersparnis (`saved_bytes_estimate`, nur Schätzung)",
    ),
    (
        "GET",
        "/api/v1/log?limit=n",
        "Anfragen, neueste zuerst. Optional q (Teil der Domain oder des Geräts), device, action (block oder allow), since (Unix-Sekunden), before (Wert von next aus der letzten Antwort). Antwort: events und next (Zahl für die nächste Seite oder null)",
    ),
    (
        "GET",
        "/api/v1/notifications",
        "offene Meldungen (neue Version, Empfehlung für den lokalen Resolver) und dessen Zustand",
    ),
    (
        "GET",
        "/api/v1/sync",
        "geteilter Stand für Folge-Nodes (ohne Admin-Passwort)",
    ),
    (
        "GET",
        "/api/v1/profiles",
        "alle Profile mit Geräten und Einstellungen",
    ),
    (
        "POST",
        "/api/v1/profiles",
        "`{\"name\":\"Kinder\",\"from\":\"standard\"}` (`from` optional, kopiert ein Profil)",
    ),
    (
        "POST",
        "/api/v1/profiles/rename",
        "`{\"id\":\"kinder\",\"name\":\"Kids\"}`",
    ),
    (
        "DELETE",
        "/api/v1/profiles?id=kinder",
        "Profil löschen, seine Geräte wechseln zu „standard“",
    ),
    (
        "GET",
        "/api/v1/profile?profile=kinder",
        "ein Profil im Detail",
    ),
    (
        "GET",
        "/api/v1/templates",
        "Profilvorlagen (`werbung`, `standard`, `streng`, `kind`, `fokus`); anlegen mit `from: \"vorlage:kind\"`",
    ),
    (
        "GET",
        "/api/v1/export?parts=profiles,devices,users,settings&profile=kinder",
        "Konfiguration als Datei (JSON). Teile: `profiles`, `rules`, `lists`, `devices`, `users`, `settings`, `admin`; ohne `parts` alles außer `admin`; `profile` schränkt ein. Enthält Hashes von Geräteschlüsseln und Passwörtern: vertraulich",
    ),
    (
        "POST",
        "/api/v1/import?parts=profiles&apply=1",
        "Exportdatei als Body (bis 2 MiB). Ohne `apply=1` nur Vorschau, mit `apply=1` wird der alte Stand gesichert und übernommen",
    ),
    ("GET", "/api/v1/users", "Nutzer mit Profilen"),
    (
        "POST",
        "/api/v1/users",
        "`{\"id\":\"anna\",\"password\":\"…(mind. 10 Zeichen)\",\"kid\":false}`",
    ),
    (
        "POST",
        "/api/v1/users/password",
        "`{\"id\":\"anna\",\"password\":\"…\"}`",
    ),
    (
        "DELETE",
        "/api/v1/users?id=anna",
        "Nutzer löschen, Profile gehen an den Admin",
    ),
    (
        "POST",
        "/api/v1/password-login",
        "`{\"enabled\":true}` schaltet den Passwort-Login der Weboberfläche wieder ein (Notausgang). Abschalten geht nur in der Oberfläche nach einer SSO-Anmeldung.",
    ),
    ("GET", "/api/v1/devices", "Geräte mit Profil"),
    (
        "POST",
        "/api/v1/devices/profile",
        "`{\"name\":\"handy\",\"profile\":\"kinder\"}`",
    ),
    ("GET", "/api/v1/rules", "Regeln"),
    (
        "POST",
        "/api/v1/rules",
        "`{\"kind\":\"allow|deny\",\"pattern\":\"x.com\"}`",
    ),
    ("DELETE", "/api/v1/rules?pattern=x.com", "Regel löschen"),
    ("GET", "/api/v1/lists", "Listen mit Status"),
    (
        "POST",
        "/api/v1/lists",
        "`{\"name\":\"…\",\"url\":\"https://…\"}`",
    ),
    ("DELETE", "/api/v1/lists?url=…", "Liste entfernen"),
    ("POST", "/api/v1/lists/toggle", "`{\"url\":\"…\"}`"),
    ("POST", "/api/v1/lists/reload", "Listen neu laden"),
    (
        "POST",
        "/api/v1/categories",
        "`{\"id\":\"werbung\",\"enabled\":true}`",
    ),
    (
        "POST",
        "/api/v1/services",
        "`{\"id\":\"tiktok\",\"enabled\":true}`",
    ),
    (
        "POST",
        "/api/v1/safesearch",
        "`{\"google\":true,\"bing\":true,\"duckduckgo\":true,\"youtube\":0|1|2}`, alle Felder optional",
    ),
    (
        "POST",
        "/api/v1/rebinding",
        "`{\"enabled\":true|false|null}` (`null` = Wert aus der Konfiguration)",
    ),
    (
        "POST",
        "/api/v1/cname",
        "`{\"enabled\":true|false|null}` Tracker-Tarnung per CNAME erkennen (`null` = an)",
    ),
    (
        "POST",
        "/api/v1/idn",
        "`{\"enabled\":true|false|null}` gefälschte IDN-Domains blocken (`null` = an)",
    ),
];

/// Profil aus `?profile=` (Vorgabe: Standard). `None` = unbekannt.
fn profile_id(app: &App, query: &HashMap<String, String>) -> Option<String> {
    let want = query
        .get("profile")
        .map(String::as_str)
        .unwrap_or(crate::state::STANDARD);
    app.store
        .snapshot()
        .profiles
        .iter()
        .any(|p| p.id == want)
        .then(|| want.to_string())
}

fn profile_json(st: &crate::state::State, p: &crate::state::Profile) -> Value {
    json!({
        "id": p.id,
        "name": p.name,
        "devices": crate::profui::devices_of(st, &p.id),
        "rules": p.rules.len(),
        "lists": p.lists.len(),
        "categories": p.categories,
        "services": p.services,
        "safesearch": {
            "google": p.safesearch.google,
            "bing": p.safesearch.bing,
            "duckduckgo": p.safesearch.duckduckgo,
            "youtube": p.safesearch.youtube,
        },
        "rebinding": p.rebinding,
        "cname_guard": p.cname_guard,
        "idn_guard": p.idn_guard,
        "timings": p.timings.iter().map(|t| json!({"id": t.id, "schedule": t.schedule, "invert": t.invert})).collect::<Vec<_>>(),
    })
}

fn profiles_json(app: &App) -> Value {
    let st = app.store.snapshot();
    let list: Vec<Value> = st.profiles.iter().map(|p| profile_json(&st, p)).collect();
    json!({ "profiles": list })
}

fn devices_json(app: &App) -> Value {
    let st = app.store.snapshot();
    let list: Vec<Value> = st
        .devices
        .iter()
        .map(|d| json!({ "name": d.name, "label": st.device_label(&d.name), "profile": d.profile, "created": d.created }))
        .collect();
    json!({ "devices": list })
}

#[derive(Deserialize)]
struct NewProfile {
    name: String,
    /// Kennung eines Profils, dessen Einstellungen kopiert werden, oder `vorlage:<id>`. Leer = leeres Profil.
    from: Option<String>,
}

#[derive(Deserialize)]
struct RenameProfile {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct DeviceProfile {
    name: String,
    profile: String,
}

#[derive(Deserialize)]
struct Toggle {
    id: String,
    enabled: bool,
}

#[derive(Deserialize)]
struct SafeSearchSet {
    google: Option<bool>,
    bing: Option<bool>,
    duckduckgo: Option<bool>,
    /// 0 = aus, 1 = moderat, 2 = streng.
    youtube: Option<u8>,
}

#[derive(Deserialize)]
struct RebindingSet {
    /// `null` = Wert aus der Konfiguration.
    enabled: Option<bool>,
}

#[derive(Deserialize)]
struct NewUser {
    id: String,
    password: String,
    #[serde(default)]
    kid: bool,
}

#[derive(Deserialize)]
struct UserPassword {
    id: String,
    password: String,
}

fn users_json(app: &App) -> Value {
    let st = app.store.snapshot();
    let list: Vec<Value> = st
        .users
        .iter()
        .map(|u| {
            json!({
                "id": u.id,
                "share_log": u.share_log,
                "profiles": st.profiles.iter().filter(|p| p.owner.as_deref() == Some(u.id.as_str())).map(|p| json!({"id": p.id, "kid": p.kid})).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({ "users": list })
}

fn rules_json(app: &App, pid: &str) -> Value {
    let st = app.store.snapshot();
    let r: Vec<Value> = st
        .profile(pid)
        .rules
        .iter()
        .map(|r| json!({ "kind": r.kind, "pattern": r.pattern }))
        .collect();
    json!({ "rules": r })
}

fn lists_json(app: &App, pid: &str) -> Value {
    let st = app.store.snapshot();
    let status = app.list_status.lock().unwrap().clone();
    let l: Vec<Value> = st
        .profile(pid)
        .lists
        .iter()
        .map(|l| {
            // Der Status kommt in derselben Reihenfolge wie die aktiven Listen.
            let s = status.iter().find(|s| s.name == l.name);
            json!({
                "name": l.name, "url": l.url, "enabled": l.enabled,
                "entries": s.map(|s| s.entries), "error": s.and_then(|s| s.error.clone()),
            })
        })
        .collect();
    json!({ "lists": l })
}

/// Eine Anfrage bearbeiten. `path` ohne Query, `body` höchstens 16 KiB (beim Import 2 MiB).
pub async fn handle(
    app: &App,
    method: &Method,
    path: &str,
    query: &HashMap<String, String>,
    body: &[u8],
) -> (StatusCode, String) {
    let bad = |m: &str| err(StatusCode::BAD_REQUEST, m);
    let scoped = matches!(
        path,
        "/api/v1/rules"
            | "/api/v1/lists"
            | "/api/v1/lists/toggle"
            | "/api/v1/categories"
            | "/api/v1/services"
            | "/api/v1/safesearch"
            | "/api/v1/rebinding"
            | "/api/v1/cname"
            | "/api/v1/idn"
            | "/api/v1/profile"
    );
    let pid = if scoped {
        match profile_id(app, query) {
            Some(p) => p,
            None => return err(StatusCode::NOT_FOUND, "unbekanntes Profil"),
        }
    } else {
        crate::state::STANDARD.to_string()
    };
    match (method.clone(), path) {
        (Method::GET, "/api/v1/status") => {
            let d = app.stats.summary(now_secs(), 1);
            ok(json!({
                "today": {
                    "queries": d.total, "blocked": d.blocked, "cache_hits": d.cache_hits,
                    "upstream_errors": d.upstream_errors, "refresh_errors": d.refresh_errors, "stale_served": d.stale_served,
                },
                "log_mode": app.log.mode().as_str(),
                "password_login": !app.store.snapshot().password_login_off,
                "version": crate::VERSION,
                "commit": crate::COMMIT,
            }))
        }
        (Method::POST, "/api/v1/password-login") => {
            let on = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("enabled").and_then(serde_json::Value::as_bool));
            match on {
                Some(true) => {
                    if app.store.update(|s| s.password_login_off = false).is_err() {
                        return err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "speichern fehlgeschlagen",
                        );
                    }
                    ok(json!({"password_login": true}))
                }
                Some(false) => bad(
                    "Abschalten nur in der Oberfläche (Einstellungen → SSO), nach einer SSO-Anmeldung",
                ),
                None => bad("erwartet {\"enabled\":true}"),
            }
        }
        (Method::GET, "/api/v1/notifications") => ok(crate::watch::api_json(app)),
        (Method::GET, "/api/v1/sync") => match crate::sync::export(&app.store.snapshot()) {
            Ok(t) => (StatusCode::OK, t),
            Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "Export fehlgeschlagen"),
        },
        (Method::GET, "/api/v1/profiles") => ok(profiles_json(app)),
        (Method::GET, "/api/v1/templates") => ok(json!({
            "templates": crate::templates::TEMPLATES.iter().map(|t| json!({
                "id": t.id, "name": t.name, "description": t.desc,
            })).collect::<Vec<_>>()
        })),
        (Method::GET, "/api/v1/export") => {
            let parts: Vec<String> = match query.get("parts").filter(|p| !p.is_empty()) {
                Some(p) => p.split(',').map(|s| s.trim().to_string()).collect(),
                None => crate::backup::default_parts(),
            };
            let prof = query
                .get("profile")
                .map(String::as_str)
                .filter(|p| !p.is_empty());
            match crate::backup::export(&app.store.snapshot(), &parts, prof) {
                Ok(ex) => (StatusCode::OK, crate::backup::to_json(&ex)),
                Err(e) => bad(&e),
            }
        }
        (Method::POST, "/api/v1/import") => {
            let ex = match std::str::from_utf8(body)
                .map_err(|_| "kein UTF-8".to_string())
                .and_then(crate::backup::parse)
            {
                Ok(ex) => ex,
                Err(e) => return bad(&e),
            };
            let sel: Vec<String> = match query.get("parts").filter(|p| !p.is_empty()) {
                Some(p) => p.split(',').map(|s| s.trim().to_string()).collect(),
                None => ex.parts.iter().filter(|p| *p != "admin").cloned().collect(),
            };
            let plan =
                match crate::backup::plan(&app.store.snapshot(), &ex, &sel, &app.cfg.admin_user)
                    .await
                {
                    Ok(p) => p,
                    Err(e) => return bad(&e),
                };
            let (lines, warnings) = (plan.lines.clone(), plan.warnings.clone());
            if query.get("apply").is_some_and(|v| v == "1") {
                return match crate::backup::apply(app, plan).await {
                    Ok(b) => ok(
                        json!({ "applied": true, "backup": b, "changes": lines, "warnings": warnings }),
                    ),
                    Err(_) => err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "übernehmen fehlgeschlagen",
                    ),
                };
            }
            ok(json!({ "applied": false, "changes": lines, "warnings": warnings }))
        }
        (Method::GET, "/api/v1/profile") => {
            let st = app.store.snapshot();
            ok(profile_json(&st, st.profile(&pid)))
        }
        (Method::POST, "/api/v1/profiles") => {
            let Ok(n) = serde_json::from_slice::<NewProfile>(body) else {
                return bad("erwartet {\"name\":\"…\",\"from\":\"standard\"} (from ist optional)");
            };
            let name: String = n.name.trim().chars().take(30).collect();
            if name.is_empty() {
                return bad("Name fehlt");
            }
            let st = app.store.snapshot();
            if st.profiles.len() >= crate::profui::MAX_PROFILES {
                return bad("zu viele Profile");
            }
            let mut tmpl_state = st.clone();
            let mut new = match n.from.as_deref().filter(|f| !f.is_empty()) {
                Some(src) if src.starts_with("vorlage:") => {
                    match crate::templates::build(&mut tmpl_state, &src["vorlage:".len()..]) {
                        Some(p) => p,
                        None => return err(StatusCode::NOT_FOUND, "Vorlage unbekannt"),
                    }
                }
                Some(src) => match st.profiles.iter().find(|p| p.id == src) {
                    Some(p) => p.clone(),
                    None => return err(StatusCode::NOT_FOUND, "Vorlage unbekannt"),
                },
                None => crate::state::Profile::default(),
            };
            new.id = crate::profui::new_id(&st, &name);
            new.name = name;
            let saved = app.store.update(|s| {
                for sc in tmpl_state.schedules {
                    if !s.schedules.iter().any(|x| x.id == sc.id) {
                        s.schedules.push(sc);
                    }
                }
                s.profiles.push(new);
            });
            if saved.is_err() {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.reload_lists().await;
            ok(profiles_json(app))
        }
        (Method::POST, "/api/v1/profiles/rename") => {
            let Ok(n) = serde_json::from_slice::<RenameProfile>(body) else {
                return bad("erwartet {\"id\":\"…\",\"name\":\"…\"}");
            };
            let name: String = n.name.trim().chars().take(30).collect();
            if name.is_empty() {
                return bad("Name fehlt");
            }
            let mut found = false;
            let saved = app.store.update(|s| {
                if let Some(p) = s.profiles.iter_mut().find(|p| p.id == n.id) {
                    p.name = name;
                    found = true;
                }
            });
            if saved.is_err() {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            if !found {
                return err(StatusCode::NOT_FOUND, "unbekanntes Profil");
            }
            ok(profiles_json(app))
        }
        (Method::DELETE, "/api/v1/profiles") => {
            let Some(id) = query.get("id") else {
                return bad("Parameter id fehlt");
            };
            if id == crate::state::STANDARD {
                return bad("Das Profil „standard“ lässt sich nicht löschen");
            }
            if !app.store.snapshot().profiles.iter().any(|p| &p.id == id) {
                return err(StatusCode::NOT_FOUND, "unbekanntes Profil");
            }
            let saved = app.store.update(|s| {
                s.profiles.retain(|p| &p.id != id);
                for d in s.devices.iter_mut().filter(|d| &d.profile == id) {
                    d.profile = crate::state::STANDARD.into();
                }
            });
            if saved.is_err() {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.apply_rules();
            ok(profiles_json(app))
        }
        (Method::GET, "/api/v1/users") => ok(users_json(app)),
        (Method::POST, "/api/v1/users") => {
            let Ok(n) = serde_json::from_slice::<NewUser>(body) else {
                return bad("erwartet {\"id\":\"anna\",\"password\":\"…\",\"kid\":false}");
            };
            let id = n.id.trim().to_lowercase();
            let st = app.store.snapshot();
            if !crate::users::valid_id(&id, &app.cfg.admin_user)
                || st.users.iter().any(|u| u.id == id)
            {
                return bad("Name ungültig oder vergeben");
            }
            if n.password.chars().count() < 10 {
                return bad("Passwort zu kurz (mindestens 10 Zeichen)");
            }
            if st.users.len() >= crate::users::MAX_USERS {
                return bad("zu viele Nutzer");
            }
            let hash = crate::auth::hash_password(&n.password);
            let mut prof = st.std().clone();
            prof.rules.clear();
            prof.services.clear();
            prof.timings.clear();
            prof.id = crate::profui::new_id(&st, &id);
            prof.name = id.clone();
            prof.owner = Some(id.clone());
            prof.kid = n.kid;
            let uid = id.clone();
            if app
                .store
                .update(|s| {
                    s.users.push(crate::state::User {
                        id: uid,
                        hash,
                        ..Default::default()
                    });
                    s.profiles.push(prof);
                })
                .is_err()
            {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.reload_lists().await;
            ok(users_json(app))
        }
        (Method::POST, "/api/v1/users/password") => {
            let Ok(n) = serde_json::from_slice::<UserPassword>(body) else {
                return bad("erwartet {\"id\":\"anna\",\"password\":\"…\"}");
            };
            if n.password.chars().count() < 10 {
                return bad("Passwort zu kurz (mindestens 10 Zeichen)");
            }
            if !app.store.snapshot().users.iter().any(|u| u.id == n.id) {
                return err(StatusCode::NOT_FOUND, "unbekannter Nutzer");
            }
            let hash = crate::auth::hash_password(&n.password);
            let uid = n.id.clone();
            if app
                .store
                .update(|s| {
                    if let Some(u) = s.users.iter_mut().find(|u| u.id == uid) {
                        u.hash = hash;
                    }
                })
                .is_err()
            {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.sessions.drop_user(&n.id);
            ok(users_json(app))
        }
        (Method::DELETE, "/api/v1/users") => {
            let Some(id) = query.get("id") else {
                return bad("Parameter id fehlt");
            };
            if !app.store.snapshot().users.iter().any(|u| &u.id == id) {
                return err(StatusCode::NOT_FOUND, "unbekannter Nutzer");
            }
            if app
                .store
                .update(|s| {
                    s.users.retain(|u| &u.id != id);
                    for p in s
                        .profiles
                        .iter_mut()
                        .filter(|p| p.owner.as_deref() == Some(id.as_str()))
                    {
                        p.owner = None;
                        p.kid = false;
                    }
                })
                .is_err()
            {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.sessions.drop_user(id);
            ok(users_json(app))
        }
        (Method::GET, "/api/v1/devices") => ok(devices_json(app)),
        (Method::POST, "/api/v1/devices/profile") => {
            let Ok(n) = serde_json::from_slice::<DeviceProfile>(body) else {
                return bad("erwartet {\"name\":\"gerät\",\"profile\":\"kennung\"}");
            };
            let st = app.store.snapshot();
            if !st.profiles.iter().any(|p| p.id == n.profile) {
                return err(StatusCode::NOT_FOUND, "unbekanntes Profil");
            }
            if !st.devices.iter().any(|d| d.name == n.name) {
                return err(StatusCode::NOT_FOUND, "unbekanntes Gerät");
            }
            let saved = app.store.update(|s| {
                if let Some(d) = s.devices.iter_mut().find(|d| d.name == n.name) {
                    d.profile = n.profile.clone();
                }
            });
            if saved.is_err() {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.apply_rules();
            ok(devices_json(app))
        }
        (Method::POST, "/api/v1/categories") => {
            let Ok(n) = serde_json::from_slice::<Toggle>(body) else {
                return bad("erwartet {\"id\":\"werbung\",\"enabled\":true}");
            };
            if crate::catalog::find(&n.id).is_none() {
                return err(StatusCode::NOT_FOUND, "unbekannte Kategorie");
            }
            let saved = app.store.update(|s| {
                let c = &mut s.profile_mut(&pid).categories;
                c.retain(|x| *x != n.id);
                if n.enabled {
                    c.push(n.id.clone());
                }
            });
            if saved.is_err() {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.reload_lists().await;
            let st = app.store.snapshot();
            ok(profile_json(&st, st.profile(&pid)))
        }
        (Method::POST, "/api/v1/services") => {
            let Ok(n) = serde_json::from_slice::<Toggle>(body) else {
                return bad("erwartet {\"id\":\"tiktok\",\"enabled\":true}");
            };
            if crate::catalog::service(&n.id).is_none() {
                return err(StatusCode::NOT_FOUND, "unbekannter Dienst");
            }
            let saved = app.store.update(|s| {
                let c = &mut s.profile_mut(&pid).services;
                c.retain(|x| *x != n.id);
                if n.enabled {
                    c.push(n.id.clone());
                }
            });
            if saved.is_err() {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.apply_rules();
            let st = app.store.snapshot();
            ok(profile_json(&st, st.profile(&pid)))
        }
        (Method::POST, "/api/v1/safesearch") => {
            let Ok(n) = serde_json::from_slice::<SafeSearchSet>(body) else {
                return bad(
                    "erwartet {\"google\":true,\"bing\":false,\"duckduckgo\":false,\"youtube\":0|1|2} (alle optional)",
                );
            };
            if n.youtube.is_some_and(|y| y > 2) {
                return bad("youtube: 0 (aus), 1 (moderat) oder 2 (streng)");
            }
            let saved = app.store.update(|s| {
                let ss = &mut s.profile_mut(&pid).safesearch;
                if let Some(v) = n.google {
                    ss.google = v;
                }
                if let Some(v) = n.bing {
                    ss.bing = v;
                }
                if let Some(v) = n.duckduckgo {
                    ss.duckduckgo = v;
                }
                if let Some(v) = n.youtube {
                    ss.youtube = v;
                }
            });
            if saved.is_err() {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.apply_rules();
            let st = app.store.snapshot();
            ok(profile_json(&st, st.profile(&pid)))
        }
        (Method::POST, a @ ("/api/v1/cname" | "/api/v1/idn")) => {
            let Ok(n) = serde_json::from_slice::<RebindingSet>(body) else {
                return bad("erwartet {\"enabled\":true|false|null}");
            };
            let cname = a == "/api/v1/cname";
            if app
                .store
                .update(|s| {
                    let pr = s.profile_mut(&pid);
                    if cname {
                        pr.cname_guard = n.enabled;
                    } else {
                        pr.idn_guard = n.enabled;
                    }
                })
                .is_err()
            {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.apply_rules();
            let st = app.store.snapshot();
            ok(profile_json(&st, st.profile(&pid)))
        }
        (Method::POST, "/api/v1/rebinding") => {
            let Ok(n) = serde_json::from_slice::<RebindingSet>(body) else {
                return bad("erwartet {\"enabled\":true|false|null}");
            };
            if app
                .store
                .update(|s| s.profile_mut(&pid).rebinding = n.enabled)
                .is_err()
            {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.apply_rules();
            let st = app.store.snapshot();
            ok(profile_json(&st, st.profile(&pid)))
        }
        (Method::GET, "/api/v1/rules") => ok(rules_json(app, &pid)),
        (Method::POST, "/api/v1/rules") => {
            let Ok(n) = serde_json::from_slice::<NewRule>(body) else {
                return bad("erwartet {\"kind\":\"allow|deny\",\"pattern\":\"domain\"}");
            };
            let kind = match n.kind.as_str() {
                "allow" => RuleKind::Allow,
                "deny" => RuleKind::Deny,
                _ => return bad("kind muss allow oder deny sein"),
            };
            let Some(p) = normalize_pattern(&n.pattern) else {
                return bad("ungültige Domain");
            };
            let saved = app.store.update(|s| {
                // Eine Regel pro Domain: die neue Art ersetzt die alte.
                if let Some(r) = s
                    .profile_mut(&pid)
                    .rules
                    .iter_mut()
                    .find(|r| r.pattern == p)
                {
                    r.kind = kind;
                } else {
                    s.profile_mut(&pid).rules.push(Rule {
                        kind,
                        pattern: p.clone(),
                    });
                }
            });
            if saved.is_err() {
                return err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "speichern fehlgeschlagen",
                );
            }
            app.apply_rules();
            ok(rules_json(app, &pid))
        }
        (Method::DELETE, "/api/v1/rules") => {
            let Some(p) = query.get("pattern").and_then(|p| normalize_pattern(p)) else {
                return bad("Parameter pattern fehlt oder ist ungültig");
            };
            let _ = app
                .store
                .update(|s| s.profile_mut(&pid).rules.retain(|r| r.pattern != p));
            app.apply_rules();
            ok(rules_json(app, &pid))
        }
        (Method::GET, "/api/v1/lists") => ok(lists_json(app, &pid)),
        (Method::POST, "/api/v1/lists") => {
            let Ok(n) = serde_json::from_slice::<NewList>(body) else {
                return bad("erwartet {\"name\":\"…\",\"url\":\"https://…\"}");
            };
            let (name, url) = (n.name.trim().to_string(), n.url.trim().to_string());
            let valid = !name.is_empty()
                && name.len() <= 60
                && (url.starts_with("https://")
                    || url.starts_with("http://")
                    || url.starts_with('/'));
            if !valid {
                return bad("Name (1–60 Zeichen) und URL (http/https/Pfad) nötig");
            }
            let _ = app.store.update(|s| {
                if !s.profile_mut(&pid).lists.iter().any(|l| l.url == url) {
                    s.profile_mut(&pid).lists.push(ListSrc {
                        name,
                        url,
                        enabled: true,
                    });
                }
            });
            app.reload_lists().await;
            ok(lists_json(app, &pid))
        }
        (Method::DELETE, "/api/v1/lists") => {
            let Some(u) = query.get("url") else {
                return bad("Parameter url fehlt");
            };
            let _ = app
                .store
                .update(|s| s.profile_mut(&pid).lists.retain(|l| &l.url != u));
            app.reload_lists().await;
            ok(lists_json(app, &pid))
        }
        (Method::POST, "/api/v1/lists/toggle") => {
            let Ok(n) = serde_json::from_slice::<Url>(body) else {
                return bad("erwartet {\"url\":\"…\"}");
            };
            let _ = app.store.update(|s| {
                if let Some(l) = s
                    .profile_mut(&pid)
                    .lists
                    .iter_mut()
                    .find(|l| l.url == n.url)
                {
                    l.enabled = !l.enabled;
                }
            });
            app.reload_lists().await;
            ok(lists_json(app, &pid))
        }
        (Method::POST, "/api/v1/lists/reload") => {
            app.reload_lists().await;
            ok(lists_json(app, &pid))
        }
        (Method::GET, "/api/v1/log") => {
            let n = query
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 2000);
            let before = query
                .get("before")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let blocked = match query.get("action").map(String::as_str) {
                Some("block") => Some(true),
                Some("allow") => Some(false),
                _ => None,
            };
            let rows = app
                .log
                .search(&crate::logdb::Query {
                    text: query.get("q").cloned().unwrap_or_default(),
                    device: query.get("device").cloned().unwrap_or_default(),
                    blocked,
                    since: query.get("since").and_then(|v| v.parse().ok()).unwrap_or(0),
                    before,
                    limit: n,
                    ..Default::default()
                })
                .unwrap_or_default();
            let items: Vec<String> = rows.iter().map(|r| to_json(&r.1)).collect();
            let next = if rows.len() == n {
                rows.last().map(|r| r.0)
            } else {
                None
            };
            (
                StatusCode::OK,
                format!(
                    "{{\"events\":[{}],\"next\":{}}}",
                    items.join(","),
                    next.map_or_else(|| "null".to_string(), |v| v.to_string())
                ),
            )
        }
        (Method::GET, "/api/v1/stats") => {
            let days = query
                .get("days")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1)
                .clamp(1, 30);
            let d = app.stats.summary(now_secs(), days);
            let top = |m: &HashMap<String, u64>| {
                let mut v: Vec<_> = m.iter().collect();
                v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
                v.into_iter()
                    .take(20)
                    .map(|(k, c)| json!({ "name": k, "count": c }))
                    .collect::<Vec<_>>()
            };
            let (lo, mid, hi) = crate::savings::estimate(d.ads);
            ok(json!({
                "days": days, "queries": d.total, "blocked": d.blocked, "cache_hits": d.cache_hits,
                "ads_blocked": d.ads,
                "saved_bytes_estimate": { "low": lo, "mid": mid, "high": hi, "note": "Schätzung, keine Messung" },
                "upstream_errors": d.upstream_errors, "refresh_errors": d.refresh_errors,
                "top_blocked": top(&d.top_blocked), "top_allowed": top(&d.top_allowed),
            }))
        }
        _ => err(StatusCode::NOT_FOUND, "unbekannter Endpunkt"),
    }
}
