//! REST-API (JSON) auf dem Admin-Port unter `/api/v1/`. Anmeldung nur per `Authorization: Bearer <api_token>`
//! (Config `api_token`, mindestens 32 Zeichen, sonst aus). Kein Cookie, daher kein CSRF-Thema.
use crate::app::App;
use crate::querylog::{now_secs, to_json};
use crate::state::{normalize_pattern, ListSrc, Rule, RuleKind};
use hyper::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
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

fn rules_json(app: &App) -> Value {
    let st = app.store.snapshot();
    let r: Vec<Value> = st
        .std()
        .rules
        .iter()
        .map(|r| json!({ "kind": r.kind, "pattern": r.pattern }))
        .collect();
    json!({ "rules": r })
}

fn lists_json(app: &App) -> Value {
    let st = app.store.snapshot();
    let status = app.list_status.lock().unwrap().clone();
    let l: Vec<Value> = st
        .std()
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

/// Eine Anfrage bearbeiten. `path` ohne Query, `body` höchstens 16 KiB.
pub async fn handle(
    app: &App,
    method: &Method,
    path: &str,
    query: &HashMap<String, String>,
    body: &[u8],
) -> (StatusCode, String) {
    let bad = |m: &str| err(StatusCode::BAD_REQUEST, m);
    match (method.clone(), path) {
        (Method::GET, "/api/v1/status") => {
            let d = app.stats.summary(now_secs(), 1);
            ok(json!({
                "today": {
                    "queries": d.total, "blocked": d.blocked, "cache_hits": d.cache_hits,
                    "upstream_errors": d.upstream_errors, "refresh_errors": d.refresh_errors, "stale_served": d.stale_served,
                },
                "log_mode": app.log.mode().as_str(),
                "version": crate::VERSION,
                "commit": crate::COMMIT,
            }))
        }
        (Method::GET, "/api/v1/profiles") => {
            let st = app.store.snapshot();
            let list: Vec<Value> = st
                .profiles
                .iter()
                .map(|p| {
                    json!({
                        "id": p.id,
                        "name": p.name,
                        "devices": crate::profui::devices_of(&st, &p.id),
                        "rules": p.rules.len(),
                        "categories": p.categories,
                        "services": p.services,
                    })
                })
                .collect();
            ok(json!({ "profiles": list }))
        }
        (Method::GET, "/api/v1/rules") => ok(rules_json(app)),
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
                if let Some(r) = s.std_mut().rules.iter_mut().find(|r| r.pattern == p) {
                    r.kind = kind;
                } else {
                    s.std_mut().rules.push(Rule {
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
            ok(rules_json(app))
        }
        (Method::DELETE, "/api/v1/rules") => {
            let Some(p) = query.get("pattern").and_then(|p| normalize_pattern(p)) else {
                return bad("Parameter pattern fehlt oder ist ungültig");
            };
            let _ = app
                .store
                .update(|s| s.std_mut().rules.retain(|r| r.pattern != p));
            app.apply_rules();
            ok(rules_json(app))
        }
        (Method::GET, "/api/v1/lists") => ok(lists_json(app)),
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
                if !s.std_mut().lists.iter().any(|l| l.url == url) {
                    s.std_mut().lists.push(ListSrc {
                        name,
                        url,
                        enabled: true,
                    });
                }
            });
            app.reload_lists().await;
            ok(lists_json(app))
        }
        (Method::DELETE, "/api/v1/lists") => {
            let Some(u) = query.get("url") else {
                return bad("Parameter url fehlt");
            };
            let _ = app
                .store
                .update(|s| s.std_mut().lists.retain(|l| &l.url != u));
            app.reload_lists().await;
            ok(lists_json(app))
        }
        (Method::POST, "/api/v1/lists/toggle") => {
            let Ok(n) = serde_json::from_slice::<Url>(body) else {
                return bad("erwartet {\"url\":\"…\"}");
            };
            let _ = app.store.update(|s| {
                if let Some(l) = s.std_mut().lists.iter_mut().find(|l| l.url == n.url) {
                    l.enabled = !l.enabled;
                }
            });
            app.reload_lists().await;
            ok(lists_json(app))
        }
        (Method::POST, "/api/v1/lists/reload") => {
            app.reload_lists().await;
            ok(lists_json(app))
        }
        (Method::GET, "/api/v1/log") => {
            let n = query
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 2000);
            let items: Vec<String> = app.log.recent(n).iter().map(to_json).collect();
            (
                StatusCode::OK,
                format!("{{\"events\":[{}]}}", items.join(",")),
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
            ok(json!({
                "days": days, "queries": d.total, "blocked": d.blocked, "cache_hits": d.cache_hits,
                "upstream_errors": d.upstream_errors, "refresh_errors": d.refresh_errors,
                "top_blocked": top(&d.top_blocked), "top_allowed": top(&d.top_allowed),
            }))
        }
        _ => err(StatusCode::NOT_FOUND, "unbekannter Endpunkt"),
    }
}
