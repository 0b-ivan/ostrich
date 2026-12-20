//! Zweiter Node: holt die Einstellungen (Profile, Geräte, Regeln, Zeitpläne, Upstream) vom Haupt-Node.
//!
//! Der Haupt-Node liefert `GET /api/v1/sync` (nur mit `api_token`). Der Folge-Node fragt alle
//! `sync_interval_secs` Sekunden nach und ersetzt seinen Stand, wenn er sich geändert hat.
//! Nicht übernommen werden Admin-Passwort und alles, was zum Node gehört (Statistik, Log, Cache).
//! Änderungen am Folge-Node werden beim nächsten Abgleich überschrieben.

use crate::app::App;
use crate::state::State;
use std::sync::Arc;
use std::time::Duration;

/// Der Teil des Stands, der zwischen Nodes geteilt wird (ohne Admin-Passwort).
pub fn shared(st: &State) -> State {
    let mut s = st.clone();
    s.admin_hash = None;
    s
}

pub fn export(st: &State) -> Result<String, String> {
    serde_json::to_string(&shared(st)).map_err(|e| e.to_string())
}

/// Fremden Stand übernehmen. `true`, wenn sich etwas geändert hat.
pub fn adopt(app: &App, remote: State) -> Result<bool, String> {
    let mut remote = remote;
    remote.migrate();
    let local = app.store.snapshot();
    if export(&local)? == export(&remote)? {
        return Ok(false);
    }
    let keep = local.admin_hash.clone();
    app.store.update(|s| {
        *s = remote;
        s.admin_hash = keep;
    })?;
    refresh_live(app);
    Ok(true)
}

/// Schlüssel, Pfad-Schlüssel, Upstream und Profile aus dem gespeicherten Stand in die laufenden Teile übernehmen.
pub fn refresh_live(app: &App) {
    let st = app.store.snapshot();
    app.live.set_keys(
        st.devices
            .iter()
            .map(|d| (d.hash.clone(), d.name.clone()))
            .collect(),
    );
    app.live.set_legacy(!st.legacy_off);
    if let Some(cur) = st.slug.clone() {
        let now = crate::querylog::now_secs();
        app.live.set_slugs(crate::live::Slugs {
            current: cur,
            old: st
                .old_slug
                .clone()
                .filter(|_| st.old_slug_until > now)
                .map(|o| (o, st.old_slug_until)),
        });
    }
    if let Some(u) = st.upstream.clone() {
        let fbs = st
            .upstream_fallback
            .clone()
            .unwrap_or_else(|| app.cfg.upstream_fallback.clone());
        app.upstream.set(u, fbs);
    }
    app.apply_rules();
}

async fn once(app: &Arc<App>) -> Result<bool, String> {
    let url = format!("{}/api/v1/sync", app.cfg.sync_from.trim_end_matches('/'));
    let auth = format!("Bearer {}", app.cfg.sync_token);
    let (status, body) =
        crate::upstream::request(&app.client, "GET", &url, &[("authorization", &auth)], None)
            .await?;
    if status != 200 {
        return Err(format!("Haupt-Node antwortet mit {status}"));
    }
    let remote: State =
        serde_json::from_str(&body).map_err(|e| format!("Antwort unlesbar: {e}"))?;
    let changed = adopt(app, remote)?;
    if changed {
        app.reload_lists().await;
    }
    Ok(changed)
}

pub async fn run(app: Arc<App>) {
    let every = Duration::from_secs(app.cfg.sync_interval_secs.max(10));
    let mut failed = false;
    loop {
        match once(&app).await {
            Ok(true) => eprintln!("sync: Stand vom Haupt-Node übernommen"),
            Ok(false) => {}
            Err(e) => {
                // Nur beim ersten Fehler einer Serie melden, damit das Log nicht vollläuft.
                if !failed {
                    eprintln!("sync: {e}");
                }
                failed = true;
                tokio::time::sleep(every).await;
                continue;
            }
        }
        failed = false;
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_enthaelt_kein_admin_passwort_und_ist_lesbar() {
        let st = State {
            admin_hash: Some("geheim".into()),
            ..State::default()
        };
        let text = export(&st).unwrap();
        assert!(!text.contains("geheim"));
        let back: State = serde_json::from_str(&text).unwrap();
        assert_eq!(export(&back).unwrap(), text);
    }
}
