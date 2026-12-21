//! Update-Knopf. Ostrich tauscht sich nicht selbst aus und hat keinen Docker-Zugriff: Es legt nur eine
//! Auftragsdatei (`data/update/request.json`) ab. Der Updater-Container (`deploy/updater/`) holt sie ab,
//! prüft die Version gegen die GitHub-Releases, sichert `data/`, tauscht das Image und rollt bei Fehlschlag
//! zurück. Sein Ergebnis steht in `data/update/status.json`, sein Lebenszeichen ist die Datei `alive`.
use crate::admin::esc;
use crate::i18n::{tx, txf, txh};
use crate::watch::parse_version;
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// So alt darf das Lebenszeichen des Updaters höchstens sein.
const ALIVE_MAX: u64 = 30;
/// Ein „läuft“ ohne Lebenszeichen im Status gilt nach so langer Zeit als hängengeblieben.
const RUNNING_MAX: u64 = 15 * 60;
/// So lange bleibt ein Ergebnis auf der Meldungsseite stehen.
const RESULT_KEEP: u64 = 7 * 86400;

#[derive(Debug, Default, Deserialize, PartialEq)]
pub struct Status {
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub step: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub updated: u64,
}

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("update")
}

pub fn read_status(data_dir: &Path) -> Option<Status> {
    let s = std::fs::read_to_string(dir(data_dir).join("status.json")).ok()?;
    serde_json::from_str(&s).ok()
}

/// Läuft der Updater? (Lebenszeichen jünger als 30 Sekunden.)
pub fn updater_alive(data_dir: &Path, now: u64) -> bool {
    std::fs::metadata(dir(data_dir).join("alive"))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .is_some_and(|t| now.saturating_sub(t.as_secs()) <= ALIVE_MAX)
}

fn pending(data_dir: &Path) -> bool {
    dir(data_dir).join("request.json").exists()
}

fn running(st: &Option<Status>, now: u64) -> bool {
    st.as_ref()
        .is_some_and(|s| s.state == "running" && now.saturating_sub(s.updated) <= RUNNING_MAX)
}

/// Neuere Version als die laufende? Beide als `X.Y.Z` (mit oder ohne `v`).
pub fn is_newer(latest: &str, current: &str) -> bool {
    matches!((parse_version(latest), parse_version(current)), (Some(l), Some(c)) if l > c)
}

/// Legt den Auftrag ab. Die Version muss die sein, die Ostrich als neueste kennt und die neuer ist als die laufende;
/// der Updater prüft sie ein zweites Mal selbst.
pub fn request(
    data_dir: &Path,
    version: &str,
    latest: Option<&str>,
    now: u64,
) -> Result<(), &'static str> {
    let version = version.trim().trim_start_matches('v');
    let latest = latest.map(|l| l.trim_start_matches('v'));
    if latest != Some(version) || !is_newer(version, crate::VERSION) {
        return Err("Version nicht mehr aktuell");
    }
    if !updater_alive(data_dir, now) {
        return Err("Updater läuft nicht");
    }
    let st = read_status(data_dir);
    if running(&st, now) || pending(data_dir) {
        return Err("Es läuft schon ein Update");
    }
    let d = dir(data_dir);
    std::fs::create_dir_all(&d).map_err(|_| "update/ nicht beschreibbar")?;
    let body = serde_json::json!({"version": version, "requested": now}).to_string();
    let tmp = d.join("request.json.tmp");
    std::fs::write(&tmp, body).map_err(|_| "update/ nicht beschreibbar")?;
    std::fs::rename(&tmp, d.join("request.json")).map_err(|_| "update/ nicht beschreibbar")?;
    Ok(())
}

/// Bereich für die Meldungsseite: Knopf, laufendes Update oder letztes Ergebnis.
pub fn panel(data_dir: &Path, latest: Option<&str>, now: u64) -> String {
    let st = read_status(data_dir);
    let alive = updater_alive(data_dir, now);
    let mut h = String::new();
    if running(&st, now) || pending(data_dir) {
        let (to, step) = st
            .as_ref()
            .map(|s| (s.to.as_str(), s.step.as_str()))
            .unwrap_or(("", "Anfrage wartet"));
        h.push_str(&format!(
            "<meta http-equiv=\"refresh\" content=\"5\"><p><strong>{t1}{} {t2}</strong> {}{t3}</p>",
            if to.is_empty() { String::new() } else { txf(" auf {0}", &[&esc(to)]) },
            esc(step), t1 = tx("Update"), t2 = tx("läuft:"), t3 = tx(". Die Seite lädt sich neu. Ostrich ist beim Neustart kurz nicht erreichbar, DNS-Anfragen kommen für ein paar Sekunden nicht durch.")
        ));
        return h;
    }
    if let Some(s) = st.as_ref().filter(|s| {
        now.saturating_sub(s.updated) <= RESULT_KEEP
            && matches!(s.state.as_str(), "ok" | "failed" | "rolledback" | "running")
    }) {
        let (label, hint) = match s.state.as_str() {
            "ok" => (tx("Aktualisiert"), String::new()),
            "rolledback" => (tx("Zurückgerollt"), String::new()),
            "running" => (
                tx("Hängt"),
                txh(
                    " Der Updater meldet seit über 15 Minuten keinen Fortschritt. Auf dem Server nachsehen: <code>docker compose logs updater</code>.",
                ),
            ),
            _ => (tx("Fehlgeschlagen"), String::new()),
        };
        h.push_str(&format!(
            "<p><strong>{t1}{} → {}): {}.</strong> {}{}</p>",
            esc(&s.from),
            esc(&s.to),
            label,
            esc(&s.message),
            hint,
            t1 = tx("Letztes Update (")
        ));
    }
    let newer = latest.filter(|l| is_newer(l, crate::VERSION));
    if let Some(l) = newer.map(|l| l.trim_start_matches('v')) {
        if alive {
            h.push_str(&format!(
                "<form method=\"post\" action=\"/update/start\"><input type=\"hidden\" name=\"version\" value=\"{0}\"><button class=\"btn\">{t1} {0} {t2}</button></form><p class=\"mute\">{t3} <code>{t4}</code> {t5} {1} {t6} <code>{t7}</code>{t8} <code>{t9}</code>.</p>",
                esc(l),
                esc(crate::VERSION), t1 = tx("[ Auf"), t2 = tx("aktualisieren ]"), t3 = tx("Ostrich wird dafür angehalten,"), t4 = tx("data/"), t5 = tx("gesichert und das neue Image gestartet (etwa eine Minute). Wird die neue Version nicht gesund, geht der Updater von selbst auf"), t6 = tx("und die gesicherten Daten zurück. Geändert wird nur das Image, nicht die Dateien in"), t7 = tx("deploy/"), t8 = tx(": Steht in den Release-Notizen eine Änderung dort, vorher auf dem Server"), t9 = tx("git pull")
            ));
        } else {
            h.push_str(&format!(
                "<p class=\"mute\">{t1} <code>{t2}</code> <code>{t3}</code>{t4} <code>{t5}</code> <code>OSTRICH_VERSION={}</code> {t6} <code>{t7}</code>.</p>",
                esc(l), t1 = tx("Der Update-Knopf ist aus: Der Updater-Container läuft nicht. Von Hand: im Verzeichnis"), t2 = tx("deploy"), t3 = tx("git pull"), t4 = tx(", dann in"), t5 = tx(".env"), t6 = tx("setzen und"), t7 = tx("docker compose pull && docker compose up -d")
            ));
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::querylog::now_secs;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ostrich-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(dir(&d)).unwrap();
        d
    }

    fn alive(d: &Path) {
        std::fs::write(dir(d).join("alive"), "").unwrap();
    }

    #[test]
    fn newer_versions() {
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(!is_newer("0.6.0", "0.6.0"));
        assert!(!is_newer("0.5.0", "0.6.0"));
        assert!(!is_newer("main", "0.6.0"));
    }

    #[test]
    fn request_needs_alive_updater_and_current_latest() {
        let d = tmp("req");
        let now = now_secs();
        let next = "999.0.0";
        // Ohne Updater kein Auftrag.
        assert!(request(&d, next, Some(next), now).is_err());
        alive(&d);
        // Die Version muss die neueste bekannte sein.
        assert!(request(&d, "999.0.1", Some(next), now).is_err());
        // Nicht neuer als die laufende: abgelehnt.
        assert!(request(&d, crate::VERSION, Some(crate::VERSION), now).is_err());
        assert!(request(&d, next, Some("v999.0.0"), now).is_ok());
        let j: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir(&d).join("request.json")).unwrap())
                .unwrap();
        assert_eq!(j["version"], next);
        // Zweiter Auftrag, solange der erste wartet: abgelehnt.
        assert!(request(&d, next, Some(next), now).is_err());
    }

    #[test]
    fn running_update_blocks_and_shows_progress() {
        let d = tmp("run");
        alive(&d);
        let now = now_secs();
        std::fs::write(
            dir(&d).join("status.json"),
            format!(r#"{{"state":"running","step":"Image laden","to":"999.0.0","from":"0.6.0","updated":{now}}}"#),
        )
        .unwrap();
        assert!(request(&d, "999.0.0", Some("999.0.0"), now).is_err());
        let p = panel(&d, Some("999.0.0"), now);
        assert!(p.contains("Image laden") && p.contains("refresh") && !p.contains("<form"));
    }

    #[test]
    fn panel_offers_button_only_with_updater() {
        let d = tmp("panel");
        let now = now_secs();
        let p = panel(&d, Some("999.0.0"), now);
        assert!(!p.contains("<form") && p.contains("git pull"));
        alive(&d);
        let p = panel(&d, Some("999.0.0"), now);
        assert!(p.contains("/update/start") && p.contains("999.0.0"));
        // Keine neuere Version: nichts anzubieten.
        assert!(!panel(&d, Some(crate::VERSION), now).contains("<form"));
    }

    #[test]
    fn result_is_escaped_and_shown() {
        let d = tmp("res");
        let now = now_secs();
        std::fs::write(
            dir(&d).join("status.json"),
            format!(r#"{{"state":"rolledback","message":"<b>x</b>","from":"0.6.0","to":"0.6.1","updated":{now}}}"#),
        )
        .unwrap();
        let p = panel(&d, None, now);
        assert!(p.contains("Zurückgerollt") && p.contains("&lt;b&gt;") && !p.contains("<b>x"));
    }
}
