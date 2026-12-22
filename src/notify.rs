//! Benachrichtigungen: ntfy und Webhook. Ein Hintergrundlauf sieht alle 30 Sekunden nach, ob etwas Meldenswertes
//! passiert ist, und meldet nur Zustandswechsel, nie denselben Zustand zweimal. Die Texte entstehen in der
//! Sprache aus den Einstellungen (`NotifySettings::lang`), nicht in der der Oberfläche.
use crate::app::App;
use crate::config::Config;
use crate::i18n::{Lang, tx, txf, txk, with_lang};
use crate::querylog::now_secs;
use crate::resolver::Resolver;
use crate::state::NotifySettings;
use crate::upstream::HttpsClient;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Ereignisarten, die sich einzeln abschalten lassen: (Kennung, Beschriftung, Erklärung).
pub const KINDS: [(&str, &str, &str); 6] = [
    (
        "upstream",
        txk("Upstream fällt aus oder kommt zurück"),
        txk(
            "Der Upstream oder das Ausweichziel antwortet auf zwei Prüfungen im Abstand von einer Minute nicht, und die Entwarnung, wenn er wieder da ist.",
        ),
    ),
    (
        "update",
        txk("Neue Version"),
        txk("Einmal je Version, solange die Prüfung auf neue Versionen an ist."),
    ),
    (
        "cert",
        txk("Zertifikat läuft bald ab"),
        txk(
            "14 und 3 Tage vorher. Die Erneuerung läuft von selbst ab 30 Tagen vor Ablauf; wer die Meldung bekommt, hat ein Problem mit ihr.",
        ),
    ),
    (
        "lists",
        txk("Listen-Update fehlgeschlagen"),
        txk("Eine Blockliste ließ sich nicht herunterladen oder lesen."),
    ),
    (
        "ratelimit",
        txk("Anfragegrenze greift auffällig"),
        txk("Mehr als 1000 verworfene Anfragen in 5 Minuten."),
    ),
    (
        "anomaly",
        txk("Auffälliges DNS-Verhalten"),
        txk(
            "Ein Gerät fragt massenhaft nach Namen, die es nicht gibt, schickt Daten in langen Subdomains oder sendet ein Vielfaches seiner üblichen Menge. Ostrich meldet nur und blockt nichts. Die ersten 14 Tage laufen still.",
        ),
    ),
];

/// So viele verworfene Anfragen in einem Fenster gelten als auffällig.
const RATE_ALERT: u64 = 1000;
const RATE_WINDOW_SECS: u64 = 300;
/// Nach einer Meldung zur Anfragegrenze so lange Ruhe.
const RATE_QUIET_SECS: u64 = 3600;
/// Prüflauf alle so viele Sekunden; der Upstream wird bei jedem zweiten Lauf angefragt.
const TICK_SECS: u64 = 30;
/// Das Zertifikat wird bei jedem zwanzigsten Lauf angesehen (etwa alle 10 Minuten).
const CERT_EVERY_TICKS: u64 = 20;
/// Zwei Fehlschläge hintereinander gelten als Ausfall.
const FAILS_DOWN: u32 = 2;
/// So viele Zustellungen merkt sich die Oberfläche.
const HISTORY: usize = 12;
/// So viele einmalige Meldungen merkt sich die Datenbank.
const SENT_KEEP: usize = 50;
/// Standardserver von ntfy.
pub const NTFY_DEFAULT: &str = "https://ntfy.sh";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    /// Entwarnung.
    Ok,
    Info,
    Warn,
    Crit,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Info => "info",
            Level::Warn => "warning",
            Level::Crit => "critical",
        }
    }

    /// ntfy-Priorität: 3 normal, 4 hoch, 5 dringend.
    fn priority(self) -> u8 {
        match self {
            Level::Ok | Level::Info => 3,
            Level::Warn => 4,
            Level::Crit => 5,
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Level::Ok => "white_check_mark",
            Level::Info => "information_source",
            Level::Warn => "warning",
            Level::Crit => "rotating_light",
        }
    }
}

/// Eine Meldung, fertig in der Sprache der Einstellungen.
#[derive(Clone, Debug)]
pub struct Msg {
    /// Ereignisart (Schlüssel in `KINDS`, oder `test`).
    pub kind: &'static str,
    /// Genaues Ereignis für Webhook-Empfänger, z. B. `upstream_down`.
    pub event: &'static str,
    pub level: Level,
    pub title: String,
    pub body: String,
    /// Adresse zur Meldung, z. B. die Release-Seite. Leer = keine.
    pub link: String,
    /// Längerer Text, z. B. der Changelog einer neuen Version (Markdown). Leer = keiner.
    pub notes: String,
}

/// Ergebnis einer Zustellung, für die Anzeige in der Oberfläche.
#[derive(Clone, Debug)]
pub struct Delivery {
    pub at: u64,
    pub event: &'static str,
    pub channel: &'static str,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct Notifier {
    history: Mutex<VecDeque<Delivery>>,
}

impl Notifier {
    /// Die letzten Zustellungen, die neueste zuerst.
    pub fn history(&self) -> Vec<Delivery> {
        self.history.lock().unwrap().iter().cloned().collect()
    }

    fn push(&self, d: Delivery) {
        let mut h = self.history.lock().unwrap();
        h.push_front(d);
        h.truncate(HISTORY);
    }
}

pub fn lang_of(cfg: &NotifySettings) -> Lang {
    Lang::parse(&cfg.lang).unwrap_or(Lang::De)
}

pub fn configured(cfg: &NotifySettings) -> bool {
    !cfg.ntfy_topic.is_empty() || !cfg.webhook_url.is_empty()
}

// ---------- Eingaben prüfen ----------

/// Adresse mit `http://` oder `https://`, Host, ohne Zugangsdaten in der Adresse. Ohne Schrägstrich am Ende.
pub fn clean_url(s: &str, max: usize) -> Option<String> {
    let s = s.trim();
    if s.is_empty() || s.len() > max || s.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    let u: hyper::Uri = s.parse().ok()?;
    let ok_scheme = matches!(u.scheme_str(), Some("http" | "https"));
    let auth = u.authority()?.as_str();
    if !ok_scheme || auth.contains('@') || u.host().is_none_or(str::is_empty) {
        return None;
    }
    Some(s.trim_end_matches('/').to_string())
}

/// ntfy-Topics bestehen aus Buchstaben, Ziffern, `_` und `-` (höchstens 64 Zeichen).
pub fn valid_topic(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Zugriffstoken: sichtbares ASCII ohne Leerzeichen.
pub fn valid_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 200 && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Vorschlag für ein Topic, das niemand errät (auf ntfy.sh ist das Topic das einzige Passwort).
pub fn suggest_topic() -> String {
    format!("ostrich-{}", crate::auth::random_hex(8))
}

// ---------- Anfragen bauen ----------

/// So viele Zeichen vom Changelog gehen in die ntfy-Meldung (ntfy kürzt bei 4096 Byte).
const NTFY_NOTES_MAX: usize = 900;

/// Kürzt an einer Zeilengrenze und markiert das Ende mit „…“.
fn short_notes(notes: &str, max: usize) -> String {
    if notes.chars().count() <= max {
        return notes.to_string();
    }
    let cut: String = notes.chars().take(max).collect();
    let cut = cut.rsplit_once('\n').map_or(cut.as_str(), |(a, _)| a);
    format!("{}\n…", cut.trim_end())
}

/// Anfrage an ntfy: JSON an den Server (Umlaute gehen so ohne Umweg über Kopfzeilen).
pub fn ntfy_request(
    cfg: &NotifySettings,
    m: &Msg,
    click: Option<&str>,
) -> (String, Vec<(&'static str, String)>, String) {
    let server = if cfg.ntfy_server.is_empty() {
        NTFY_DEFAULT
    } else {
        cfg.ntfy_server.as_str()
    };
    let mut j = serde_json::json!({
        "topic": cfg.ntfy_topic,
        "title": m.title,
        "message": m.body,
        "priority": m.level.priority(),
        "tags": [m.level.tag()],
    });
    if !m.notes.is_empty() {
        // Der Changelog kommt gekürzt mit, der Rest steht auf der Release-Seite.
        j["message"] = format!("{}\n\n{}", m.body, short_notes(&m.notes, NTFY_NOTES_MAX)).into();
        j["markdown"] = true.into();
    }
    if !m.link.is_empty() {
        j["click"] = m.link.clone().into();
        j["actions"] = serde_json::json!([{"action": "view", "label": "Release", "url": m.link}]);
    } else if let Some(c) = click {
        j["click"] = c.into();
    }
    let mut h = vec![("content-type", "application/json".to_string())];
    if !cfg.ntfy_token.is_empty() {
        h.push(("authorization", format!("Bearer {}", cfg.ntfy_token)));
    }
    (server.to_string(), h, j.to_string())
}

/// Body des Webhooks. `text` und `content` stehen zusätzlich da, damit Slack, Mattermost, Discord und Google Chat
/// die Meldung ohne Umbau anzeigen.
pub fn webhook_body(m: &Msg, now: u64) -> String {
    let line = format!("{}: {}", m.title, m.body);
    let mut j = serde_json::json!({
        "source": "ostrich",
        "version": crate::VERSION,
        "event": m.event,
        "kind": m.kind,
        "level": m.level.name(),
        "title": m.title,
        "message": m.body,
        "time": now,
        "text": line,
        "content": line,
    });
    if !m.link.is_empty() {
        j["url"] = m.link.clone().into();
    }
    if !m.notes.is_empty() {
        j["changelog"] = m.notes.clone().into();
    }
    j.to_string()
}

// ---------- Zustellen ----------

async fn post(
    client: &HttpsClient,
    url: &str,
    headers: &[(&str, &str)],
    body: String,
) -> Result<(), String> {
    match crate::upstream::request(client, "POST", url, headers, Some(body)).await {
        Ok((s, _)) if (200..300).contains(&s) => Ok(()),
        Ok((s, _)) => Err(format!("HTTP {s}")),
        Err(e) => Err(e.chars().filter(|c| !c.is_control()).take(100).collect()),
    }
}

/// Adresse der Oberfläche für den Klick auf die Meldung, wenn sie bekannt ist.
fn click_url(app: &App) -> Option<String> {
    crate::views::known_base(app).map(|b| format!("{b}/notices"))
}

/// Die Meldung an jeden eingerichteten Kanal schicken. `retry`: nach einem Fehlschlag nach 5 Sekunden noch einmal.
pub async fn send_all(
    client: &HttpsClient,
    cfg: &NotifySettings,
    m: &Msg,
    click: Option<&str>,
    retry: bool,
) -> Vec<Delivery> {
    let mut out = vec![];
    for channel in ["ntfy", "webhook"] {
        let (url, headers, body) = match channel {
            "ntfy" if !cfg.ntfy_topic.is_empty() => ntfy_request(cfg, m, click),
            "webhook" if !cfg.webhook_url.is_empty() => (
                cfg.webhook_url.clone(),
                vec![("content-type", "application/json".to_string())],
                webhook_body(m, now_secs()),
            ),
            _ => continue,
        };
        let hs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let mut r = post(client, &url, &hs, body.clone()).await;
        if r.is_err() && retry {
            tokio::time::sleep(Duration::from_secs(5)).await;
            r = post(client, &url, &hs, body).await;
        }
        if let Err(e) = &r {
            eprintln!("notify: {channel}: {e}");
        }
        out.push(Delivery {
            at: now_secs(),
            event: m.event,
            channel,
            error: r.err(),
        });
    }
    out
}

/// Eine Meldung an alle eingerichteten Kanäle. `force` (Testknopf) ignoriert die Ereignisauswahl und wiederholt
/// nicht. `None` = nichts versucht (Art abgeschaltet oder kein Kanal), sonst `Some(mindestens ein Kanal ok)`.
pub async fn deliver(app: &App, m: &Msg, force: bool) -> Option<bool> {
    let cfg = app.store.snapshot().notify?;
    if !force && cfg.off.iter().any(|k| k == m.kind) {
        return None;
    }
    let click = click_url(app);
    let sent = send_all(&app.client, &cfg, m, click.as_deref(), !force).await;
    let any_ok = sent.iter().any(|d| d.error.is_none());
    let tried = !sent.is_empty();
    for d in sent {
        app.notify.push(d);
    }
    tried.then_some(any_ok)
}

/// Testmeldung an alle Kanäle (Knopf in der Oberfläche). Gibt zurück, ob etwas eingerichtet war.
pub async fn send_test(app: &App) -> bool {
    let cfg = app.store.snapshot().notify.unwrap_or_default();
    if !configured(&cfg) {
        return false;
    }
    with_lang(lang_of(&cfg), async {
        let m = Msg {
            kind: "test",
            event: "test",
            level: Level::Info,
            title: tx("Testmeldung von Ostrich").into(),
            body: tx("Wenn du das liest, funktioniert die Benachrichtigung.").into(),
            link: String::new(),
            notes: String::new(),
        };
        deliver(app, &m, true).await.is_some()
    })
    .await
}

/// Einmalige Meldung: schon gemeldet? Sonst zustellen und merken (auch bei Fehlschlag, damit es nicht jede
/// halbe Minute neu versucht wird). Abgeschaltete Arten merken nichts.
async fn deliver_once(app: &App, key: String, m: Msg) {
    let seen = app
        .store
        .snapshot()
        .notify
        .is_some_and(|n| n.sent.contains(&key));
    if seen {
        return;
    }
    if deliver(app, &m, false).await.is_some() {
        let _ = app.store.update(|s| {
            let n = s.notify.get_or_insert_with(Default::default);
            n.sent.push(key);
            let over = n.sent.len().saturating_sub(SENT_KEEP);
            n.sent.drain(..over);
        });
    }
}

// ---------- Zustände ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UpState {
    Ok,
    /// Der erste Upstream fällt aus, ein Ausweichziel antwortet.
    Partial,
    Down,
}

/// Zustand aus den Ausfällen der Upstreams in der Reihenfolge der Liste (zuerst der Haupt-Upstream).
pub fn up_state(down: &[bool]) -> UpState {
    match down {
        [] => UpState::Ok,
        d if d.iter().all(|x| *x) => UpState::Down,
        [true, ..] => UpState::Partial,
        _ => UpState::Ok,
    }
}

/// Zertifikat: Tage bis zum Ablauf (negativ = abgelaufen) und die Meldestufe (`14` oder `3`), falls eine fällig ist.
pub fn cert_stage(not_after: u64, now: u64) -> Option<(i64, u32)> {
    let days = (not_after as i64 - now as i64).div_euclid(86_400);
    match days {
        ..=3 => Some((days, 3)),
        4..=14 => Some((days, 14)),
        _ => None,
    }
}

pub(crate) fn cert_path(cfg: &Config) -> Option<PathBuf> {
    if !cfg.acme_domain.is_empty() {
        Some(crate::acme::paths(cfg).cert)
    } else {
        cfg.tls_cert.clone()
    }
}

fn host_of(url: &str) -> String {
    url.split('/').nth(2).unwrap_or(url).to_string()
}

// ---------- Texte ----------

fn upstream_msg(prev: UpState, now: UpState, down_urls: &[String]) -> Option<Msg> {
    let list = down_urls
        .iter()
        .map(|u| host_of(u))
        .collect::<Vec<_>>()
        .join(", ");
    let (event, level, title, body) = match now {
        UpState::Down => (
            "upstream_down",
            Level::Crit,
            tx("Kein Upstream erreichbar").to_string(),
            txf(
                "Alle Upstreams antworten nicht ({0}). Anfragen ohne Cache-Treffer scheitern.",
                &[&list],
            ),
        ),
        UpState::Partial => (
            "upstream_partial",
            Level::Warn,
            tx("Ein Upstream antwortet nicht").to_string(),
            txf(
                "Nicht erreichbar: {0}. Ostrich nutzt den Ausweichserver.",
                &[&list],
            ),
        ),
        UpState::Ok if prev != UpState::Ok => (
            "upstream_ok",
            Level::Ok,
            tx("Upstream wieder erreichbar").to_string(),
            tx("Ostrich beantwortet Anfragen wieder über den eingestellten Upstream.").to_string(),
        ),
        UpState::Ok => return None,
    };
    Some(Msg {
        kind: "upstream",
        event,
        level,
        title,
        body,
        link: String::new(),
        notes: String::new(),
    })
}

fn update_msg(version: &str, link: &str, notes: &str) -> Msg {
    Msg {
        kind: "update",
        event: "update_available",
        level: Level::Info,
        title: txf("Neue Version {0} verfügbar", &[&version]),
        body: txf(
            "Du nutzt {0}. Die Änderungen stehen im Änderungsprotokoll.",
            &[&crate::VERSION],
        ),
        link: link.to_string(),
        notes: notes.to_string(),
    }
}

fn cert_msg(days: i64, stage: u32) -> Msg {
    let (title, level) = if days < 0 {
        (tx("Zertifikat ist abgelaufen").to_string(), Level::Crit)
    } else {
        (
            txf("Zertifikat läuft in {0} Tagen ab", &[&days]),
            if stage == 3 { Level::Crit } else { Level::Warn },
        )
    };
    Msg {
        kind: "cert",
        event: "cert_expiring",
        level,
        title,
        body: tx("Die automatische Erneuerung hat nicht geklappt. Sieh im Log des Containers nach Zeilen mit „acme:“ und prüfe das Cloudflare-Token.").to_string(),
        link: String::new(),
        notes: String::new(),
    }
}

fn list_msg(name: &str, error: &str) -> Msg {
    Msg {
        kind: "lists",
        event: "list_failed",
        level: Level::Warn,
        title: txf("Blockliste „{0}“ nicht geladen", &[&name]),
        body: txf("Fehler: {0}", &[&error]),
        link: String::new(),
        notes: String::new(),
    }
}

fn rate_msg(n: u64, secs: u64) -> Msg {
    Msg {
        kind: "ratelimit",
        event: "rate_limit",
        level: Level::Warn,
        title: tx("Anfragegrenze greift auffällig").to_string(),
        body: txf(
            "{0} Anfragen in {1} Minuten verworfen. Ein Client oder Gerät schickt zu viel. Im Log steht der Grund „rate-limit“.",
            &[&n, &(secs / 60)],
        ),
        link: String::new(),
        notes: String::new(),
    }
}

// ---------- Hintergrundlauf ----------

struct Mon {
    ticks: u64,
    fails: HashMap<String, u32>,
    up: UpState,
    lists_failing: HashSet<String>,
    rate_base: u64,
    rate_at: u64,
    rate_quiet_until: u64,
}

pub fn spawn(app: Arc<App>, res: Arc<Resolver>) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(45)).await;
        let mut mon = Mon {
            ticks: 0,
            fails: HashMap::new(),
            up: UpState::Ok,
            lists_failing: HashSet::new(),
            rate_base: res.rate.dropped.load(Ordering::Relaxed),
            rate_at: now_secs(),
            rate_quiet_until: 0,
        };
        loop {
            tick(&app, &res, &mut mon).await;
            tokio::time::sleep(Duration::from_secs(TICK_SECS)).await;
        }
    });
}

async fn tick(app: &Arc<App>, res: &Arc<Resolver>, mon: &mut Mon) {
    let Some(cfg) = app.store.snapshot().notify else {
        return;
    };
    if !configured(&cfg) {
        return;
    }
    mon.ticks += 1;
    with_lang(lang_of(&cfg), async {
        check_upstream(app, mon).await;
        check_update(app).await;
        if mon.ticks % CERT_EVERY_TICKS == 1 {
            check_cert(app).await;
        }
        check_lists(app, mon).await;
        check_rate(app, res, mon).await;
    })
    .await;
}

async fn check_upstream(app: &App, mon: &mut Mon) {
    if mon.ticks.is_multiple_of(2) {
        return;
    }
    let urls: Vec<String> = app
        .upstream
        .status_full()
        .into_iter()
        .map(|t| t.url)
        .collect();
    mon.fails.retain(|u, _| urls.contains(u));
    for u in &urls {
        let n = mon.fails.entry(u.clone()).or_insert(0);
        *n = if app.upstream.probe(u).await.is_ok() {
            0
        } else {
            *n + 1
        };
    }
    let down: Vec<bool> = urls
        .iter()
        .map(|u| mon.fails.get(u).copied().unwrap_or(0) >= FAILS_DOWN)
        .collect();
    let now = up_state(&down);
    if now == mon.up {
        return;
    }
    let bad: Vec<String> = urls
        .iter()
        .zip(&down)
        .filter(|(_, d)| **d)
        .map(|(u, _)| u.clone())
        .collect();
    if let Some(m) = upstream_msg(mon.up, now, &bad) {
        deliver(app, &m, false).await;
    }
    mon.up = now;
}

async fn check_update(app: &App) {
    if !crate::watch::update_enabled(app) {
        return;
    }
    let Some(latest) = app.watch.latest() else {
        return;
    };
    if crate::update::is_newer(&latest, crate::VERSION) {
        let v = latest.trim_start_matches('v').to_string();
        let (link, notes) = app.watch.release();
        deliver_once(app, format!("update-{v}"), update_msg(&v, &link, &notes)).await;
    }
}

async fn check_cert(app: &App) {
    let Some(path) = cert_path(&app.cfg) else {
        return;
    };
    let Ok(not_after) = crate::tls::cert_not_after(&path) else {
        return;
    };
    if let Some((days, stage)) = cert_stage(not_after, now_secs()) {
        deliver_once(
            app,
            format!("cert-{stage}-{not_after}"),
            cert_msg(days, stage),
        )
        .await;
    }
}

async fn check_lists(app: &App, mon: &mut Mon) {
    let failing: Vec<(String, String)> = app
        .list_status
        .lock()
        .unwrap()
        .iter()
        .filter_map(|l| l.error.clone().map(|e| (l.name.clone(), e)))
        .collect();
    mon.lists_failing
        .retain(|n| failing.iter().any(|(f, _)| f == n));
    for (name, err) in failing {
        if mon.lists_failing.insert(name.clone()) {
            deliver(app, &list_msg(&name, &err), false).await;
        }
    }
}

async fn check_rate(app: &App, res: &Resolver, mon: &mut Mon) {
    let now = now_secs();
    if now.saturating_sub(mon.rate_at) < RATE_WINDOW_SECS {
        return;
    }
    let total = res.rate.dropped.load(Ordering::Relaxed);
    let delta = total.saturating_sub(mon.rate_base);
    let secs = now - mon.rate_at;
    mon.rate_base = total;
    mon.rate_at = now;
    if delta >= RATE_ALERT && now >= mon.rate_quiet_until {
        mon.rate_quiet_until = now + RATE_QUIET_SECS;
        deliver(app, &rate_msg(delta, secs), false).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg() -> Msg {
        Msg {
            kind: "upstream",
            event: "upstream_down",
            level: Level::Crit,
            title: "Kein Upstream erreichbar".into(),
            body: "Größe ≠ Maß".into(),
            link: String::new(),
            notes: String::new(),
        }
    }

    #[test]
    fn adressen_werden_geprueft() {
        assert_eq!(
            clean_url("https://ntfy.example.org/", 200).as_deref(),
            Some("https://ntfy.example.org")
        );
        assert_eq!(
            clean_url("http://192.168.1.5:8080/hook?x=1", 200).as_deref(),
            Some("http://192.168.1.5:8080/hook?x=1")
        );
        for bad in [
            "",
            "ntfy.sh",
            "ftp://x.org",
            "https://user:pw@x.org",
            "https://",
            "https://x .org",
            "javascript:alert(1)",
        ] {
            assert_eq!(clean_url(bad, 200), None, "{bad}");
        }
        assert_eq!(
            clean_url(&format!("https://x.org/{}", "a".repeat(300)), 200),
            None
        );
    }

    #[test]
    fn topic_und_token() {
        assert!(valid_topic("ostrich-a1B2_c3"));
        assert!(!valid_topic(""));
        assert!(!valid_topic("mit leerzeichen"));
        assert!(!valid_topic("a/b"));
        assert!(!valid_topic(&"a".repeat(65)));
        assert!(valid_token("tk_abc123"));
        assert!(!valid_token("tk abc"));
        assert!(!valid_token("tk_äö"));
        let t = suggest_topic();
        assert!(valid_topic(&t) && t.len() > 20, "{t}");
    }

    #[test]
    fn ntfy_anfrage_ist_json_mit_token() {
        let cfg = NotifySettings {
            ntfy_topic: "geheim".into(),
            ntfy_token: "tk_x".into(),
            ..Default::default()
        };
        let (url, h, body) = ntfy_request(&cfg, &msg(), Some("https://dns.example.org/notices"));
        assert_eq!(url, "https://ntfy.sh");
        assert!(h.contains(&("authorization", "Bearer tk_x".to_string())));
        let j: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(j["topic"], "geheim");
        assert_eq!(j["priority"], 5);
        assert_eq!(j["message"], "Größe ≠ Maß");
        assert_eq!(j["click"], "https://dns.example.org/notices");
        // eigener Server, ohne Token
        let cfg = NotifySettings {
            ntfy_server: "https://ntfy.example.org".into(),
            ntfy_topic: "t".into(),
            ..Default::default()
        };
        let (url, h, body) = ntfy_request(&cfg, &msg(), None);
        assert_eq!(url, "https://ntfy.example.org");
        assert!(h.iter().all(|(k, _)| *k != "authorization"));
        assert!(!body.contains("click"));
    }

    #[test]
    fn webhook_hat_text_und_content_fuer_chat_dienste() {
        let j: serde_json::Value = serde_json::from_str(&webhook_body(&msg(), 1234)).unwrap();
        assert_eq!(j["event"], "upstream_down");
        assert_eq!(j["level"], "critical");
        assert_eq!(j["time"], 1234);
        assert_eq!(j["text"], "Kein Upstream erreichbar: Größe ≠ Maß");
        assert_eq!(j["content"], j["text"]);
        assert_eq!(j["source"], "ostrich");
    }

    #[test]
    fn upstream_zustand() {
        assert_eq!(up_state(&[]), UpState::Ok);
        assert_eq!(up_state(&[false]), UpState::Ok);
        assert_eq!(up_state(&[true]), UpState::Down);
        assert_eq!(up_state(&[true, false]), UpState::Partial);
        assert_eq!(up_state(&[true, true]), UpState::Down);
        // nur das Ausweichziel fällt aus: kein Alarm
        assert_eq!(up_state(&[false, true]), UpState::Ok);
    }

    #[test]
    fn upstream_meldungen_nur_bei_wechsel() {
        let bad = vec!["https://dns.quad9.net/dns-query".to_string()];
        let m = upstream_msg(UpState::Ok, UpState::Partial, &bad).unwrap();
        assert_eq!((m.event, m.level), ("upstream_partial", Level::Warn));
        assert!(m.body.contains("dns.quad9.net"));
        let m = upstream_msg(UpState::Partial, UpState::Down, &bad).unwrap();
        assert_eq!((m.event, m.level), ("upstream_down", Level::Crit));
        let m = upstream_msg(UpState::Down, UpState::Ok, &[]).unwrap();
        assert_eq!((m.event, m.level), ("upstream_ok", Level::Ok));
        assert!(upstream_msg(UpState::Ok, UpState::Ok, &[]).is_none());
    }

    #[test]
    fn zertifikat_stufen() {
        let now = 1_000_000_000;
        let d = 86_400;
        assert_eq!(cert_stage(now + 30 * d, now), None);
        assert_eq!(cert_stage(now + 15 * d, now), None);
        assert_eq!(cert_stage(now + 14 * d + 5, now), Some((14, 14)));
        assert_eq!(cert_stage(now + 10 * d, now), Some((10, 14)));
        assert_eq!(cert_stage(now + 3 * d + 5, now), Some((3, 3)));
        assert_eq!(cert_stage(now + 100, now), Some((0, 3)));
        assert_eq!(cert_stage(now - 100, now), Some((-1, 3)));
    }

    /// Kleiner HTTP-Server: merkt sich Pfad, Kopfzeile `authorization` und Body jeder Anfrage und antwortet mit `status`.
    async fn fake_server(
        status: u16,
    ) -> (String, Arc<Mutex<Vec<(String, Option<String>, String)>>>) {
        use http_body_util::BodyExt;
        use hyper_util::rt::TokioIo;
        let l = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(vec![]));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let seen = seen2.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        move |r: hyper::Request<hyper::body::Incoming>| {
                            let seen = seen.clone();
                            async move {
                                let path = r.uri().path().to_string();
                                let auth = r
                                    .headers()
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .map(String::from);
                                let body = r.into_body().collect().await.unwrap().to_bytes();
                                seen.lock().unwrap().push((
                                    path,
                                    auth,
                                    String::from_utf8_lossy(&body).into_owned(),
                                ));
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(status)
                                        .body(http_body_util::Full::new(hyper::body::Bytes::new()))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc)
                        .await;
                });
            }
        });
        (format!("http://{addr}"), seen)
    }

    #[tokio::test]
    async fn zustellung_an_ntfy_und_webhook() {
        let (ntfy, ntfy_seen) = fake_server(200).await;
        let (hook, hook_seen) = fake_server(200).await;
        let cfg = NotifySettings {
            ntfy_server: ntfy,
            ntfy_topic: "t0pic".into(),
            ntfy_token: "tk_abc".into(),
            webhook_url: format!("{hook}/in/geheim"),
            ..Default::default()
        };
        let client = crate::upstream::https_client();
        let r = send_all(&client, &cfg, &msg(), None, false).await;
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|d| d.error.is_none()), "{r:?}");
        assert_eq!((r[0].channel, r[1].channel), ("ntfy", "webhook"));
        let n = ntfy_seen.lock().unwrap().clone();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].1.as_deref(), Some("Bearer tk_abc"));
        assert!(n[0].2.contains("\"topic\":\"t0pic\""));
        let h = hook_seen.lock().unwrap().clone();
        assert_eq!(h[0].0, "/in/geheim");
        assert!(h[0].2.contains("\"event\":\"upstream_down\""));
    }

    #[tokio::test]
    async fn fehler_und_nicht_eingerichtete_kanaele() {
        let (hook, _) = fake_server(500).await;
        let client = crate::upstream::https_client();
        let only_hook = NotifySettings {
            webhook_url: hook,
            ..Default::default()
        };
        let r = send_all(&client, &only_hook, &msg(), None, false).await;
        assert_eq!(r.len(), 1, "ntfy ohne Topic bleibt aus");
        assert_eq!(r[0].error.as_deref(), Some("HTTP 500"));
        // Server nicht erreichbar: Fehlertext ohne Adresse
        let dead = NotifySettings {
            webhook_url: "http://127.0.0.1:9/geheimer-pfad".into(),
            ..Default::default()
        };
        let r = send_all(&client, &dead, &msg(), None, false).await;
        let e = r[0].error.clone().unwrap();
        assert!(!e.contains("geheimer-pfad"), "{e}");
        assert!(
            send_all(&client, &NotifySettings::default(), &msg(), None, false)
                .await
                .is_empty()
        );
    }

    #[test]
    fn verlauf_behaelt_die_letzten_und_die_neueste_zuerst() {
        let n = Notifier::default();
        for i in 0..20 {
            n.push(Delivery {
                at: i,
                event: "test",
                channel: "ntfy",
                error: None,
            });
        }
        let h = n.history();
        assert_eq!(h.len(), HISTORY);
        assert_eq!(h[0].at, 19);
    }

    #[test]
    fn alle_arten_haben_text() {
        for (id, label, hint) in KINDS {
            assert!(!id.is_empty() && !label.is_empty() && !hint.is_empty());
        }
    }

    #[test]
    fn update_meldung_liefert_changelog() {
        let notes = format!(
            "### Hinzugefügt\n{}",
            "- Eintrag mit etwas Text\n".repeat(80)
        );
        let m = update_msg(
            "0.12.0",
            "https://github.com/0b-ivan/ostrich/releases/tag/v0.12.0",
            &notes,
        );
        let cfg = NotifySettings {
            ntfy_topic: "ostrich-test".into(),
            ..Default::default()
        };
        let (_, _, body) = ntfy_request(&cfg, &m, Some("https://x.test/notices"));
        let j: serde_json::Value = serde_json::from_str(&body).unwrap();
        let text = j["message"].as_str().unwrap();
        assert!(text.contains("### Hinzugefügt") && text.ends_with('…'));
        assert!(text.chars().count() < 1200, "gekürzt");
        assert_eq!(j["markdown"], true);
        assert_eq!(
            j["click"],
            "https://github.com/0b-ivan/ostrich/releases/tag/v0.12.0"
        );
        let w: serde_json::Value = serde_json::from_str(&webhook_body(&m, 1)).unwrap();
        assert_eq!(w["changelog"].as_str().unwrap(), notes);
        assert_eq!(
            w["url"],
            "https://github.com/0b-ivan/ostrich/releases/tag/v0.12.0"
        );
        // Andere Meldungen haben weder Feld noch Markdown.
        let w: serde_json::Value = serde_json::from_str(&webhook_body(&msg(), 1)).unwrap();
        assert!(w.get("changelog").is_none() && w.get("url").is_none());
    }
}
