//! Beobachter im Hintergrund: Prüfung auf neue Version und Vergleich eines lokalen Resolvers (Unbound)
//! mit dem Upstream, der gerade aktiv ist. Ergebnis sind Meldungen in der Oberfläche. Es wird nie
//! von selbst umgeschaltet.
use crate::app::App;
use crate::querylog::now_secs;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Anzahl offener Meldungen, für den Menüpunkt (wird vom Beobachter und beim Wegklicken nachgezogen).
pub static COUNT: AtomicUsize = AtomicUsize::new(0);

const UPDATE_EVERY: u64 = 6 * 3600;
const PREHEAT_EVERY: u64 = 30 * 60;
const SAMPLE_MAX: usize = 100;
/// So viele Vergleichsproben braucht es, bevor „warm“ gelten kann.
pub const SAMPLE_MIN: usize = 50;
/// So lange läuft der Vergleich mindestens, bevor „warm“ gelten kann (Sekunden).
pub const WARM_AFTER: u64 = 30 * 60;
const RELEASES: &str = "https://api.github.com/repos/0b-ivan/ostrich/releases/latest";

#[derive(Default)]
pub struct Watch {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    latest: Option<String>,
    checked: u64,
    up: Option<bool>,
    started: u64,
    preheated: usize,
    preheat_total: usize,
    last_preheat: u64,
    /// (lokaler Resolver ms, aktiver Upstream ms); beide haben geantwortet.
    samples: VecDeque<(Option<u32>, u32)>,
}

pub struct Verdict {
    pub up: Option<bool>,
    pub samples: usize,
    pub ok_pct: u32,
    pub med_local: Option<u32>,
    pub med_active: Option<u32>,
    pub warm: bool,
    pub preheated: usize,
    pub preheat_total: usize,
}

fn median(mut v: Vec<u32>) -> Option<u32> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[v.len() / 2])
}

impl Inner {
    fn verdict(&self, now: u64) -> Verdict {
        let n = self.samples.len();
        let ok = self.samples.iter().filter(|s| s.0.is_some()).count();
        let ok_pct = (ok * 100).checked_div(n).unwrap_or(0) as u32;
        let med_local = median(self.samples.iter().filter_map(|s| s.0).collect());
        let med_active = median(self.samples.iter().map(|s| s.1).collect());
        // „Warm“: genug Proben, fast alle beantwortet, Antwortzeit höchstens ein Viertel plus 10 ms über
        // dem aktiven Upstream, vorgewärmt und lange genug beobachtet.
        let warm = self.up == Some(true)
            && n >= SAMPLE_MIN
            && ok_pct >= 98
            && self.preheated > 0
            && now.saturating_sub(self.started) >= WARM_AFTER
            && matches!((med_local, med_active), (Some(l), Some(a)) if l as u64 * 4 <= a as u64 * 5 + 40);
        Verdict {
            up: self.up,
            samples: n,
            ok_pct,
            med_local,
            med_active,
            warm,
            preheated: self.preheated,
            preheat_total: self.preheat_total,
        }
    }
}

impl Watch {
    pub fn verdict(&self) -> Verdict {
        self.inner.lock().unwrap().verdict(now_secs())
    }

    pub fn latest(&self) -> Option<String> {
        self.inner.lock().unwrap().latest.clone()
    }

    #[cfg(test)]
    fn push(&self, local: Option<u32>, active: u32) {
        let mut g = self.inner.lock().unwrap();
        g.samples.push_back((local, active));
    }
}

pub struct Notice {
    pub id: String,
    pub title: String,
    pub text: String,
    /// Knopf (Beschriftung, Pfad), der einen POST auslöst.
    pub action: Option<(&'static str, &'static str)>,
    /// Zusätzliches HTML (bereits maskiert), z. B. der Update-Knopf.
    pub extra: String,
}

/// `v0.3.0` oder `0.3.0` als Zahlen; Zusätze wie `-rc1` zählen nicht mit.
pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim().trim_start_matches('v');
    let s = s.split(['-', '+']).next()?;
    let mut it = s.split('.').map(str::parse::<u32>);
    Some((it.next()?.ok()?, it.next()?.ok()?, it.next()?.ok()?))
}

pub fn update_enabled(app: &App) -> bool {
    app.store
        .snapshot()
        .update_check
        .unwrap_or(app.cfg.update_check)
}

/// Offene (nicht weggeklickte) Meldungen.
pub fn notices(app: &App) -> Vec<Notice> {
    let st = app.store.snapshot();
    let mut v = vec![];
    if update_enabled(app)
        && let Some(latest) = app.watch.latest()
        && let (Some(l), Some(c)) = (parse_version(&latest), parse_version(crate::VERSION))
        && l > c
    {
        let n = latest.trim_start_matches('v');
        v.push(Notice {
            id: format!("update-{n}"),
            title: format!("Neue Version {n} verfügbar"),
            text: format!(
                "Du nutzt {}. Die Änderungen stehen im Änderungsprotokoll.",
                crate::VERSION
            ),
            action: None,
            extra: crate::update::panel(&app.cfg.data_dir, Some(&latest), now_secs()),
        });
    }
    let shadow = &app.cfg.shadow_upstream;
    let vd = app.watch.verdict();
    if !shadow.is_empty()
        && vd.warm
        && app.upstream.active_url().as_deref() != Some(shadow.as_str())
    {
        v.push(Notice {
            id: "unbound-warm".into(),
            title: "Unbound ist warm, Umschalten empfohlen".into(),
            text: format!(
                "Der lokale Resolver antwortet bei {} Proben zu {} % und im Mittel (Median) in {} ms, der aktive Upstream in {} ms. Mit Unbound sieht kein Anbieter mehr deine Domains. Der bisherige Upstream bleibt Ausweichziel.",
                vd.samples,
                vd.ok_pct,
                vd.med_local.unwrap_or(0),
                vd.med_active.unwrap_or(0)
            ),
            action: Some(("Auf Unbound umschalten", "/notices/unbound")),
            extra: String::new(),
        });
    }
    v.retain(|n| !st.dismissed.contains(&n.id));
    v
}

/// Seite „Meldungen“.
pub fn notices_page(app: &App) -> crate::admin::Resp {
    use crate::admin::esc;
    let mut b = String::from("<div class=\"row\"><h1>Meldungen</h1></div>");
    let list = notices(app);
    if list.is_empty() {
        b.push_str("<p class=\"mute\">Keine offenen Meldungen.</p>");
    }
    for n in &list {
        let act = n.action.map_or(String::new(), |(l, p)| {
            format!(
                "<form method=\"post\" action=\"{p}\"><button class=\"btn\">[ {} ]</button></form>",
                esc(l)
            )
        });
        b.push_str(&format!(
            "<section class=\"meldung\"><h2>{}</h2><p>{}</p>{}<div class=\"noticeact\">{act}<form method=\"post\" action=\"/notices/dismiss\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"btn small\">[ Ausblenden ]</button></form></div></section>",
            esc(&n.title),
            esc(&n.text),
            n.extra,
            esc(&n.id)
        ));
    }
    // Zustand des lokalen Resolvers, damit nachvollziehbar ist, warum (noch) nichts empfohlen wird.
    let shadow = &app.cfg.shadow_upstream;
    if !shadow.is_empty() {
        let v = app.watch.verdict();
        let state = match v.up {
            None => "noch nicht geprüft".to_string(),
            Some(false) => "nicht erreichbar (läuft Unbound? `docker compose up -d`)".to_string(),
            Some(true) => format!(
                "erreichbar · {} Domains vorgewärmt · {} von mindestens {} Vergleichsproben{} · {}",
                v.preheated,
                v.samples,
                SAMPLE_MIN,
                match (v.med_local, v.med_active) {
                    (Some(l), Some(a)) => format!(" · Median {l} ms gegen {a} ms aktiv"),
                    _ => String::new(),
                },
                if v.warm { "warm" } else { "noch nicht warm" }
            ),
        };
        b.push_str(&format!(
            "<h2>Lokaler Resolver</h2><p><code>{}</code></p><p class=\"mute\">{}</p><p class=\"mute\">„Warm“ heißt: mindestens {} Proben und {} Minuten Beobachtung, mindestens 98 % beantwortet, Median höchstens 1,25 × aktiver Upstream + 10 ms. Verglichen wird mit dem Upstream, der gerade aktiv ist. Unbound braucht etwa 60 bis 100 MB Arbeitsspeicher (Schätzung, nicht gemessen).</p>",
            esc(shadow),
            esc(&state),
            SAMPLE_MIN,
            WARM_AFTER / 60
        ));
    }
    let on = update_enabled(app);
    b.push_str(&format!(
        "<h2>Neue Version prüfen</h2><p class=\"mute\">Ostrich fragt alle 6 Stunden bei GitHub nach dem neuesten Release. Dabei geht nur die Anfrage an api.github.com hinaus, ohne Daten von dir. Jetzt: <strong>{}</strong>.</p><form method=\"post\" action=\"/notices/updates\"><input type=\"hidden\" name=\"value\" value=\"{}\"><button class=\"btn\">[ {} ]</button></form>",
        if on { "an" } else { "aus" },
        if on { "aus" } else { "an" },
        if on { "Ausschalten" } else { "Einschalten" }
    ));
    crate::admin::page("notices", "Meldungen", &b, true)
}

/// Für die API: offene Meldungen und Zustand des lokalen Resolvers.
pub fn api_json(app: &App) -> serde_json::Value {
    let v = app.watch.verdict();
    serde_json::json!({
        "notices": notices(app).iter().map(|n| serde_json::json!({"id": n.id, "title": n.title, "text": n.text})).collect::<Vec<_>>(),
        "latest_version": app.watch.latest(),
        "update_check": update_enabled(app),
        "local_resolver": {
            "address": app.cfg.shadow_upstream,
            "reachable": v.up, "warm": v.warm, "samples": v.samples, "answered_pct": v.ok_pct,
            "median_ms": v.med_local, "active_median_ms": v.med_active, "preheated": v.preheated,
        },
    })
}

pub fn refresh_count(app: &App) {
    COUNT.store(notices(app).len(), Ordering::Relaxed);
}

/// Hintergrundaufgaben starten.
pub fn spawn(app: Arc<App>) {
    let a = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(120)).await;
        loop {
            if update_enabled(&a) {
                check_update(&a).await;
            }
            refresh_count(&a);
            tokio::time::sleep(Duration::from_secs(UPDATE_EVERY)).await;
        }
    });
    if !app.cfg.shadow_upstream.is_empty() {
        tokio::spawn(shadow_loop(app));
    }
}

async fn check_update(app: &App) {
    let r = crate::upstream::request(
        &app.client,
        "GET",
        RELEASES,
        &[("accept", "application/vnd.github+json")],
        None,
    )
    .await;
    let Ok((200, body)) = r else { return };
    let tag = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|j| j["tag_name"].as_str().map(String::from));
    if let Some(t) = tag.filter(|t| parse_version(t).is_some()) {
        let mut g = app.watch.inner.lock().unwrap();
        g.latest = Some(t);
        g.checked = now_secs();
    }
}

async fn shadow_loop(app: Arc<App>) {
    let shadow = app.cfg.shadow_upstream.clone();
    tokio::time::sleep(Duration::from_secs(60)).await;
    let mut tick = 0usize;
    loop {
        let alive = app.upstream.time_url(&shadow, "example.com").await.is_ok();
        {
            let mut g = app.watch.inner.lock().unwrap();
            g.up = Some(alive);
            if alive && g.started == 0 {
                g.started = now_secs();
            }
            if !alive {
                // Nicht erreichbar (z. B. kein Unbound installiert): selten nachsehen, die Zeit zählt neu.
                g.started = 0;
                g.samples.clear();
            }
        }
        if !alive {
            refresh_count(&app);
            tokio::time::sleep(Duration::from_secs(600)).await;
            continue;
        }
        let names = top_names(&app);
        let last = app.watch.inner.lock().unwrap().last_preheat;
        if now_secs().saturating_sub(last) >= PREHEAT_EVERY {
            preheat(&app, &shadow, &names).await;
        }
        // Vergleich nur, solange der aktive Upstream nicht der lokale Resolver selbst ist.
        let active = app.upstream.active_url();
        if let Some(act) = active.filter(|a| *a != shadow) {
            for k in 0..5 {
                if names.is_empty() {
                    break;
                }
                tick = tick.wrapping_add(7919 + k);
                let name = &names[tick % names.len()];
                let (l, a) = tokio::join!(
                    app.upstream.time_url(&shadow, name),
                    app.upstream.time_url(&act, name)
                );
                if let Ok(a) = a {
                    let mut g = app.watch.inner.lock().unwrap();
                    g.samples.push_back((l.ok(), a));
                    while g.samples.len() > SAMPLE_MAX {
                        g.samples.pop_front();
                    }
                }
            }
        }
        refresh_count(&app);
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

fn top_names(app: &App) -> Vec<String> {
    let top = if app.cfg.preheat_top > 0 {
        app.cfg.preheat_top
    } else {
        500
    };
    crate::stats::top(&app.stats.summary(now_secs(), 7).top_allowed, top)
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n.contains('.'))
        .collect()
}

/// Die meistgefragten Domains dem lokalen Resolver vorlegen, damit sein Cache warm ist.
async fn preheat(app: &Arc<App>, shadow: &str, names: &[String]) {
    let sem = Arc::new(tokio::sync::Semaphore::new(4));
    let mut set = tokio::task::JoinSet::new();
    for n in names {
        let (app, sem, shadow, n) = (app.clone(), sem.clone(), shadow.to_string(), n.clone());
        set.spawn(async move {
            let _p = sem.acquire().await;
            app.upstream.time_url(&shadow, &n).await.is_ok()
        });
    }
    let mut ok = 0;
    while let Some(r) = set.join_next().await {
        if matches!(r, Ok(true)) {
            ok += 1;
        }
    }
    let mut g = app.watch.inner.lock().unwrap();
    g.preheated = ok;
    g.preheat_total = names.len();
    g.last_preheat = now_secs();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versionen_vergleichen() {
        assert!(parse_version("v0.4.0") > parse_version("0.3.9"));
        assert!(parse_version("v0.10.0") > parse_version("v0.9.0"));
        assert_eq!(parse_version("1.2.3-rc1"), Some((1, 2, 3)));
        assert_eq!(parse_version("quatsch"), None);
        assert_eq!(parse_version("1.2"), None);
    }

    fn inner(n: usize, local: u32, active: u32) -> Inner {
        let mut i = Inner {
            up: Some(true),
            started: 1000,
            preheated: 100,
            preheat_total: 100,
            ..Default::default()
        };
        for _ in 0..n {
            i.samples.push_back((Some(local), active));
        }
        i
    }

    #[test]
    fn warm_braucht_proben_zeit_und_gleichwertige_antwortzeit() {
        let spaet = 1000 + WARM_AFTER;
        assert!(inner(SAMPLE_MIN, 20, 20).verdict(spaet).warm);
        // zu wenige Proben
        assert!(!inner(SAMPLE_MIN - 1, 20, 20).verdict(spaet).warm);
        // zu kurz beobachtet
        assert!(!inner(SAMPLE_MIN, 20, 20).verdict(spaet - 1).warm);
        // deutlich langsamer als der aktive Upstream
        assert!(!inner(SAMPLE_MIN, 100, 20).verdict(spaet).warm);
        // knapp daneben ist noch warm (1,25 × 20 + 10 = 35)
        assert!(inner(SAMPLE_MIN, 35, 20).verdict(spaet).warm);
        assert!(!inner(SAMPLE_MIN, 36, 20).verdict(spaet).warm);
        // nicht vorgewärmt
        let mut i = inner(SAMPLE_MIN, 20, 20);
        i.preheated = 0;
        assert!(!i.verdict(spaet).warm);
        // nicht erreichbar
        let mut i = inner(SAMPLE_MIN, 20, 20);
        i.up = Some(false);
        assert!(!i.verdict(spaet).warm);
    }

    #[test]
    fn fehlerquote_verhindert_warm() {
        let spaet = 1000 + WARM_AFTER;
        let mut i = inner(SAMPLE_MIN, 20, 20);
        for s in i.samples.iter_mut().take(2) {
            s.0 = None; // 2 von 50 = 4 % ohne Antwort
        }
        assert!(!i.verdict(spaet).warm);
        let w = Watch::default();
        w.push(Some(5), 5);
        assert_eq!(w.verdict().samples, 1);
    }
}
