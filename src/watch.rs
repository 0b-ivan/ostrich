//! Beobachter im Hintergrund: Prüfung auf neue Version und Vergleich eines lokalen Resolvers (Unbound)
//! mit dem Upstream, der gerade aktiv ist. Ergebnis sind Meldungen in der Oberfläche. Es wird nie
//! von selbst umgeschaltet.
use crate::app::App;
use crate::i18n::{tx, txf, txh};
use crate::querylog::now_secs;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

const UPDATE_EVERY: u64 = 6 * 3600;
const PREHEAT_EVERY: u64 = 30 * 60;
const SAMPLE_MAX: usize = 100;
/// So viele Vergleichsproben braucht es, bevor „warm“ gelten kann.
pub const SAMPLE_MIN: usize = 50;
/// So lange läuft der Vergleich mindestens, bevor „warm“ gelten kann (Sekunden).
pub const WARM_AFTER: u64 = 30 * 60;
/// Je Profil: so viele der eigenen meistgefragten Domains werden Unbound vorgelegt und verglichen.
const PROFILE_DOMAINS: usize = 150;
/// Weniger eigene Domains reichen nicht für eine Aussage.
const PROFILE_MIN_DOMAINS: usize = 30;
const PROFILE_SAMPLE_MIN: usize = 30;
const PROFILE_SAMPLE_MAX: usize = 60;
const RELEASES: &str = "https://api.github.com/repos/0b-ivan/ostrich/releases?per_page=20";

#[derive(Default)]
pub struct Watch {
    inner: Mutex<Inner>,
}

/// Ein Release: Version, Seite und Changelog.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub url: String,
    pub notes: String,
}

#[derive(Default)]
struct Inner {
    latest: Option<String>,
    /// Die letzten Releases mit Changelog (neueste zuerst), wie GitHub sie liefert.
    releases: Vec<Release>,
    checked: u64,
    up: Option<bool>,
    started: u64,
    preheated: usize,
    preheat_total: usize,
    last_preheat: u64,
    /// (lokaler Resolver ms, aktiver Upstream ms); beide haben geantwortet.
    samples: VecDeque<(Option<u32>, u32)>,
    /// Vergleich mit dem Verkehr einzelner Profile (Schlüssel: Profilkennung).
    profiles: HashMap<String, ProfWatch>,
}

/// Beobachtung für ein Profil: wie gut Unbound dessen eigene Domains beantwortet.
#[derive(Default)]
struct ProfWatch {
    samples: VecDeque<(Option<u32>, u32)>,
    since: u64,
    warmed: u64,
    domains: usize,
}

/// Gleiches Urteil wie beim Server: fast alle beantwortet, Zeit höchstens ein Viertel plus 10 ms über dem Vergleich.
fn faster_enough(samples: &VecDeque<(Option<u32>, u32)>) -> bool {
    let n = samples.len();
    let ok = samples.iter().filter(|s| s.0.is_some()).count();
    let med_l = median(samples.iter().filter_map(|s| s.0).collect());
    let med_a = median(samples.iter().map(|s| s.1).collect());
    n > 0
        && ok * 100 / n >= 98
        && matches!((med_l, med_a), (Some(l), Some(a)) if l as u64 * 4 <= a as u64 * 5 + 40)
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

    /// Hat Unbound von den eigenen Domains dieses Profils genug gelernt, um es zu empfehlen?
    pub fn profile_warm(&self, id: &str) -> bool {
        let g = self.inner.lock().unwrap();
        g.up == Some(true)
            && g.profiles.get(id).is_some_and(|p| {
                p.domains >= PROFILE_MIN_DOMAINS
                    && p.samples.len() >= PROFILE_SAMPLE_MIN
                    && p.warmed > 0
                    && now_secs().saturating_sub(p.since) >= WARM_AFTER
                    && faster_enough(&p.samples)
            })
    }

    pub fn latest(&self) -> Option<String> {
        self.inner.lock().unwrap().latest.clone()
    }

    /// Adresse und Changelog des neuesten Releases (leer, solange keiner geladen ist).
    pub fn release(&self) -> (String, String) {
        let g = self.inner.lock().unwrap();
        g.releases
            .first()
            .map(|r| (r.url.clone(), r.notes.clone()))
            .unwrap_or_default()
    }

    /// Alle Releases, die neuer sind als die laufende Version, neueste zuerst.
    pub fn releases_since(&self, current: &str) -> Vec<Release> {
        let Some(cur) = parse_version(current) else {
            return vec![];
        };
        let g = self.inner.lock().unwrap();
        g.releases
            .iter()
            .filter(|r| parse_version(&r.tag).is_some_and(|v| v > cur))
            .cloned()
            .collect()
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
    /// Darf weggeklickt werden. Zustandsmeldungen (Ausfall, stilles Gerät) verschwinden von selbst.
    pub dismissable: bool,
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

/// Meldungen zum Zustand des Servers. Der Admin sieht, welcher Upstream ausfällt, Nutzer nur die Folge.
fn server_notices(app: &App, admin: bool) -> Vec<Notice> {
    let up = app.upstream.status();
    let bad: Vec<&str> = up
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(u, _)| u.split('/').nth(2).unwrap_or(u))
        .collect();
    let mk = |id: &str, title: &str, text: String| Notice {
        id: id.into(),
        title: title.into(),
        text,
        action: None,
        dismissable: false,
        extra: String::new(),
    };
    if up.is_empty() || bad.is_empty() {
        vec![]
    } else if bad.len() == up.len() {
        vec![mk(
            "upstream-down",
            tx("Kein Upstream erreichbar"),
            if admin {
                txf(
                    "Alle Upstreams antworten nicht ({0}). Anfragen ohne Cache-Treffer scheitern.",
                    &[&bad.join(", ")],
                )
            } else {
                tx("Ostrich erreicht seinen Upstream nicht. Anfragen ohne Cache-Treffer scheitern. Der Admin kümmert sich darum.").into()
            },
        )]
    } else {
        vec![mk(
            "upstream-partial",
            tx("Ein Upstream antwortet nicht"),
            if admin {
                txf(
                    "Nicht erreichbar: {0}. Ostrich nutzt den Ausweichserver.",
                    &[&bad.join(", ")],
                )
            } else {
                tx("Ostrich nutzt einen Ausweichserver. Es sollte weiter funktionieren.").into()
            },
        )]
    }
}

/// Meldungen zu den Geräten eines Nutzers: noch nie benutzt oder länger als 7 Tage still.
fn device_notices(app: &App, user: &str) -> Vec<Notice> {
    let st = app.store.snapshot();
    let now = now_secs();
    let agg = app.stats.devices(now, 30);
    let mut v = vec![];
    for d in &st.devices {
        let mine = st
            .find_profile(&d.profile)
            .is_some_and(|p| p.owner.as_deref() == Some(user));
        if !mine {
            continue;
        }
        let last = agg.get(&d.name).map_or(0, |a| a.last);
        let label = st.device_label(&d.name);
        let (id, title, text) = if last == 0 {
            (
                format!("dev-new-{}", d.name),
                txf("„{0}“ ist noch nicht eingerichtet", &[&label]),
                tx("Von diesem Gerät kam noch keine Anfrage. Richte es unter Geräte ein.")
                    .to_string(),
            )
        } else if now.saturating_sub(last) > 7 * 86_400 {
            (
                format!("dev-quiet-{}", d.name),
                txf("„{0}“ ist seit über 7 Tagen still", &[&label]),
                tx("Das Gerät sendet keine Anfragen mehr. Prüfe, ob die Einrichtung noch aktiv ist.")
                    .to_string(),
            )
        } else {
            continue;
        };
        v.push(Notice {
            id,
            title,
            text,
            action: None,
            dismissable: false,
            extra: String::new(),
        });
    }
    v
}

/// Empfehlung „auf Unbound umschalten“ für Profile des Nutzers, deren eigener Verkehr in Unbound warm ist.
fn profile_notices(app: &App, user: &str) -> Vec<Notice> {
    use crate::admin::esc;
    if app.cfg.shadow_upstream.is_empty() {
        return vec![];
    }
    let st = app.store.snapshot();
    st.profiles
        .iter()
        .filter(|p| {
            p.owner.as_deref() == Some(user)
                && !p.kid
                && p.upstream.as_deref() != Some("unbound")
                && app.watch.profile_warm(&p.id)
        })
        .map(|p| Notice {
            id: format!("unbound-profile-{}", p.id),
            title: txf("Unbound ist für „{0}“ warm, Umschalten empfohlen", &[&p.name]),
            text: tx("Der lokale Resolver kennt genug von deinem eigenen Verkehr und antwortet fast so schnell wie dein bisheriger Upstream. Mit Unbound sieht kein Anbieter mehr deine Domains. Fällt Unbound aus, antwortet der Upstream des Servers.").into(),
            action: None,
            dismissable: false,
            extra: format!(
                "<form method=\"post\" action=\"/notices/unbound-profile\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"btn\">{t1}</button></form>",
                esc(&p.id), t1 = tx("[ Profil auf Unbound umschalten ]")
            ),
        })
        .collect()
}

/// Block-Empfehlungen je Profil: durchgelassene Tracker, die ein Gerät oft aufruft (siehe `blockrec`).
fn block_notices(app: &App, member: Option<&str>) -> Vec<Notice> {
    use crate::admin::esc;
    let recs = crate::blockrec::for_requester(app, member);
    let mut out = trial_notices(app, member);
    if recs.is_empty() {
        return out;
    }
    let st = app.store.snapshot();
    let now = crate::querylog::now_secs();
    let english = crate::i18n::lang() == crate::i18n::Lang::En;
    let admin = member.is_none();
    // „Erklären“ nur, wenn die KI jetzt wirklich benutzt werden darf. Gespeicherte Erklärungen stehen immer da.
    let usable = app.svc.ai.gate(&app.cfg, member.unwrap_or("")).is_ok();
    let explained = app
        .svc
        .ai
        .explanations(&recs.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>());
    let mut order: Vec<&str> = vec![];
    for r in &recs {
        if !order.contains(&r.profile.as_str()) {
            order.push(&r.profile);
        }
    }
    out.extend(order
        .into_iter()
        .filter_map(|pid| {
            let p = st.find_profile(pid)?;
            let mine: Vec<_> = recs.iter().filter(|r| r.profile == pid).collect();
            let mut rows = String::new();
            for r in mine.iter().take(crate::blockrec::MAX_PER_PROFILE) {
                let what = [r.company.as_str(), r.purpose.as_str()]
                    .iter()
                    .filter(|x| !x.is_empty())
                    .copied()
                    .collect::<Vec<_>>()
                    .join(" · ");
                let hidden = format!(
                    "<input type=\"hidden\" name=\"domain\" value=\"{}\"><input type=\"hidden\" name=\"p\" value=\"{}\">",
                    esc(&r.domain),
                    esc(pid)
                );
                let effect = crate::services::block_effect(r.category);
                let effect = if effect.is_empty() {
                    String::new()
                } else {
                    format!("<p class=\"why\">{}</p>", esc(effect))
                };
                let known = explained.get(&r.domain);
                let stale = known.is_some_and(|e| {
                    crate::explain::is_stale(
                        e,
                        &crate::explain::fingerprint(&r.company, r.category),
                        now,
                    )
                });
                let expl = known.map_or(String::new(), |e| {
                    let date = crate::querylog::date_string(e.ts);
                    let label = match (stale, usable) {
                        (false, _) => txf("Erklärung (KI) vom {0}", &[&date]),
                        (true, false) => txf("Erklärung (KI) vom {0}, veraltet", &[&date]),
                        (true, true) => {
                            txf("Erklärung (KI) vom {0}, veraltet, wird erneuert", &[&date])
                        }
                    };
                    format!(
                        "<p class=\"expl\">{}<small>{}</small></p>",
                        esc(crate::explain::text(e, english)),
                        esc(&label)
                    )
                });
                // Erklären (ohne Erklärung) oder Neu erklären (nur Admin, erzwingt eine neue Anfrage).
                let explain_btn = match (usable, known.is_some(), admin) {
                    (true, false, _) => format!(
                        "<form method=\"post\" action=\"/recs/explain\">{hidden}<button class=\"btn small\">{}</button></form>",
                        tx("[ Erklären ]")
                    ),
                    (true, true, true) => format!(
                        "<form method=\"post\" action=\"/recs/explain\">{hidden}<input type=\"hidden\" name=\"force\" value=\"1\"><button class=\"btn small\">{}</button></form>",
                        tx("[ Neu erklären ]")
                    ),
                    _ => String::new(),
                };
                rows.push_str(&format!(
                    "<div class=\"rec\" id=\"r-{d}\"><b>{d}</b><small>{what} · {n}× · {dev}</small>{effect}{expl}<div class=\"recact\"><form method=\"post\" action=\"/recs/block\">{hidden}<button class=\"btn small\">{b}</button></form><form method=\"post\" action=\"/recs/trial\">{hidden}<button class=\"btn small\">{t}</button></form><form method=\"post\" action=\"/recs/keep\">{hidden}<button class=\"btn small\">{k}</button></form>{explain_btn}</div></div>",
                    d = esc(&r.domain),
                    what = esc(&what),
                    n = r.hits,
                    dev = esc(&r.devices.join(", ")),
                    b = tx("[ Blocken ]"),
                    k = tx("[ Behalten ]"),
                    t = tx("[ 24 h testen ]"),
                ));
            }
            let sets = app.sets.lock().map(|g| g.clone()).unwrap_or_default();
            if let Some(l) = crate::blockrec::best_list(p, &mine, &sets) {
                rows.insert_str(
                    0,
                    &format!(
                        "<div class=\"rec\"><b>{}</b><small>{}</small><div class=\"recact\"><form method=\"post\" action=\"/recs/list\"><input type=\"hidden\" name=\"id\" value=\"{}\"><input type=\"hidden\" name=\"p\" value=\"{}\"><button class=\"btn small\">{}</button></form></div></div>",
                        esc(&txf(
                            "Die Liste „{0}“ hätte {1} von {2} dieser Domains schon geblockt",
                            &[&l.name, &l.covered, &l.total]
                        )),
                        esc(tx("Eine Liste statt einzelner Sperren: ein Klick schaltet sie für dieses Profil ein. Ausschalten geht jederzeit unter Listen.")),
                        esc(l.category),
                        esc(pid),
                        tx("[ Liste einschalten ]"),
                    ),
                );
            }
            if usable {
                rows.push_str(&format!(
                    "<p class=\"mute\">{}</p>",
                    tx("„Erklären“ fragt die KI und sendet nur den Domainnamen mit Firma und Kategorie aus der Datenbank, nie Gerät, Nutzer oder Zeit. Die Antwort wird gespeichert und gilt für alle.")
                ));
            }
            Some(Notice {
                id: format!("blk-{pid}"),
                title: txf(
                    "Block-Empfehlungen für „{1}“ ({0})",
                    &[&mine.len(), &p.name],
                ),
                text: tx("Diese Domains gehören laut Dienste-Datenbank zu Werbung, Webanalyse oder Telemetrie und wurden von deinen Geräten durchgelassen. Nichts davon ist in diesem Profil schon durch Listen, Kategorien, Dienste oder Regeln geregelt. „Blocken“ trägt die Domain samt allen Subdomains als Sperre in dieses Profil ein, „Behalten“ lässt sie durch und schlägt sie nicht noch einmal vor. Du kannst beides später unter Regeln ändern.").into(),
                action: None,
                dismissable: false,
                extra: rows,
            })
        }));
    out
}

/// Fragen zu Sperren auf Probe: läuft noch (dauerhaft oder zurücknehmen) oder ist beendet (doch dauerhaft oder
/// ausblenden). Nur für Profile, die der Anfragende selbst verwaltet, Kinderprofile gehören dem Admin.
fn trial_notices(app: &App, member: Option<&str>) -> Vec<Notice> {
    use crate::admin::esc;
    let st = app.store.snapshot();
    if st.trials.is_empty() {
        return vec![];
    }
    let now = crate::querylog::now_secs();
    let owned = crate::blockrec::owners_for(member);
    st.profiles
        .iter()
        .filter(|p| owned.contains(&p.owner) && !(p.kid && p.owner.is_some()))
        .filter_map(|p| {
            let mine: Vec<_> = st.trials.iter().filter(|t| t.profile == p.id).collect();
            if mine.is_empty() {
                return None;
            }
            let mut rows = String::new();
            for t in &mine {
                let hidden = format!(
                    "<input type=\"hidden\" name=\"domain\" value=\"{}\"><input type=\"hidden\" name=\"p\" value=\"{}\">",
                    esc(&t.pattern),
                    esc(&p.id)
                );
                let form = |action: &str, label: &str| {
                    format!(
                        "<form method=\"post\" action=\"{action}\">{hidden}<button class=\"btn small\">{label}</button></form>"
                    )
                };
                let (line, buttons) = if t.ended == 0 {
                    let h = t.until.saturating_sub(now).div_ceil(3600);
                    (
                        txf("Sperre auf Probe, noch etwa {0} Std. Lief alles?", &[&h]),
                        form("/recs/trial/keep", tx("[ Dauerhaft blocken ]"))
                            + &form("/recs/trial/undo", tx("[ Zurücknehmen ]")),
                    )
                } else {
                    (
                        tx("Die Probesperre ist beendet, die Domain ist wieder frei. Lief alles?").to_string(),
                        form("/recs/trial/keep", tx("[ Doch dauerhaft blocken ]"))
                            + &form("/recs/trial/drop", tx("[ Ausblenden ]")),
                    )
                };
                rows.push_str(&format!(
                    "<div class=\"rec\"><b>{}</b><small>{}</small><div class=\"recact\">{buttons}</div></div>",
                    esc(&t.pattern),
                    esc(&line)
                ));
            }
            Some(Notice {
                id: format!("trial-{}", p.id),
                title: txf("Sperren auf Probe für „{0}“", &[&p.name]),
                text: tx("Diese Domains sind nur 24 Stunden gesperrt und werden dann von selbst wieder freigegeben, wenn du nichts tust. Ostrich sieht nur Anfragen und merkt nicht, ob eine App kaputtgeht. Sag es hier: dauerhaft blocken oder zurücknehmen.").into(),
                action: None,
                dismissable: false,
                extra: rows,
            })
        })
        .collect()
}

/// Funde der Anomalie-Erkennung als Meldungen. Der Admin sieht bei Geräten ohne Log-Freigabe nur Gerät und Zähler.
fn anomaly_notices(app: &App, member: Option<&str>) -> Vec<Notice> {
    let st = app.store.snapshot();
    let now = crate::querylog::now_secs();
    let mut v: Vec<Notice> = crate::anomaly::visible(&st, member, now)
        .into_iter()
        .rev()
        .map(|a| {
            let who = st.device_label(&a.device);
            let title = match a.kind.as_str() {
                "nxdomain" => txf("„{0}“ fragt massenhaft nach Namen, die es nicht gibt", &[&who]),
                "tunnel" => txf("„{0}“ schickt auffällig lange Subdomains", &[&who]),
                _ => txf("„{0}“ sendet ein Vielfaches der üblichen Menge", &[&who]),
            };
            let text = match a.kind.as_str() {
                "nxdomain" => txf("{0} Anfragen in 10 Minuten bekamen „gibt es nicht“. Das tun Schadprogramme mit Domain-Generator, aber auch kaputte Apps.", &[&a.count]),
                "tunnel" => txf("{0} verschiedene lange Namen unter einer Domain in 10 Minuten. So lassen sich Daten über DNS herausschleusen, manche Dienste (Sicherheitsprüfung, Cloud) tun das aber harmlos.", &[&a.count]),
                _ => txf("{0} Anfragen in 10 Minuten, weit mehr als dieses Gerät sonst sendet.", &[&a.count]),
            };
            let extra = if a.domain.is_empty() {
                String::new()
            } else {
                format!("<p class=\"mute\">{}: <code>{}</code></p>", tx("Domain"), crate::admin::esc(&a.domain))
            };
            Notice {
                id: format!("anom-{}-{}-{}", a.ts, a.kind, a.device),
                title,
                text: format!("{text} {}", tx("Ostrich meldet nur und blockt nichts.")),
                action: None,
                dismissable: true,
                extra,
            }
        })
        .collect();
    if member.is_none()
        && crate::anomaly::active(&st, now)
        && now < st.anomaly_since + crate::anomaly::QUIET + crate::anomaly::SHOW
    {
        v.push(Notice {
            id: "anomaly-start".into(),
            title: tx("Anomalie-Erkennung meldet jetzt").to_string(),
            text: txf(
                "Die ersten 14 Tage liefen still. Dabei gab es {0} Funde, die nicht gemeldet wurden. Waren es viele, sind die Regeln für dein Netz zu empfindlich: Dann melde dich, bevor du auf die Meldungen vertraust.",
                &[&st.anomaly_quiet],
            ),
            action: None,
            dismissable: true,
            extra: String::new(),
        });
    }
    v.retain(|n| !st.dismissed.contains(&n.id));
    v
}

/// Meldungen für den Admin (alles).
pub fn notices(app: &App) -> Vec<Notice> {
    notices_for(app, None)
}

/// Offene Meldungen. `member`: Nutzer ohne Admin-Rechte sehen Servermeldungen ohne Technik und Meldungen zu
/// ihren Geräten, aber keine Updates und keine Umschaltvorschläge.
pub fn notices_for(app: &App, member: Option<&str>) -> Vec<Notice> {
    if let Some(u) = member {
        let mut v = server_notices(app, false);
        v.extend(device_notices(app, u));
        v.extend(profile_notices(app, u));
        v.extend(block_notices(app, Some(u)));
        v.extend(anomaly_notices(app, Some(u)));
        return v;
    }
    let mut v = server_notices(app, true);
    v.extend(admin_notices(app));
    // Ein SSO-Admin hat eigene Profile: Die Empfehlung für sie gilt auch für ihn.
    if let Some(me) = crate::admin::me() {
        v.extend(profile_notices(app, &me));
    }
    v.extend(block_notices(app, None));
    v.extend(anomaly_notices(app, None));
    v
}

/// Markdown des Changelogs als schlichtes HTML: Überschriften, Listen, `code` und **fett**. Alles andere bleibt Text.
pub fn notes_to_html(notes: &str) -> String {
    use crate::admin::esc;
    fn inline(t: &str) -> String {
        let mut o = String::new();
        let mut code = false;
        let mut bold = false;
        let mut rest = esc(t);
        while !rest.is_empty() {
            if let Some(r) = rest.strip_prefix('`') {
                o.push_str(if code { "</code>" } else { "<code>" });
                code = !code;
                rest = r.to_string();
            } else if !code && let Some(r) = rest.strip_prefix("**") {
                o.push_str(if bold { "</b>" } else { "<b>" });
                bold = !bold;
                rest = r.to_string();
            } else {
                let n = rest.chars().next().map_or(0, char::len_utf8);
                o.push_str(&rest[..n]);
                rest = rest[n..].to_string();
            }
        }
        if code {
            o.push_str("</code>");
        }
        if bold {
            o.push_str("</b>");
        }
        o
    }
    let mut o = String::new();
    let mut list = false;
    for line in notes.lines() {
        let l = line.trim();
        let item = l.strip_prefix("- ").or_else(|| l.strip_prefix("* "));
        if let Some(i) = item {
            if !list {
                o.push_str("<ul>");
                list = true;
            }
            o.push_str(&format!("<li>{}</li>", inline(i)));
            continue;
        }
        if list {
            o.push_str("</ul>");
            list = false;
        }
        if l.is_empty() {
            continue;
        }
        if let Some(h) = l
            .trim_start_matches('#')
            .strip_prefix(' ')
            .filter(|_| l.starts_with('#'))
        {
            o.push_str(&format!("<h4>{}</h4>", inline(h)));
        } else {
            o.push_str(&format!("<p>{}</p>", inline(l)));
        }
    }
    if list {
        o.push_str("</ul>");
    }
    o
}

/// Changelog aller Versionen seit der laufenden: die neueste offen, die älteren eingeklappt.
fn notes_html(rels: &[Release]) -> String {
    if rels.is_empty() {
        return String::new();
    }
    let mut o = format!("<h3>{}</h3>", tx("Was neu ist"));
    for (i, r) in rels.iter().enumerate() {
        let link = if r.url.is_empty() {
            String::new()
        } else {
            format!(
                " <a href=\"{}\" rel=\"noopener\">{}</a>",
                crate::admin::esc(&r.url),
                tx("auf GitHub")
            )
        };
        o.push_str(&format!(
            "<details class=\"guide notes\"{}><summary>{}{link}</summary>{}</details>",
            if i == 0 { " open" } else { "" },
            crate::admin::esc(r.tag.trim_start_matches('v')),
            if r.notes.is_empty() {
                format!("<p class=\"mute\">{}</p>", tx("Keine Beschreibung."))
            } else {
                notes_to_html(&r.notes)
            }
        ));
    }
    o
}

fn admin_notices(app: &App) -> Vec<Notice> {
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
            title: txf("Neue Version {0} verfügbar", &[&n]),
            text: txf(
                "Du nutzt {0}. Die Änderungen stehen im Änderungsprotokoll.",
                &[&crate::VERSION],
            ),
            action: None,
            dismissable: true,
            extra: format!(
                "{}{}",
                notes_html(&app.watch.releases_since(crate::VERSION)),
                crate::update::panel(&app.cfg.data_dir, Some(&latest), now_secs())
            ),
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
            title: tx("Unbound ist warm, Umschalten empfohlen").into(),
            text: txf(
                "Der lokale Resolver antwortet bei {0} Proben zu {1} % und im Mittel (Median) in {2} ms, der aktive Upstream in {3} ms. Mit Unbound sieht kein Anbieter mehr deine Domains. Der bisherige Upstream bleibt Ausweichziel.",
                &[&vd.samples, &vd.ok_pct, &vd.med_local.unwrap_or(0), &vd.med_active.unwrap_or(0)],
            ),
            action: Some((tx("Auf Unbound umschalten"), "/notices/unbound")),
            dismissable: true,
            extra: String::new(),
        });
    }
    v.retain(|n| !st.dismissed.contains(&n.id));
    v
}

/// Seite „Meldungen“.
pub fn notices_page(
    app: &App,
    q: &std::collections::HashMap<String, String>,
) -> crate::admin::Resp {
    use crate::admin::esc;
    let member = crate::admin::who();
    let mut b = txh("<div class=\"row\"><h1>Meldungen</h1></div>");
    let flash = match q.get("m").map(String::as_str) {
        Some("ki-aus") => {
            tx("Die KI ist aus oder nicht eingerichtet. Ohne sie gibt es keine neue Erklärung.")
        }
        Some("ki-budget") => {
            tx("Das KI-Budget ist aufgebraucht. Ohne Budget gibt es keine neue Erklärung.")
        }
        Some("ki-limit") => {
            tx("Das Tageslimit der KI ist erreicht. Versuche es morgen noch einmal.")
        }
        Some("ki-fehler") => tx(
            "Die KI hat keine brauchbare Erklärung geliefert. Details stehen im Container-Log (ki:).",
        ),
        Some("ki-gut") => tx("Erklärung gespeichert."),
        _ => "",
    };
    if !flash.is_empty() {
        b.push_str(&format!("<p class=\"notice\">{}</p>", esc(flash)));
    }
    let list = notices_for(app, member.as_deref());
    if list.is_empty() && member.is_some() {
        b.push_str(&txh("<p class=\"mute\">Keine offenen Meldungen.</p>"));
    }
    for n in &list {
        let dismiss = if n.dismissable {
            format!(
                "<form method=\"post\" action=\"/notices/dismiss\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"btn small\">{t1}</button></form>",
                esc(&n.id),
                t1 = tx("[ Ausblenden ]")
            )
        } else {
            String::new()
        };
        let act = n.action.map_or(String::new(), |(l, p)| {
            format!(
                "<form method=\"post\" action=\"{p}\"><button class=\"btn\">[ {} ]</button></form>",
                esc(l)
            )
        });
        b.push_str(&format!(
            "<section class=\"meldung\"><h2>{}</h2><p>{}</p>{}<div class=\"noticeact\">{act}{dismiss}</div></section>",
            esc(&n.title),
            esc(&n.text),
            n.extra,
        ));
    }
    if member.is_some() {
        return crate::admin::page("notices", tx("Meldungen"), &b, true);
    }
    b.push_str(&system_status(app, list.is_empty()));
    // Zustand des lokalen Resolvers, damit nachvollziehbar ist, warum (noch) nichts empfohlen wird.
    let shadow = &app.cfg.shadow_upstream;
    if !shadow.is_empty() {
        let v = app.watch.verdict();
        let state = match v.up {
            None => tx("noch nicht geprüft").to_string(),
            Some(false) => {
                tx("nicht erreichbar (läuft Unbound? `docker compose up -d`)").to_string()
            }
            Some(true) => txf(
                "erreichbar · {0} Domains vorgewärmt · {1} von mindestens {2} Vergleichsproben{3} · {4}",
                &[
                    &v.preheated,
                    &v.samples,
                    &SAMPLE_MIN,
                    &match (v.med_local, v.med_active) {
                        (Some(l), Some(a)) => txf(" · Median {0} ms gegen {1} ms aktiv", &[&l, &a]),
                        _ => String::new(),
                    },
                    &if v.warm {
                        tx("warm")
                    } else {
                        tx("noch nicht warm")
                    },
                ],
            ),
        };
        b.push_str(&format!(
            "<h2>{t1}</h2><p><code>{}</code></p><p class=\"mute\">{}</p><p class=\"mute\">{t2} {} {t3} {} {t4}</p>",
            esc(shadow),
            esc(&state),
            SAMPLE_MIN,
            WARM_AFTER / 60, t1 = tx("Lokaler Resolver"), t2 = tx("„Warm“ heißt: mindestens"), t3 = tx("Proben und"), t4 = tx("Minuten Beobachtung, mindestens 98 % beantwortet, Median höchstens 1,25 × aktiver Upstream + 10 ms. Verglichen wird mit dem Upstream, der gerade aktiv ist. Unbound braucht etwa 60 bis 100 MB Arbeitsspeicher (Schätzung, nicht gemessen).")
        ));
    }
    let on = update_enabled(app);
    b.push_str(&format!(
        "<h2>{t1}</h2><p class=\"mute\">{t2} <strong>{}</strong>.</p><form method=\"post\" action=\"/notices/updates\"><input type=\"hidden\" name=\"value\" value=\"{}\"><button class=\"btn\">[ {} ]</button></form>",
        if on { "an" } else { "aus" },
        if on { "aus" } else { "an" },
        if on { tx("Ausschalten") } else { tx("Einschalten") }, t1 = tx("Neue Version prüfen"), t2 = tx("Ostrich fragt alle 6 Stunden bei GitHub nach dem neuesten Release. Dabei geht nur die Anfrage an api.github.com hinaus, ohne Daten von dir. Jetzt:")
    ));
    crate::admin::page("notices", tx("Meldungen"), &b, true)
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

/// Hintergrundaufgaben starten.
pub fn spawn(app: Arc<App>) {
    let a = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(120)).await;
        loop {
            if update_enabled(&a) {
                check_update(&a).await;
            }
            tokio::time::sleep(Duration::from_secs(UPDATE_EVERY)).await;
        }
    });
    if !app.cfg.shadow_upstream.is_empty() {
        tokio::spawn(shadow_loop(app));
    }
}

/// Changelog aus dem Release-Text: ohne Steuerzeichen, auf 6000 Zeichen begrenzt, ohne die Image-Zeile am Ende.
pub fn clean_notes(body: &str) -> String {
    let text: String = body
        .lines()
        .filter(|l| !l.trim_start().starts_with("Image: `"))
        .collect::<Vec<_>>()
        .join("\n");
    let text: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect();
    text.trim().chars().take(6000).collect()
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
    let mut found = parse_releases(&body);
    // Neueste Version zuerst; die Liste von GitHub ist schon so sortiert, aber das hängt nicht davon ab.
    found.sort_by_key(|r| std::cmp::Reverse(parse_version(&r.tag)));
    if let Some(top) = found.first() {
        let mut g = app.watch.inner.lock().unwrap();
        g.latest = Some(top.tag.clone());
        g.releases = found;
        g.checked = now_secs();
    }
}

/// Releases aus der Antwort von GitHub; Entwürfe, Vorabversionen und fremde Adressen fallen heraus.
pub fn parse_releases(body: &str) -> Vec<Release> {
    let Ok(serde_json::Value::Array(list)) = serde_json::from_str::<serde_json::Value>(body) else {
        return vec![];
    };
    list.iter()
        .filter(|j| {
            !j["draft"].as_bool().unwrap_or(false) && !j["prerelease"].as_bool().unwrap_or(false)
        })
        .filter_map(|j| {
            let tag = j["tag_name"]
                .as_str()
                .filter(|t| parse_version(t).is_some())?;
            Some(Release {
                tag: tag.to_string(),
                url: j["html_url"]
                    .as_str()
                    .filter(|u| u.starts_with("https://github.com/"))
                    .unwrap_or_default()
                    .to_string(),
                notes: j["body"].as_str().map(clean_notes).unwrap_or_default(),
            })
        })
        .collect()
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
        profile_round(&app).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

/// Je Profil: eigene meistgefragte Domains aus dem Log (nur Geräte dieses Profils) holen, Unbound damit
/// vorwärmen und stichprobenweise mit dem Upstream des Profils vergleichen. Hat das Log keine Einträge
/// (Log aus), gibt es keine Aussage. Die Domains verlassen den Server nicht und stehen nirgends in der Oberfläche.
async fn profile_round(app: &Arc<App>) {
    let target = crate::views::preset_url("unbound")
        .unwrap_or_default()
        .to_string();
    let st = app.store.snapshot();
    let active = app.upstream.active_url();
    let now = now_secs();
    {
        let mut g = app.watch.inner.lock().unwrap();
        g.profiles
            .retain(|id, _| st.profiles.iter().any(|p| p.id == *id && !p.kid));
    }
    for p in st.profiles.iter().filter(|p| !p.kid).take(50) {
        let current = p
            .upstream
            .as_deref()
            .and_then(crate::views::preset_choice)
            .map(|(_, u)| u)
            .or_else(|| active.clone());
        let Some(current) = current.filter(|c| *c != target) else {
            app.watch.inner.lock().unwrap().profiles.remove(&p.id);
            continue;
        };
        let devs: Vec<String> = st
            .devices
            .iter()
            .filter(|d| d.profile == p.id)
            .map(|d| d.name.clone())
            .collect();
        let names = profile_names(app, devs, now);
        let warm_due = {
            let mut g = app.watch.inner.lock().unwrap();
            let w = g.profiles.entry(p.id.clone()).or_default();
            w.domains = names.len();
            if names.len() < PROFILE_MIN_DOMAINS {
                w.samples.clear();
                w.since = 0;
                continue;
            }
            if w.since == 0 {
                w.since = now;
            }
            now.saturating_sub(w.warmed) >= PREHEAT_EVERY
        };
        if warm_due {
            warm_names(app, &target, &names).await;
            if let Some(w) = app.watch.inner.lock().unwrap().profiles.get_mut(&p.id) {
                w.warmed = now_secs();
            }
        }
        for k in 0..5usize {
            let name = &names[(now as usize).wrapping_add(k * 7919) % names.len()];
            let (l, a) = tokio::join!(
                app.upstream.time_url(&target, name),
                app.upstream.time_url(&current, name)
            );
            if let Ok(a) = a
                && let Some(w) = app.watch.inner.lock().unwrap().profiles.get_mut(&p.id)
            {
                w.samples.push_back((l.ok(), a));
                while w.samples.len() > PROFILE_SAMPLE_MAX {
                    w.samples.pop_front();
                }
            }
        }
    }
}

/// Die meistgefragten, nicht geblockten Domains dieser Geräte aus den letzten 7 Tagen.
fn profile_names(app: &App, devices: Vec<String>, now: u64) -> Vec<String> {
    if devices.is_empty() {
        return vec![];
    }
    let q = crate::logdb::Query {
        scope: crate::logdb::Scope::Devices(devices),
        blocked: Some(false),
        since: now.saturating_sub(7 * 86_400),
        limit: 3000,
        ..Default::default()
    };
    let Ok(rows) = app.log.search(&q) else {
        return vec![];
    };
    let mut count: HashMap<String, u64> = HashMap::new();
    for (_, e) in rows {
        if e.qname.contains('.') {
            *count.entry(e.qname.to_ascii_lowercase()).or_default() += 1;
        }
    }
    crate::stats::top(&count, PROFILE_DOMAINS)
        .into_iter()
        .map(|(n, _)| n)
        .collect()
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
    let ok = warm_names(app, shadow, names).await;
    let mut g = app.watch.inner.lock().unwrap();
    g.preheated = ok;
    g.preheat_total = names.len();
    g.last_preheat = now_secs();
}

/// Namen dem lokalen Resolver vorlegen (höchstens 4 gleichzeitig). Gibt die Zahl der beantworteten zurück.
async fn warm_names(app: &Arc<App>, shadow: &str, names: &[String]) -> usize {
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
    ok
}

/// Kurzer Systemstatus, Verlauf der Benachrichtigungen und Link zur Einrichtung (nur Admins).
fn system_status(app: &App, quiet: bool) -> String {
    use crate::admin::esc;
    let now = now_secs();
    let row = |label: &str, ok: bool, text: String| {
        format!(
            "<tr><td>{}</td><td class=\"{}\">{}</td></tr>",
            esc(label),
            if ok { "ok" } else { "down" },
            text
        )
    };
    let mut t = String::new();

    let ups = app.upstream.status_full();
    let host = |u: &str| esc(u.split('/').nth(2).unwrap_or(u));
    t.push_str(&match ups.iter().find(|u| u.active) {
        Some(u) if u.ok && ups.first().is_some_and(|f| f.url == u.url) => row(
            tx("Upstream"),
            true,
            format!(
                "{}{}",
                host(&u.url),
                u.ms.map_or(String::new(), |m| format!(" · {m} ms"))
            ),
        ),
        Some(u) => row(
            tx("Upstream"),
            false,
            txf(
                "Ausweichserver {0} aktiv, der erste antwortet nicht",
                &[&host(&u.url)],
            ),
        ),
        None => row(tx("Upstream"), false, tx("keiner erreichbar").to_string()),
    });

    let lists = app.list_status.lock().unwrap();
    let failing: Vec<String> = lists
        .iter()
        .filter(|l| l.error.is_some())
        .map(|l| esc(&l.name))
        .collect();
    let entries: usize = lists.iter().map(|l| l.entries).sum();
    t.push_str(&if failing.is_empty() {
        row(
            tx("Blocklisten"),
            true,
            txf("{0} geladen, {1} Einträge", &[&lists.len(), &entries]),
        )
    } else {
        row(
            tx("Blocklisten"),
            false,
            txf("nicht geladen: {0}", &[&failing.join(", ")]),
        )
    });
    drop(lists);

    if let Some(path) = crate::notify::cert_path(&app.cfg)
        && let Ok(not_after) = crate::tls::cert_not_after(&path)
    {
        let days = (i128::from(not_after) - i128::from(now)).div_euclid(86_400);
        let date = crate::querylog::date_string(crate::tz::local(not_after));
        t.push_str(&if days < 0 {
            row(tx("Zertifikat"), false, txf("abgelaufen am {0}", &[&date]))
        } else {
            row(
                tx("Zertifikat"),
                days > 14,
                txf("gültig bis {0} (noch {1} Tage)", &[&date, &days]),
            )
        });
    }

    let newer = update_enabled(app)
        && app
            .watch
            .latest()
            .and_then(|l| parse_version(&l))
            .zip(parse_version(crate::VERSION))
            .is_some_and(|(l, c)| l > c);
    t.push_str(&row(
        tx("Version"),
        !newer,
        if newer {
            txf("{0}, eine neuere ist verfügbar", &[&crate::VERSION])
        } else {
            txf("{0}, aktuell", &[&crate::VERSION])
        },
    ));

    let mut b = String::new();
    if quiet {
        b.push_str(&format!(
            "<p class=\"notice\">{}</p>",
            tx("Alles in Ordnung, nichts zu tun.")
        ));
    }
    b.push_str(&format!(
        "<h2>{}</h2><table class=\"status\">{t}</table>",
        tx("Systemstatus")
    ));

    let hist = app.notify.history();
    b.push_str(&format!("<h2>{}</h2>", tx("Zuletzt zugestellt")));
    if hist.is_empty() {
        b.push_str(&format!(
            "<p class=\"mute\">{}</p>",
            tx("Noch nichts zugestellt.")
        ));
    } else {
        b.push_str("<table>");
        for d in hist {
            b.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td class=\"{}\">{}</td></tr>",
                esc(&crate::views::ago(now.saturating_sub(d.at))),
                esc(d.event),
                d.channel,
                if d.error.is_some() { "down" } else { "ok" },
                match &d.error {
                    None => tx("angekommen").to_string(),
                    Some(e) => esc(e),
                }
            ));
        }
        b.push_str("</table>");
    }
    let on = app
        .store
        .snapshot()
        .notify
        .as_ref()
        .is_some_and(crate::notify::configured);
    b.push_str(&format!(
        "<p class=\"mute\">{}</p><p><a class=\"btn\" href=\"/monitor\">{}</a></p>",
        if on {
            tx("Benachrichtigungen sind eingerichtet.")
        } else {
            tx("Benachrichtigungen sind aus. Ostrich kann dir Ausfälle per ntfy oder Webhook aufs Handy schicken.")
        },
        tx("[ Benachrichtigungen einrichten ]")
    ));
    b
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

    #[test]
    fn profil_empfehlung_braucht_eigene_domains_proben_und_zeit() {
        let w = Watch::default();
        {
            let mut g = w.inner.lock().unwrap();
            g.up = Some(true);
            let mut p = ProfWatch {
                domains: PROFILE_MIN_DOMAINS,
                since: 1,
                warmed: 1,
                ..Default::default()
            };
            for _ in 0..PROFILE_SAMPLE_MIN {
                p.samples.push_back((Some(20), 30));
            }
            g.profiles.insert("anna".into(), p);
        }
        assert!(w.profile_warm("anna"));
        assert!(!w.profile_warm("unbekannt"));
        // zu wenige eigene Domains
        w.inner
            .lock()
            .unwrap()
            .profiles
            .get_mut("anna")
            .unwrap()
            .domains = PROFILE_MIN_DOMAINS - 1;
        assert!(!w.profile_warm("anna"));
        // Unbound deutlich langsamer
        {
            let mut g = w.inner.lock().unwrap();
            let p = g.profiles.get_mut("anna").unwrap();
            p.domains = PROFILE_MIN_DOMAINS;
            for s in &mut p.samples {
                *s = (Some(300), 30);
            }
        }
        assert!(!w.profile_warm("anna"));
        // zu viele unbeantwortete
        {
            let mut g = w.inner.lock().unwrap();
            let p = g.profiles.get_mut("anna").unwrap();
            for (i, s) in p.samples.iter_mut().enumerate() {
                *s = (if i % 5 == 0 { None } else { Some(20) }, 30);
            }
        }
        assert!(!w.profile_warm("anna"));
    }

    #[test]
    fn release_text_wird_bereinigt() {
        let t = clean_notes("## A\r\n- x\u{7}y\nImage: `ghcr.io/a/b:1`\n");
        assert_eq!(t, "## A\n- xy");
        assert_eq!(clean_notes(&"a".repeat(7000)).len(), 6000);
    }

    #[test]
    fn changelog_wird_lesbar_und_sicher() {
        let h =
            notes_to_html("### Neu\n- Das **fette** `code <b>` Ding\n- zwei\n\nAbsatz <script>");
        assert_eq!(
            h,
            "<h4>Neu</h4><ul><li>Das <b>fette</b> <code>code &lt;b&gt;</code> Ding</li><li>zwei</li></ul><p>Absatz &lt;script&gt;</p>"
        );
    }

    #[test]
    fn releases_seit_der_laufenden_version() {
        let json = r#"[
            {"tag_name":"v0.12.0","html_url":"https://github.com/0b-ivan/ostrich/releases/tag/v0.12.0","body":"- a","draft":false,"prerelease":false},
            {"tag_name":"v0.13.0-rc1","html_url":"https://github.com/x","body":"","draft":false,"prerelease":true},
            {"tag_name":"v0.11.0","html_url":"https://evil.example/x","body":"- b\nImage: `ghcr.io/a/b:0.11.0`","draft":false,"prerelease":false},
            {"tag_name":"v0.9.0","html_url":"","body":"alt","draft":false,"prerelease":false}
        ]"#;
        let w = Watch::default();
        w.inner.lock().unwrap().releases = parse_releases(json);
        let r = w.releases_since("0.10.0");
        assert_eq!(
            r.iter().map(|x| x.tag.as_str()).collect::<Vec<_>>(),
            ["v0.12.0", "v0.11.0"]
        );
        assert_eq!(r[1].url, "", "fremde Adresse wird verworfen");
        assert_eq!(r[1].notes, "- b");
        assert!(w.releases_since("0.12.0").is_empty());
        let h = notes_html(&r);
        assert!(
            h.contains("<details class=\"guide notes\" open><summary>0.12.0")
                && h.contains("0.11.0")
        );
    }
}
