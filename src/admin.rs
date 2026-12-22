//! Admin-Oberfläche: serverseitiges HTML, kein JavaScript. Seiten: Log, Regeln, Listen, Geräte.
use crate::app::App;
use crate::auth::verify_password;
use crate::i18n::{Lang, tx, txf, txh, txk};
use crate::querylog::{Event, now_secs, time_string};
use crate::state::{ListSrc, Rule, RuleKind, normalize_pattern};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;

pub(crate) type Resp = Response<Full<Bytes>>;

const CSS: &[u8] = include_bytes!("../assets/ostrich.css");
const F400: &[u8] = include_bytes!("../assets/jetbrains-mono-400.woff2");
const F600: &[u8] = include_bytes!("../assets/jetbrains-mono-600.woff2");
const MAPJS: &[u8] = include_bytes!("../assets/map.js");
const LOGJS: &[u8] = include_bytes!("../assets/log.js");
const COPYJS: &[u8] = include_bytes!("../assets/copy.js");
const AUTOJS: &[u8] = include_bytes!("../assets/auto.js");
const FOLDJS: &[u8] = include_bytes!("../assets/fold.js");
const LIVEJS: &[u8] = include_bytes!("../assets/live.js");
const BACKUPJS: &[u8] = include_bytes!("../assets/backup.js");
const WORDMARK: &[u8] = include_bytes!("../assets/wordmark.svg");
const FAVICON: &[u8] = include_bytes!("../assets/favicon.svg");

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_form(s: &str) -> HashMap<String, String> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (pct_decode(k), pct_decode(v))
        })
        .collect()
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

pub(crate) fn resp(status: StatusCode, ctype: &str, body: impl Into<Bytes>) -> Resp {
    Response::builder()
        .status(status)
        .header("content-type", ctype)
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "same-origin")
        .header("x-frame-options", "DENY")
        .header("content-security-policy", "default-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'")
        .body(Full::new(body.into()))
        .unwrap()
}

pub(crate) fn redirect(to: &str, cookie: Option<String>) -> Resp {
    let mut b = Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header("location", to)
        .header("cache-control", "no-store");
    if let Some(c) = cookie {
        b = b.header("set-cookie", c);
    }
    b.body(Full::new(Bytes::new())).unwrap()
}

/// Hängt das Profil an eine Adresse, außer es ist „Standard“.
pub(crate) fn with_profile_url(to: &str, pid: &str) -> String {
    if pid == crate::state::STANDARD {
        return to.to_string();
    }
    let sep = if to.contains('?') { '&' } else { '?' };
    format!("{to}{sep}p={}", enc(pid))
}

/// Schreibt die Profilkennung als verstecktes Feld in jedes POST-Formular der Seite.
pub(crate) fn with_profile_forms(body: &str, pid: &str) -> String {
    let hidden = format!("<input type=\"hidden\" name=\"p\" value=\"{}\">", esc(pid));
    let mut out = String::with_capacity(body.len() + 64);
    let mut rest = body;
    while let Some(i) = rest.find("<form method=\"post\"") {
        let after = &rest[i..];
        let Some(end) = after.find('>') else { break };
        out.push_str(&rest[..i + end + 1]);
        out.push_str(&hidden);
        rest = &rest[i + end + 1..];
    }
    out.push_str(rest);
    out
}

fn safe_back(s: &str) -> &str {
    if s.starts_with('/')
        && !s.starts_with("//")
        && !s.contains('\\')
        && !s.contains('\n')
        && !s.contains('\r')
    {
        s
    } else {
        "/log"
    }
}

/// Wer oben rechts im Menü steht: Anzeigename und ob ein Foto da ist.
#[derive(Clone, Default)]
pub(crate) struct Face {
    pub label: String,
    /// Kennung des Kontos (Anmeldename) und ob die Sitzung Admin-Rechte hat. Steht im Menü, damit man sieht, als wer man
    /// angemeldet ist, auch wenn zwei Konten denselben Anzeigenamen haben.
    pub account: String,
    pub admin: bool,
    pub photo: bool,
    /// Offene Meldungen für die Glocke.
    pub bell: usize,
}

tokio::task_local! {
    static FACE: Face;
    /// Angemeldeter Nutzer der laufenden Anfrage (`None` = Admin).
    static WHO: Option<String>;
    /// Eigenes Konto der Anfrage: Mitglied oder SSO-Admin (`None` = Passwort-Admin).
    static ME: Option<String>;
}

pub(crate) fn me() -> Option<String> {
    ME.try_with(std::clone::Clone::clone).unwrap_or(None)
}

/// Mitglied, das gerade anfragt (`None` = Admin).
pub(crate) fn who() -> Option<String> {
    WHO.try_with(std::clone::Clone::clone).unwrap_or(None)
}

/// Der Teil des Stands, den der Anfragende sehen darf.
pub(crate) fn view_state(app: &App) -> crate::state::State {
    app.store.snapshot().scoped(who().as_deref())
}

/// Ein Reiter der Hauptleiste mit seinen Unterseiten (Schlüssel, Beschriftung). Hat er nur eine, gibt es keine
/// zweite Leiste. Die Adressen der Seiten bleiben, wie sie waren.
struct Group {
    label: &'static str,
    /// Nicht in der Hauptleiste, sondern im Nutzer-Menü. Die zweite Leiste gibt es trotzdem.
    menu: bool,
    pages: Vec<(&'static str, &'static str)>,
}

fn nav_groups() -> Vec<Group> {
    let g = |label, pages| Group {
        label,
        menu: false,
        pages,
    };
    if who().is_some() {
        let mut v = vec![
            g(tx("Start"), vec![("start", tx("Start"))]),
            g("Log", vec![("log", "Log")]),
            g(
                tx("Filter"),
                vec![
                    ("rules", tx("Regeln")),
                    ("lists", tx("Listen")),
                    ("security", tx("Sicherheit")),
                    ("profiles", tx("Profile")),
                ],
            ),
            g(tx("Geräte"), vec![("devices", tx("Geräte"))]),
        ];
        v.insert(2, g(tx("Statistik"), vec![("stats", tx("Statistik"))]));
        v.push(Group {
            menu: true,
            ..g(tx("Einstellungen"), vec![("account", tx("Einstellungen"))])
        });
        return v;
    }
    vec![
        g(tx("Start"), vec![("start", tx("Start"))]),
        g("Log", vec![("log", "Log")]),
        g(tx("Statistik"), vec![("stats", tx("Statistik"))]),
        g(
            tx("Filter"),
            vec![
                ("rules", tx("Regeln")),
                ("lists", tx("Listen")),
                ("security", tx("Sicherheit")),
                ("profiles", tx("Profile")),
            ],
        ),
        g(tx("Geräte"), vec![("devices", tx("Geräte"))]),
        Group {
            menu: true,
            ..g(
                tx("Einstellungen"),
                vec![
                    ("settings", tx("Allgemein")),
                    ("ai", tx("KI")),
                    ("users", tx("Nutzer")),
                    ("sso", "SSO"),
                    ("backup", tx("Sicherung")),
                    ("monitor", tx("Überwachung")),
                ],
            )
        },
    ]
}

/// Umschalter der Sprache: ein Knopf je Sprache, die gewählte ist markiert. Merkt sich die Wahl beim Nutzer.
fn lang_switch() -> String {
    let cur = crate::i18n::lang();
    let btns: String = Lang::ALL
        .iter()
        .map(|l| {
            format!(
                "<button name=\"l\" value=\"{c}\" lang=\"{c}\" title=\"{n}\" aria-pressed=\"{}\">{u}</button>",
                *l == cur,
                c = l.code(),
                n = l.name(),
                u = l.code().to_uppercase()
            )
        })
        .collect();
    format!(
        "<form method=\"post\" action=\"/lang\" class=\"langsw\" role=\"group\" aria-label=\"{}\">{btns}</form>",
        tx("Sprache")
    )
}

pub(crate) fn page(current: &str, title: &str, body: &str, show_nav: bool) -> Resp {
    page_head(current, title, body, show_nav, "")
}

pub(crate) fn page_head(
    current: &str,
    title: &str,
    body: &str,
    show_nav: bool,
    head: &str,
) -> Resp {
    let mut subnav = String::new();
    let nav = if show_nav {
        let groups = nav_groups();
        let items: String = groups
            .iter()
            .filter(|g| !g.menu)
            .map(|g| {
                format!(
                    "<a href=\"/{}\"{}>{}</a>",
                    g.pages[0].0,
                    if g.pages.iter().any(|(k, _)| *k == current) {
                        " aria-current=\"page\""
                    } else {
                        ""
                    },
                    g.label
                )
            })
            .collect();
        subnav = groups
            .iter()
            .find(|g| g.pages.len() > 1 && g.pages.iter().any(|(k, _)| *k == current))
            .map(|g| {
                let l: String = g
                    .pages
                    .iter()
                    .map(|(k, n)| {
                        format!(
                            "<a href=\"/{k}\"{}>{n}</a>",
                            if *k == current {
                                " aria-current=\"page\""
                            } else {
                                ""
                            }
                        )
                    })
                    .collect();
                format!(
                    "<nav class=\"sub\" aria-label=\"{t1}\">{l}</nav>",
                    t1 = tx("Unterseiten")
                )
            })
            .unwrap_or_default();
        let me = FACE.try_with(Clone::clone).unwrap_or_default();
        let initials: String = {
            let w: Vec<&str> = me
                .label
                .split(|c: char| !c.is_alphanumeric())
                .filter(|p| !p.is_empty())
                .collect();
            let mut i: Vec<char> = w.iter().filter_map(|p| p.chars().next()).take(2).collect();
            if i.len() == 1 {
                i.extend(w[0].chars().skip(1).take(1));
            }
            i.iter().collect::<String>().to_uppercase()
        };
        let face = if me.photo {
            "<img class=\"face\" src=\"/avatar\" alt=\"\" width=\"28\" height=\"28\">".to_string()
        } else {
            format!(
                "<span class=\"face\" aria-hidden=\"true\">{}</span>",
                esc(&initials)
            )
        };
        let (menu_href, menu_label, menu_cur) = match groups.iter().find(|g| g.menu) {
            Some(g) => (
                format!("/{}", g.pages[0].0),
                g.label,
                g.pages.iter().any(|(k, _)| *k == current),
            ),
            None => (String::new(), "", false),
        };
        let menu_link = if menu_href.is_empty() {
            String::new()
        } else {
            format!(
                "<a href=\"{menu_href}\"{}>{menu_label}</a>",
                if menu_cur {
                    " aria-current=\"page\""
                } else {
                    ""
                }
            )
        };
        let logout = format!(
            "<details class=\"user\"><summary aria-label=\"{t1}\">{face}<span class=\"uname\">{}</span></summary><div class=\"umenu\"><div class=\"whoami\"><b>{}</b><span>{}</span></div>{menu_link}<form method=\"post\" action=\"/logout\"><button>{t2}</button></form></div></details>",
            esc(&me.label),
            esc(&me.account),
            if me.admin { tx("Admin") } else { tx("Nutzer") },
            t1 = tx("Benutzermenü"),
            t2 = tx("Abmelden")
        );
        // Glocke für die Meldungen, immer sichtbar, Zähler bei offenen Meldungen.
        let bell = {
            let open = me.bell;
            let (label, count) = if open > 0 {
                (
                    txf("Meldungen, {0} offen", &[&open]),
                    format!("<span class=\"cnt\">{open}</span>"),
                )
            } else {
                (tx("Meldungen, keine offen").to_string(), String::new())
            };
            format!(
                "<a class=\"bell\" href=\"/notices\" title=\"{t1}\" aria-label=\"{label}\"{}><svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" aria-hidden=\"true\"><path d=\"M6 16V11a6 6 0 0 1 12 0v5l2 2H4z\"/><path d=\"M10 21a2 2 0 0 0 4 0\"/></svg>{count}</a>",
                if current == "notices" {
                    " aria-current=\"page\""
                } else {
                    ""
                },
                t1 = tx("Meldungen")
            )
        };
        let out = format!("<div class=\"tools\">{bell}{}{logout}</div>", lang_switch());
        format!(
            "<nav aria-label=\"{t1}\">{items}</nav>{out}",
            t1 = tx("Hauptmenü")
        )
    } else {
        String::new()
    };
    let html = format!(
        "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">{head}<title>{t1} {t}</title><link rel=\"icon\" href=\"/static/favicon.svg\"><link rel=\"stylesheet\" href=\"/static/ostrich.css\"></head><body><header><div class=\"bar\"><a class=\"brand\" href=\"/\"><img src=\"/static/wordmark.svg\" alt=\"{t2}\" width=\"89\" height=\"36\"></a>{nav}</div>{subnav}</header><main>{body}</main><footer class=\"ver\">{sw}{t3}{ver} · {commit} · <a href=\"https://github.com/0b-ivan/ostrich/blob/main/CHANGELOG.md\" rel=\"noopener\">{t4}</a></footer></body></html>",
        t = esc(title),
        lang = crate::i18n::lang().code(),
        sw = if show_nav {
            String::new()
        } else {
            lang_switch()
        },
        ver = crate::VERSION,
        commit = crate::COMMIT,
        t1 = tx("Ostrich –"),
        t2 = tx("Ostrich"),
        t3 = tx("Ostrich v"),
        t4 = tx("Änderungen")
    );
    resp(StatusCode::OK, "text/html; charset=utf-8", html)
}

/// Server-Adresse (für Windows und Linux): die öffentliche Adresse des Hostnamens, bevorzugt IPv4.
async fn server_ip(app: &App) -> Option<std::net::IpAddr> {
    let host = [
        &app.cfg.public_host,
        &app.cfg.acme_domain,
        &app.cfg.dot_domain,
    ]
    .into_iter()
    .find(|h| !h.is_empty())
    .cloned()?;
    let it = tokio::net::lookup_host((host.as_str(), 443u16))
        .await
        .ok()?;
    let v: Vec<_> = it.map(|a| a.ip()).collect();
    v.iter().find(|i| i.is_ipv4()).or(v.first()).copied()
}

/// Öffentlicher Einrichtungslink `/e/<token>[/profil]`. Gilt nur, solange der Schlüssel zum Gerät passt.
async fn setup_link(app: &App, rest: &str, query: &HashMap<String, String>, ua: &str) -> Resp {
    let (tok, sub) = rest.split_once('/').unwrap_or((rest, ""));
    let dead = || {
        resp(
            StatusCode::NOT_FOUND,
            "text/plain",
            format!(
                "{}\n",
                tx("Link abgelaufen oder ungültig. Bitte einen neuen Link anfordern.")
            ),
        )
    };
    let Some((name, key)) = crate::setuplink::open(&app.cfg.data_dir, tok, now_secs()) else {
        return dead();
    };
    let st = app.store.snapshot();
    let hash = crate::live::hash_key(&key);
    if !st.devices.iter().any(|d| d.name == name && d.hash == hash) {
        return dead();
    }
    let mut r = if sub == "profil" {
        match crate::views::mobileconfig(app, &key, &name) {
            Some(xml) => profile_response(app, &name, xml),
            None => resp(
                StatusCode::BAD_REQUEST,
                "text/plain",
                format!("{}\n", tx("Kein HTTPS konfiguriert.")),
            ),
        }
    } else {
        let os = query
            .get("os")
            .and_then(|o| crate::devsetup::Os::parse(o))
            .unwrap_or_else(|| crate::devsetup::Os::from_user_agent(ua));
        let ip = server_ip(app).await;
        let links = crate::devsetup::Links {
            nav: format!("/e/{tok}"),
            profile: format!("/e/{tok}/profil"),
            qr_tok: None,
        };
        let body = format!(
            "<div class=\"row\"><h1>{t1}</h1></div><p class=\"mute\">{t2} <b>{}</b>{t3}</p><h2>{t4}</h2>{}",
            esc(&st.device_label(&name)),
            crate::devsetup::guide(app, os, ip, &key, &name, &links),
            t1 = tx("Einrichtung"),
            t2 = tx("Gerät:"),
            t3 = tx(". Diese Seite enthält den Schlüssel des Geräts. Gib den Link nicht weiter."),
            t4 = tx("Gerät einrichten")
        );
        page("", tx("Einrichtung"), &body, false)
    };
    r.headers_mut()
        .insert("referrer-policy", "no-referrer".parse().unwrap());
    r
}

/// Über https (Proxy meldet es) heißt das Cookie `__Host-ostrich_session`: Der Browser erzwingt dann `Secure`
/// und `Path=/` und lässt es von keiner Unterdomäne setzen. Ohne https (lokaler Notzugang über http) bleibt der
/// alte Name, sonst nähme der Browser das Cookie nicht an.
const SESSION_COOKIE: &str = "ostrich_session";
const SESSION_COOKIE_HOST: &str = "__Host-ostrich_session";

/// `Set-Cookie`-Wert für eine neue Sitzung.
fn session_cookie(token: &str, secure: bool) -> String {
    if secure {
        format!(
            "{SESSION_COOKIE_HOST}={token}; Path=/; Max-Age=43200; HttpOnly; SameSite=Strict; Secure"
        )
    } else {
        format!("{SESSION_COOKIE}={token}; Path=/; Max-Age=43200; HttpOnly; SameSite=Strict")
    }
}

/// `Set-Cookie`-Wert, der das Sitzungscookie löscht.
fn clear_session_cookie(secure: bool) -> String {
    if secure {
        format!("{SESSION_COOKIE_HOST}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure")
    } else {
        format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")
    }
}

/// Alle Sitzungstoken der Anfrage, das mit `__Host-` zuerst. Beim Abmelden werden alle beendet, damit ein alter
/// Cookie ohne Präfix nach dem Löschen des neuen nicht weiter gilt.
fn cookie_tokens(req: &Request<Incoming>) -> Vec<String> {
    [SESSION_COOKIE_HOST, SESSION_COOKIE]
        .iter()
        .filter_map(|n| cookie_named(req, n))
        .collect()
}

fn cookie_token(req: &Request<Incoming>) -> Option<String> {
    cookie_tokens(req).into_iter().next()
}

fn cookie_named(req: &Request<Incoming>, name: &str) -> Option<String> {
    let c = req.headers().get("cookie")?.to_str().ok()?;
    let prefix = format!("{name}=");
    c.split(';')
        .find_map(|p| p.trim().strip_prefix(prefix.as_str()).map(str::to_string))
}

/// So viele Regeln und eigene Listen darf ein Profil höchstens haben (wie beim Import). Ohne Grenze kann ein
/// Mitglied den Zustand und jede Neuberechnung beliebig aufblähen. Mitglieder bekommen weniger eigene Listen,
/// weil jede Liste bis zu 256 MB laden darf.
const MAX_RULES: usize = 5000;
const MAX_LISTS: usize = 50;
const MAX_LISTS_MEMBER: usize = 5;

/// Wäre eine neue Regel für `pattern` über der Grenze? (Eine bestehende Regel zu ändern ist immer erlaubt.)
fn rules_full(st: &crate::state::State, pid: &str, pattern: &str) -> bool {
    let r = &st.profile(pid).rules;
    r.len() >= MAX_RULES && !r.iter().any(|x| x.pattern == pattern)
}

/// Same-Origin-Prüfung für POST (CSRF): Origin muss zum Host passen.
fn same_origin(req: &Request<Incoming>) -> bool {
    if req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        == Some("same-origin")
    {
        return true;
    }
    let host = req.headers().get("host").and_then(|v| v.to_str().ok());
    let origin = req.headers().get("origin").and_then(|v| v.to_str().ok());
    match (host, origin) {
        (Some(h), Some(o)) => o.split_once("://").map(|(_, a)| a == h).unwrap_or(false),
        _ => false,
    }
}

pub async fn handle(
    req: Request<Incoming>,
    app: Arc<App>,
    peer: std::net::IpAddr,
) -> Result<Resp, std::convert::Infallible> {
    Ok(route(req, app, peer).await)
}

fn latency_metrics(out: &mut String, cache: &[u32], upstream: &[u32]) {
    use crate::stats::BOUNDS_US;
    use std::fmt::Write;

    const NAME: &str = "ostrich_response_duration_seconds";
    let _ = writeln!(out, "# HELP {NAME} Antwortzeiten heute nach Quelle");
    let _ = writeln!(out, "# TYPE {NAME} histogram");
    for (source, hist) in [("cache", cache), ("upstream", upstream)] {
        let mut count = 0u64;
        for (i, &limit) in BOUNDS_US.iter().enumerate() {
            count += u64::from(hist.get(i).copied().unwrap_or(0));
            let seconds = limit as f64 / 1_000_000.0;
            let _ = writeln!(
                out,
                "{NAME}_bucket{{source=\"{source}\",le=\"{seconds}\"}} {count}"
            );
        }
        // Die Statistik speichert Häufigkeiten, keine exakte Summe der Laufzeiten.
        count += hist
            .iter()
            .skip(BOUNDS_US.len())
            .map(|&n| u64::from(n))
            .sum::<u64>();
        let _ = writeln!(
            out,
            "{NAME}_bucket{{source=\"{source}\",le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(out, "{NAME}_count{{source=\"{source}\"}} {count}");
    }
}

#[cfg(test)]
mod metrics_tests {
    use super::*;

    #[test]
    fn zeitmessungen_kumulieren_je_quelle() {
        let mut out = String::new();
        let mut cache = [0; crate::stats::BUCKETS];
        cache[0] = 2;
        cache[1] = 1;
        *cache.last_mut().unwrap() = 4;
        latency_metrics(&mut out, &cache, &[]);
        for sample in [
            r#"bucket{source="cache",le="0.0001"} 2"#,
            r#"bucket{source="cache",le="0.00025"} 3"#,
            r#"bucket{source="cache",le="1"} 3"#,
            r#"bucket{source="cache",le="+Inf"} 7"#,
            r#"count{source="cache"} 7"#,
            r#"count{source="upstream"} 0"#,
        ] {
            assert!(out.lines().any(|line| line.ends_with(sample)), "{sample}");
        }
    }
}

/// Prüft `Authorization: Bearer <metrics_token>` in konstanter Zeit. Ohne gesetztes Token immer falsch.
fn metrics_authorized(app: &App, req: &Request<Incoming>) -> bool {
    let want = app.cfg.metrics_token.as_bytes();
    let got = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    !want.is_empty()
        && want.len() == got.len()
        && want
            .iter()
            .zip(got.bytes())
            .fold(0u8, |a, (x, y)| a | (x ^ y))
            == 0
}

/// Globale Live-Zahlen als JSON für den Uptime-Kuma-Monitor „HTTP(s) - Json Query“. Gleiches Token wie `/metrics`,
/// keine Domains, keine Namen von Nutzern oder Geräten, nur Zahlen.
fn live_json(app: &App, req: &Request<Incoming>) -> Resp {
    if !metrics_authorized(app, req) {
        return resp(StatusCode::NOT_FOUND, "text/plain", "not found\n");
    }
    let n = crate::livestats::numbers(
        &app.store.snapshot(),
        &app.stats,
        now_secs(),
        &crate::livestats::Scope::All,
    );
    let body = format!(
        "{{\"queries_per_min\":{:.1},\"active_devices\":{},\"devices_total\":{},\"active_users\":{},\"users_total\":{},\"queries_24h\":{},\"blocked_24h\":{},\"block_rate_pct\":{:.1}}}\n",
        n.per_min,
        n.active_devices,
        n.devices_total,
        n.active_users,
        n.users_total,
        n.queries_24h,
        n.blocked_24h,
        n.block_pct()
    );
    resp(StatusCode::OK, "application/json", body.into_bytes())
}

/// Prometheus-Text. Nur mit gesetztem `metrics_token` und passendem `Authorization: Bearer`,
/// weil der Admin-Port hinter einem öffentlichen Proxy hängen kann. Die Tageszähler fallen um
/// Mitternacht (Zeitzone der Statistik) auf 0.
fn metrics(app: &App, req: &Request<Incoming>) -> Resp {
    if !metrics_authorized(app, req) {
        return resp(StatusCode::NOT_FOUND, "text/plain", "not found\n");
    }
    let now = now_secs();
    let d = app.stats.summary(now, 1);
    let mut o = String::new();
    for (name, help, v) in [
        ("queries", tx("Anfragen heute"), d.total),
        ("blocked", tx("Geblockte Anfragen heute"), d.blocked),
        ("cache_hits", tx("Cache-Treffer heute"), d.cache_hits),
        (
            "upstream_errors",
            tx("Upstream-Fehler heute"),
            d.upstream_errors,
        ),
        (
            "stale_served",
            tx("Veraltet gelieferte Antworten heute"),
            d.stale_served,
        ),
        (
            "refresh_errors",
            tx("Fehler im Hintergrund heute"),
            d.refresh_errors,
        ),
        (
            "prefetches",
            tx("Vorab erneuerte Einträge heute"),
            d.prefetches,
        ),
    ] {
        o.push_str(&format!(
            "# HELP ostrich_{name}_today {help}\n# TYPE ostrich_{name}_today gauge\nostrich_{name}_today {v}\n"
        ));
    }
    let (cache, upstream) = app.stats.latency_hists(now, 1);
    latency_metrics(&mut o, &cache, &upstream);
    let n = crate::livestats::numbers(
        &app.store.snapshot(),
        &app.stats,
        now,
        &crate::livestats::Scope::All,
    );
    for (name, help, v) in [
        (
            "queries_per_minute",
            tx("Anfragen pro Minute (Mittel der letzten 5 Minuten)"),
            format!("{:.1}", n.per_min),
        ),
        (
            "active_devices",
            tx("Geräte mit Anfrage in den letzten 5 Minuten"),
            n.active_devices.to_string(),
        ),
        (
            "devices",
            tx("Geräte insgesamt"),
            n.devices_total.to_string(),
        ),
        (
            "active_users",
            tx("Nutzer mit Anfrage in den letzten 5 Minuten"),
            n.active_users.to_string(),
        ),
    ] {
        o.push_str(&format!(
            "# HELP ostrich_{name} {help}\n# TYPE ostrich_{name} gauge\nostrich_{name} {v}\n"
        ));
    }
    o.push_str("# HELP ostrich_list_entries Einträge je Blockliste (0 = Fehler)\n# TYPE ostrich_list_entries gauge\n");
    for l in app.list_status.lock().unwrap().iter() {
        let n = if l.error.is_some() { 0 } else { l.entries };
        o.push_str(&format!(
            "ostrich_list_entries{{list=\"{}\"}} {n}\n",
            l.name.replace(['\\', '"'], "")
        ));
    }
    resp(StatusCode::OK, "text/plain; version=0.0.4", o.into_bytes())
}

/// Datei mit dem erzeugten Erstpasswort (siehe `main`).
pub fn first_password_file(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("erststart-passwort.txt")
}

/// Sprache der Anfrage: gespeicherte Wahl des Angemeldeten, sonst Cookie, sonst `Accept-Language`.
fn pick_lang(req: &Request<Incoming>, app: &App) -> Lang {
    let session = cookie_token(req).and_then(|t| app.sessions.who(&t, now_secs()));
    let stored = session.and_then(|w| {
        let st = app.store.snapshot();
        match w {
            None => st.lang,
            Some(u) => st.users.iter().find(|x| x.id == u).map(|x| x.lang.clone()),
        }
    });
    stored
        .as_deref()
        .and_then(Lang::parse)
        .or_else(|| {
            cookie_named(req, "ostrich_lang")
                .as_deref()
                .and_then(Lang::parse)
        })
        .unwrap_or_else(|| {
            Lang::from_accept(
                req.headers()
                    .get("accept-language")
                    .and_then(|v| v.to_str().ok()),
            )
        })
}

async fn route(req: Request<Incoming>, app: Arc<App>, peer: std::net::IpAddr) -> Resp {
    let lang = pick_lang(&req, &app);
    crate::i18n::with_lang(lang, route_in_lang(req, app, peer)).await
}

mod einstellungen;
mod filter;
mod geraete;
mod grundseiten;
mod ki;
mod konten;
mod meldungen;
mod profile;
mod sso;

/// Was ein Teil des Routers von der Anfrage braucht. Die Rechteprüfung für Mitglieder (`users::check`) und die
/// Anmeldung laufen vorher an einer Stelle in `route_in_lang`; die Teile sehen nur angemeldete, geprüfte Anfragen.
struct Ctx<'a> {
    app: &'a Arc<App>,
    method: &'a Method,
    path: &'a str,
    query: &'a HashMap<String, String>,
    form: &'a HashMap<String, String>,
    /// `None` = Admin, sonst die Kennung des Mitglieds.
    who: &'a Option<String>,
    token: &'a Option<String>,
    /// Alle Sitzungstoken der Anfrage (siehe `cookie_tokens`).
    tokens: &'a [String],
    /// Profil der Seite (leer, wenn ein Mitglied keins hat).
    pid: &'a str,
    login_ctx: &'a LoginCtx,
}

/// Jeder Teil prüft nur seine eigenen Adressen. Die Adressen der Teile überschneiden sich nicht, die Reihenfolge
/// ist also gleichgültig.
async fn dispatch(c: &Ctx<'_>) -> Resp {
    if let Some(r) = grundseiten::route(c).await {
        return r;
    }
    if let Some(r) = geraete::route(c).await {
        return r;
    }
    if let Some(r) = sso::route(c).await {
        return r;
    }
    if let Some(r) = meldungen::route(c).await {
        return r;
    }
    if let Some(r) = einstellungen::route(c).await {
        return r;
    }
    if let Some(r) = ki::route(c).await {
        return r;
    }
    if let Some(r) = filter::route(c).await {
        return r;
    }
    if let Some(r) = profile::route(c).await {
        return r;
    }
    if let Some(r) = konten::route(c).await {
        return r;
    }
    resp(StatusCode::NOT_FOUND, "text/plain", "not found\n")
}

async fn route_in_lang(req: Request<Incoming>, app: Arc<App>, peer: std::net::IpAddr) -> Resp {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    if path == "/healthz" {
        return resp(StatusCode::OK, "text/plain", "ok\n");
    }
    if path.starts_with("/api/v1/") {
        let bearer = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("")
            .to_string();
        if !crate::api::token_ok(&app, &bearer) {
            // Ohne gültiges Token (oder bei abgeschalteter API) sieht der Pfad nicht anders aus als jeder andere.
            return resp(StatusCode::NOT_FOUND, "text/plain", "not found\n");
        }
        let query = parse_form(req.uri().query().unwrap_or(""));
        let limit = if path == "/api/v1/import" {
            crate::backup::MAX_BYTES
        } else {
            16 * 1024
        };
        let body = match Limited::new(req.into_body(), limit).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => {
                return resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "text/plain",
                    format!("{}\n", tx("zu groß")),
                );
            }
        };
        let (code, json) = crate::api::handle(&app, &method, &path, &query, &body).await;
        return resp(code, "application/json", json.into_bytes());
    }
    if path == "/metrics" {
        return metrics(&app, &req);
    }
    if path == "/live.json" {
        return live_json(&app, &req);
    }
    if let Some(f) = path.strip_prefix("/static/") {
        let (ct, b): (&str, &[u8]) = match f {
            "ostrich.css" => ("text/css", CSS),
            "jetbrains-mono-400.woff2" => ("font/woff2", F400),
            "jetbrains-mono-600.woff2" => ("font/woff2", F600),
            "map.js" => ("application/javascript", MAPJS),
            "log.js" => ("application/javascript", LOGJS),
            "copy.js" => ("application/javascript", COPYJS),
            "auto.js" => ("application/javascript", AUTOJS),
            "fold.js" => ("application/javascript", FOLDJS),
            "live.js" => ("application/javascript", LIVEJS),
            "backup.js" => ("application/javascript", BACKUPJS),
            "wordmark.svg" => ("image/svg+xml", WORDMARK),
            "favicon.svg" => ("image/svg+xml", FAVICON),
            _ => return resp(StatusCode::NOT_FOUND, "text/plain", "not found\n"),
        };
        return resp(StatusCode::OK, ct, b);
    }

    // Back-Channel-Logout: kommt vom Anmeldeserver, ohne Cookie und ohne Origin. Die Prüfung ist das signierte Token.
    if method == Method::POST && path == "/login/oidc/backchannel" {
        let client = peer.to_string();
        if locked(&client, now_secs()) {
            return resp(
                StatusCode::TOO_MANY_REQUESTS,
                "text/plain",
                format!("{}\n", tx("zu viele Fehlversuche")),
            );
        }
        let Ok(body) = Limited::new(req.into_body(), 16 * 1024).collect().await else {
            return resp(
                StatusCode::PAYLOAD_TOO_LARGE,
                "text/plain",
                format!("{}\n", tx("zu groß")),
            );
        };
        let form = parse_form(&String::from_utf8_lossy(&body.to_bytes()));
        let token = form.get("logout_token").map(String::as_str).unwrap_or("");
        return match crate::oidc::backchannel_logout(&app, token).await {
            Ok(n) => {
                eprintln!("oidc: Back-Channel-Logout, {n} Sitzung(en) beendet");
                resp(StatusCode::OK, "text/plain", "ok\n")
            }
            Err(e) => {
                note_fail(&client, now_secs());
                eprintln!("oidc: Back-Channel-Logout abgelehnt: {e}");
                resp(StatusCode::BAD_REQUEST, "text/plain", "abgelehnt\n")
            }
        };
    }

    // Anmeldung: `session` = Some(None) Admin, Some(Some(id)) Mitglied.
    let session: Option<Option<String>> =
        cookie_token(&req).and_then(|t| app.sessions.who(&t, now_secs()));
    let authed = session.is_some();
    let who: Option<String> = session.flatten();
    if method == Method::POST && !same_origin(&req) {
        return resp(
            StatusCode::FORBIDDEN,
            "text/plain",
            format!("{}\n", tx("Origin passt nicht")),
        );
    }
    let query = parse_form(req.uri().query().unwrap_or(""));
    let token = cookie_token(&req);
    let tokens = cookie_tokens(&req);
    // Seite, von der der Sprachwechsel kam (nur der Pfad, nie eine fremde Adresse).
    let req_referer: Option<String> = req
        .headers()
        .get("referer")
        .and_then(|v| v.to_str().ok())
        .and_then(|r| r.split_once("://"))
        .and_then(|(_, rest)| rest.find('/').map(|i| rest[i..].to_string()));
    let oidc_bind = cookie_named(&req, "ostrich_oidc");
    let login_ctx = LoginCtx::from_request(&req, peer, &app);

    // Importdateien sind größer als ein Formular. Nur der angemeldete Admin darf so viel schicken.
    let limit = if authed && who.is_none() && path.starts_with("/backup/") {
        3 * crate::backup::MAX_BYTES
    } else {
        16 * 1024
    };
    let form = if method == Method::POST {
        match Limited::new(req.into_body(), limit).collect().await {
            Ok(b) => parse_form(&String::from_utf8_lossy(&b.to_bytes())),
            Err(_) => {
                return resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "text/plain",
                    format!("{}\n", tx("zu groß")),
                );
            }
        }
    } else {
        HashMap::new()
    };

    if method == Method::POST && path == "/lang" {
        let Some(l) = Lang::parse(form.get("l").map(String::as_str).unwrap_or("")) else {
            return redirect("/log", None);
        };
        // Wer angemeldet ist, behält die Wahl auf allen Geräten.
        if authed {
            let saved = app.store.update(|s| match who.as_deref() {
                None => s.lang = Some(l.code().to_string()),
                Some(u) => {
                    if let Some(x) = s.users.iter_mut().find(|x| x.id == u) {
                        x.lang = l.code().to_string();
                    }
                }
            });
            if let Err(e) = saved {
                eprintln!("Sprache: Speichern fehlgeschlagen: {e}");
            }
        }
        let back = form
            .get("back")
            .map(String::as_str)
            .filter(|b| !b.is_empty());
        let referer = req_referer.as_deref().unwrap_or("/log");
        return redirect(
            safe_back(back.unwrap_or(referer)),
            Some(format!(
                "ostrich_lang={}; Path=/; Max-Age=31536000; SameSite=Lax",
                l.code()
            )),
        );
    }
    if path == "/login" {
        return login(&app, &method, &form, &login_ctx).await;
    }
    if method == Method::GET
        && (path == "/login/oidc" || path == "/login/oidc/callback")
        && crate::oidc::enabled(&crate::oidc::settings(&app))
    {
        return oidc_route(&app, &path, &query, oidc_bind, &login_ctx).await;
    }
    if method == Method::GET
        && let Some(tok) = path.strip_prefix("/s/")
    {
        return match crate::setup::take(tok, now_secs())
            .and_then(|(dev, key)| crate::views::mobileconfig(&app, &key, &dev).map(|x| (dev, x)))
        {
            Some((dev, xml)) => profile_response(&app, &dev, xml),
            None => resp(
                StatusCode::NOT_FOUND,
                "text/plain",
                format!("{}\n", tx("Link abgelaufen oder schon benutzt")),
            ),
        };
    }
    if method == Method::GET
        && let Some(rest) = path.strip_prefix("/e/")
    {
        return setup_link(&app, rest, &query, &login_ctx.user_agent).await;
    }
    if !authed {
        return redirect("/login", None);
    }
    // Profil, auf das sich Regeln, Listen, Dienste, Sicherheit und Sichere Suche beziehen (?p= bzw. Formularfeld p).
    let pid = {
        let want = form
            .get("p")
            .or(query.get("p"))
            .map(String::as_str)
            .unwrap_or("");
        let st = app.store.snapshot();
        match who.as_deref() {
            None => st
                .profiles
                .iter()
                .find(|p| p.id == want)
                .map_or(crate::state::STANDARD, |p| p.id.as_str())
                .to_string(),
            Some(u) => match crate::users::pid_for(&st, u, want) {
                Ok(p) => p.unwrap_or_default(),
                Err(()) => {
                    return resp(
                        StatusCode::FORBIDDEN,
                        "text/plain",
                        format!("{}\n", tx("Fremdes Profil")),
                    );
                }
            },
        }
    };
    if let Some(u) = who.as_deref() {
        let st = app.store.snapshot();
        let own = (!pid.is_empty()).then_some(pid.as_str());
        if let Err(m) =
            crate::users::check(&st, u, method == Method::POST, &path, own, &form, &query)
        {
            return resp(StatusCode::FORBIDDEN, "text/plain", format!("{m}\n"));
        }
        let scoped_page = ["/rules", "/lists", "/security", "/recs"]
            .iter()
            .any(|b| path == *b || path.starts_with(&format!("{b}/")));
        if pid.is_empty() && scoped_page {
            return redirect("/profiles", None);
        }
    }

    let me_now = token
        .as_deref()
        .and_then(|t| app.sessions.me(t, now_secs()));
    let bell_n = crate::watch::notices_for(&app, who.as_deref()).len();
    let face = {
        let st = app.store.snapshot();
        // Konto, dessen Name und Foto oben stehen: Mitglied oder Admin mit eigenem SSO-Konto.
        let acct = who.clone().or_else(|| me_now.clone());
        match acct
            .as_deref()
            .and_then(|u| st.users.iter().find(|x| x.id == u))
        {
            None => Face {
                label: app.cfg.admin_user.clone(),
                account: app.cfg.admin_user.clone(),
                admin: who.is_none(),
                photo: false,
                bell: bell_n,
            },
            Some(user) => Face {
                label: if user.name.is_empty() {
                    user.id.clone()
                } else {
                    user.name.clone()
                },
                account: user.id.clone(),
                admin: who.is_none(),
                photo: crate::avatar::exists(&app, &user.id),
                bell: bell_n,
            },
        }
    };
    let ctx = Ctx {
        app: &app,
        method: &method,
        path: &path,
        query: &query,
        form: &form,
        who: &who,
        token: &token,
        tokens: &tokens,
        pid: &pid,
        login_ctx: &login_ctx,
    };
    FACE.scope(
        face,
        ME.scope(me_now, WHO.scope(who.clone(), dispatch(&ctx))),
    )
    .await
}

/// Ausgewählte Teile aus Formular- oder Query-Feldern `p_<teil>`.
fn parts_from(set: impl Fn(&str) -> bool) -> Vec<String> {
    let want: Vec<&str> = crate::backup::PARTS
        .iter()
        .copied()
        .filter(|p| set(&format!("p_{p}")))
        .collect();
    crate::backup::clean_parts(&want)
}

fn export_response(json: String) -> Resp {
    let day = crate::querylog::date_string(now_secs());
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json; charset=utf-8")
        .header(
            "content-disposition",
            format!("attachment; filename=\"ostrich-export-{day}.json\""),
        )
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(json)))
        .unwrap()
}

fn profile_response(app: &App, device: &str, xml: String) -> Resp {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/x-apple-aspen-config")
        .header(
            "content-disposition",
            format!("attachment; filename=\"ostrich-{device}.mobileconfig\""),
        )
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(crate::sign::sign_or_plain(
            &app.cfg, xml,
        ))))
        .unwrap()
}

/// Was die Anmeldung vom Request braucht: Gegenstelle (hinter einem Proxy aus X-Forwarded-For,
/// letzter Eintrag = vom eigenen Proxy gesetzt) und ob die Verbindung außen HTTPS ist.
struct LoginCtx {
    client: String,
    secure: bool,
    /// Adresse, unter der der Browser Ostrich erreicht (aus Host und X-Forwarded-Proto).
    base_url: String,
    user_agent: String,
    /// Direkt von diesem Rechner, nicht über einen Proxy: Loopback ohne Weiterleitungs-Kopfzeilen und mit
    /// Host localhost/127.0.0.1. Das ist der Notzugang, wenn der Passwort-Login sonst abgeschaltet ist.
    local: bool,
    /// `/login?stay=1`: Die Anmeldeseite soll erscheinen (nach Abmelden und Fehlern), keine Weiterleitung.
    stay: bool,
    /// Gerade abgemeldet (`&abgemeldet=1`): Die Seite sagt es.
    out: bool,
    /// Konto gerade gelöscht (`&geloescht=1`).
    deleted: bool,
    /// Kurzlebiges Cookie: Die Weiterleitung zum Anmeldeserver lief in den letzten 60 Sekunden schon einmal.
    auto_tried: bool,
}

impl LoginCtx {
    /// X-Forwarded-* zählt nur, wenn die Verbindung von einem vertrauten Proxy kommt (`trusted_proxies`).
    /// Sonst könnte jeder die Login-Sperre umgehen, indem er bei jedem Versuch eine andere Adresse einträgt.
    fn from_request(req: &Request<Incoming>, peer: std::net::IpAddr, app: &App) -> Self {
        static TRUSTED: std::sync::OnceLock<crate::acl::Acl> = std::sync::OnceLock::new();
        let trusted = TRUSTED.get_or_init(|| {
            let nets = if app.cfg.trusted_proxies.is_empty() {
                crate::acl::default_nets()
            } else {
                app.cfg.trusted_proxies.clone()
            };
            crate::acl::Acl::parse(&nets).unwrap_or_default()
        });
        let via_proxy = trusted.allows(peer);
        let h = |n: &str| req.headers().get(n).and_then(|v| v.to_str().ok());
        let fwd = |n: &str| if via_proxy { h(n) } else { None };
        let client = fwd("x-forwarded-for")
            .and_then(|v| v.rsplit(',').next())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| peer.to_string());
        LoginCtx {
            client,
            secure: fwd("x-forwarded-proto") == Some("https"),
            base_url: format!(
                "{}://{}",
                if fwd("x-forwarded-proto") == Some("https") {
                    "https"
                } else {
                    "http"
                },
                h("host").unwrap_or("localhost")
            ),
            user_agent: h("user-agent").unwrap_or("").chars().take(300).collect(),
            stay: req
                .uri()
                .query()
                .is_some_and(|q| q.split('&').any(|p| p == "stay=1")),
            out: req
                .uri()
                .query()
                .is_some_and(|q| q.split('&').any(|p| p == "abgemeldet=1")),
            deleted: req
                .uri()
                .query()
                .is_some_and(|q| q.split('&').any(|p| p == "geloescht=1")),
            auto_tried: cookie_named(req, "ostrich_sso_try").is_some(),
            local: peer.is_loopback()
                && [
                    "x-forwarded-for",
                    "x-forwarded-proto",
                    "x-forwarded-host",
                    "x-real-ip",
                    "forwarded",
                    "cf-connecting-ip",
                ]
                .iter()
                .all(|n| h(n).is_none())
                && h("host").is_some_and(|v| {
                    let name = v.rsplit_once(':').map_or(v, |(a, _)| a);
                    matches!(name, "localhost" | "127.0.0.1" | "[::1]")
                        || matches!(v, "localhost" | "127.0.0.1" | "[::1]")
                }),
        }
    }
}

const MAX_FAILS: u32 = 5;
const LOCK_SECS: u64 = 900;
const GLOBAL_SOFT_FAILS: u32 = 30;

static FAILS: std::sync::Mutex<Option<HashMap<String, (u32, u64)>>> = std::sync::Mutex::new(None);

/// Fehlversuche je Gegenstelle: nach MAX_FAILS gesperrt, bis LOCK_SECS nach dem letzten Fehlversuch vergangen
/// sind. Wert: (Anzahl, Zeit des letzten Versuchs). Unter "*" zählen alle Fehlversuche zusammen, das sperrt
/// aber niemanden (sonst könnte ein Fremder den Admin aussperren), sondern bremst nur (`under_attack`).
fn locked(client: &str, now: u64) -> bool {
    let mut g = FAILS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let m = g.get_or_insert_with(HashMap::new);
    m.retain(|_, (_, last)| *last + LOCK_SECS > now);
    m.get(client).is_some_and(|(n, _)| *n >= MAX_FAILS)
}

/// Viele Fehlversuche von vielen Adressen: jeder weitere Fehlversuch wird zusätzlich gebremst.
fn under_attack(now: u64) -> bool {
    let mut g = FAILS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let m = g.get_or_insert_with(HashMap::new);
    m.retain(|_, (_, last)| *last + LOCK_SECS > now);
    m.get("*").is_some_and(|(n, _)| *n >= GLOBAL_SOFT_FAILS)
}

/// Nach einer erfolgreichen Anmeldung beginnt die Zählung dieser Gegenstelle neu.
fn clear_fails(client: &str) {
    let mut g = FAILS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(m) = g.as_mut() {
        m.remove(client);
    }
}

fn note_fail(client: &str, now: u64) {
    let mut g = FAILS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let m = g.get_or_insert_with(HashMap::new);
    for k in [client, "*"] {
        let e = m.entry(k.to_string()).or_insert((0, now));
        if e.1 + LOCK_SECS <= now {
            e.0 = 0;
        }
        e.0 += 1;
        e.1 = now;
    }
}

#[cfg(test)]
mod lock_tests {
    use super::*;

    /// Die Fehlversuche liegen in einer gemeinsamen Tabelle; die Tests laufen nacheinander, sonst räumen sie sich gegenseitig ab.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn globale_zaehlung_sperrt_niemanden() {
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // 30+ Fehlversuche verschiedener Adressen sperren eine unbeteiligte Adresse nicht (kein Aussperren des Admins).
        for i in 0..GLOBAL_SOFT_FAILS + 5 {
            note_fail(&format!("fremd-{i}"), 5000);
        }
        assert!(under_attack(5001));
        assert!(!locked("admin-zuhause", 5001));
        clear_fails("fremd-0");
        assert!(!locked("fremd-0", 5001));
    }

    #[test]
    fn sperre_nach_fehlversuchen_und_ablauf() {
        let _g = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let c = "test-client-lock";
        assert!(!locked(c, 1000));
        for _ in 0..MAX_FAILS {
            note_fail(c, 1000);
        }
        assert!(locked(c, 1001));
        assert!(!locked("anderer-client", 1001));
        assert!(!locked(c, 1000 + LOCK_SECS + 1));
    }
}

/// Passwort prüfen. `Some(None)` = Admin, `Some(Some(id))` = Mitglied, `None` = abgelehnt. Bei unbekanntem
/// Benutzer wird gegen einen Dummy-Hash gerechnet, damit die Antwortzeit nicht verrät, ob es ihn gibt.
/// Ein Hash mit weniger Runden als heute üblich wird nach dem Login neu gespeichert.
async fn authenticate(app: &App, name: &str, pw: &str) -> Option<Option<String>> {
    let st = app.store.snapshot();
    let id = name.trim().to_lowercase();
    let (who, stored) = if name == app.cfg.admin_user {
        (None, st.admin_hash.clone().filter(|h| !h.is_empty()))
    } else {
        let u = st.users.iter().find(|u| u.id == id);
        (Some(id.clone()), u.map(|u| u.hash.clone()))
    };
    if !crate::auth::verify_blocking(pw, stored.as_deref()).await {
        return None;
    }
    if stored.as_deref().is_some_and(crate::auth::needs_rehash) {
        let h = crate::auth::hash_blocking(pw).await;
        let _ = app.store.update(|s| match &who {
            None => s.admin_hash = Some(h),
            Some(id) => {
                if let Some(u) = s.users.iter_mut().find(|u| &u.id == id) {
                    u.hash = h;
                }
            }
        });
    }
    Some(who)
}

async fn login(app: &App, method: &Method, form: &HashMap<String, String>, ctx: &LoginCtx) -> Resp {
    let mut msg = String::new();
    if ctx.deleted && *method == Method::GET {
        msg = txh("<p class=\"notice\">Dein Konto samt Daten ist gelöscht.</p>");
    }
    // Nur wirksam, solange SSO wirklich läuft (sonst sperrt sich niemand aus) und nicht vom Rechner selbst.
    let pw_off = app.store.snapshot().password_login_off
        && !ctx.local
        && crate::oidc::enabled(&crate::oidc::settings(app));
    // Nur SSO: Die Anmeldeseite gar nicht zeigen, sondern gleich zum Anmeldeserver schicken. Nicht nach dem
    // Abmelden, nicht nach einem Fehler und nicht, wenn das gerade schon versucht wurde (keine Endlosschleife).
    if *method == Method::GET
        && pw_off
        && !app.store.snapshot().sso_direct_off
        && !ctx.stay
        && !ctx.auto_tried
    {
        let secure = if ctx.secure { "; Secure" } else { "" };
        return redirect(
            "/login/oidc",
            Some(format!(
                "ostrich_sso_try=1; Path=/login; Max-Age=60; HttpOnly; SameSite=Lax{secure}"
            )),
        );
    }
    if *method == Method::POST {
        if pw_off {
            return resp(
                StatusCode::FORBIDDEN,
                "text/plain",
                format!(
                    "{}\n",
                    tx("Der Passwort-Login ist abgeschaltet. Bitte per SSO anmelden.")
                ),
            );
        }
        if locked(&ctx.client, now_secs()) {
            return resp(
                StatusCode::TOO_MANY_REQUESTS,
                "text/plain",
                format!("{}\n", tx("zu viele Fehlversuche, später erneut versuchen")),
            );
        }
        let name = form.get("user").map(String::as_str).unwrap_or("");
        let pw = form.get("password").map(String::as_str).unwrap_or("");
        if let Some(who) = authenticate(app, name, pw).await {
            clear_fails(&ctx.client);
            let t = app.sessions.create(now_secs(), who);
            return redirect("/start", Some(session_cookie(&t, ctx.secure)));
        }
        note_fail(&ctx.client, now_secs());
        // Bremst Raten, bei vielen Fehlversuchen von vielen Adressen stärker.
        let wait = if under_attack(now_secs()) { 4 } else { 1 };
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        msg = txh("<p class=\"notice\">Anmeldung fehlgeschlagen.</p>");
    }
    let sso = if crate::oidc::enabled(&crate::oidc::settings(app)) {
        txh(
            "<p class=\"mute\">oder</p><p><a class=\"btn\" href=\"/login/oidc\">[ Mit SSO anmelden ]</a></p>",
        )
    } else {
        String::new()
    };
    let body = if pw_off {
        let note = if ctx.deleted {
            txh("<p class=\"notice\">Dein Konto samt Daten ist gelöscht.</p>")
        } else if ctx.out {
            txh("<p class=\"notice\">Abgemeldet.</p>")
        } else {
            String::new()
        };
        sso_card(
            tx("Anmelden"),
            &note,
            app,
            &txh("<a class=\"btn wide\" href=\"/login/oidc\">[ Mit {host} anmelden ]</a>"),
        )
    } else {
        format!(
            "<div class=\"login\"><h1>{t1}</h1>{msg}<form method=\"post\" action=\"/login\" class=\"fields\"><label>{t2}<input name=\"user\" autocomplete=\"username\" required autofocus></label><label>{t3}<input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label><button class=\"btn\">{t4}</button></form>{sso}</div>",
            t1 = tx("Anmelden"),
            t2 = tx("Benutzer"),
            t3 = tx("Passwort"),
            t4 = tx("[ Anmelden ]")
        )
    };
    page("", tx("Anmelden"), &body, false)
}

fn tag(blocked: bool) -> String {
    if blocked {
        txh("<span class=\"tag block\">Block</span>")
    } else {
        txh("<span class=\"tag ok\">Erlaubt</span>")
    }
}

/// Grund eines Blocks als Text. Bei Listen mit dem Namen der Quelle (z. B. „Kategorie: Werbung und Tracker“).
fn why_text(e: &Event) -> String {
    if e.reason == "liste" && !e.detail.list.is_empty() {
        return e.detail.list.clone();
    }
    reason_text(e).to_string()
}

/// Zeile „Dienst · Firma · Zweck“ unter dem Domainnamen im Log, leer wenn nichts bekannt ist.
/// Eine KI-Einordnung ist als Vermutung gekennzeichnet.
fn service_line(app: &App, host: &str) -> String {
    let Some((text, src)) = app.svc.describe(host) else {
        return String::new();
    };
    let ai = if src == crate::services::Src::Ai {
        format!(
            " <span title=\"{}\">{}</span>",
            tx("KI-Vermutung, nicht geprüft"),
            tx("(KI)")
        )
    } else {
        String::new()
    };
    format!("<small class=\"svc\">{}{ai}</small>", esc(&text))
}

fn reason_text(e: &Event) -> &'static str {
    match e.reason {
        "liste" => tx("Liste"),
        "regel-deny" => tx("Regel: blocken"),
        "regel-allow" => tx("Regel: erlauben"),
        _ => "–",
    }
}

fn entry_href(e: &Event) -> String {
    format!(
        "/log/entry?ts={}&q={}&t={}&d={}",
        e.ts,
        enc(&e.qname),
        enc(&e.qtype),
        enc(e.device.as_deref().unwrap_or(""))
    )
}

fn src_text(s: &str) -> &'static str {
    match s {
        "filter" => tx("Filter (nicht weitergefragt)"),
        "antwortprüfung" => tx("Antwortprüfung (Antwort verworfen)"),
        "cache" => tx("Cache"),
        "cache-veraltet" => tx("Cache (veraltet geliefert)"),
        "upstream" => "Upstream",
        "upstream-fehler" => tx("Upstream (Fehler)"),
        _ => "–",
    }
}

/// Profil des Geräts (für Regeln, die aus dem Log heraus angelegt werden: sie gelten für das Profil des Geräts).
fn device_profile(st: &crate::state::State, dev: Option<&str>) -> String {
    dev.and_then(|d| st.devices.iter().find(|x| x.name == d))
        .filter(|d| st.profiles.iter().any(|p| p.id == d.profile))
        .map_or_else(|| crate::state::STANDARD.to_string(), |d| d.profile.clone())
}

/// Darf der Anfragende diesen Log-Eintrag sehen?
fn visible_event(st: &crate::state::State, who: Option<&str>, e: &Event) -> bool {
    match (who, e.device.as_deref()) {
        (Some(_), None) => false,
        (Some(_), Some(d)) => st.devices.iter().any(|x| x.name == d),
        (None, None) => true,
        (None, Some(d)) => st.admin_sees_device(d),
    }
}

/// Was der Anfragende im Log durchsuchen darf (entspricht `visible_event`).
fn log_scope(st: &crate::state::State, who: Option<&str>) -> crate::logdb::Scope {
    use crate::logdb::Scope;
    if who.is_some() {
        Scope::Devices(st.devices.iter().map(|d| d.name.clone()).collect())
    } else {
        Scope::All {
            hidden: st
                .devices
                .iter()
                .filter(|d| !st.admin_sees_device(&d.name))
                .map(|d| d.name.clone())
                .collect(),
        }
    }
}

fn entry_page(app: &App, q: &HashMap<String, String>) -> Resp {
    let get = |k: &str| q.get(k).map(String::as_str).unwrap_or("");
    let ts: u64 = get("ts").parse().unwrap_or(0);
    let dev = get("d");
    let (who, vst) = (who(), view_state(app));
    let found = app
        .log
        .search(&crate::logdb::Query {
            scope: log_scope(&vst, who.as_deref()),
            text: get("q").to_string(),
            since: ts,
            limit: 5000,
            ..Default::default()
        })
        .unwrap_or_default()
        .into_iter()
        .map(|(_, e)| e)
        .find(|e| {
            e.ts == ts
                && e.qname == get("q")
                && e.qtype == get("t")
                && e.device.as_deref().unwrap_or("") == dev
        });
    let Some(e) = found else {
        let body = txh(
            "<div class=\"row\"><h1>Anfrage</h1></div><p class=\"notice\">Diese Anfrage ist nicht mehr im Log.</p><p><a class=\"btn\" href=\"/log\">[ Zurück zum Log ]</a></p>",
        );
        return page("log", tx("Anfrage"), &body, true);
    };
    let dash = |s: &str| {
        if s.is_empty() {
            "–".to_string()
        } else {
            esc(s)
        }
    };
    let d = &e.detail;
    let row = |k: &str, v: String| format!("<tr><td>{k}</td><td>{v}</td></tr>");
    let mut t = String::new();
    t.push_str(&row("Domain", format!("<code>{}</code>", esc(&e.qname))));
    if let Some(i) = app.svc.lookup(&e.qname) {
        for (k, v) in [
            (tx("Dienst"), &i.service),
            (tx("Firma"), &i.company),
            (tx("Zweck"), &i.purpose),
        ] {
            if !v.is_empty() {
                t.push_str(&row(k, esc(v)));
            }
        }
        t.push_str(&row(
            tx("Einordnung durch"),
            match i.src {
                crate::services::Src::Own => tx("eigene Beschriftung"),
                crate::services::Src::AdGuard => tx("AdGuard companiesdb"),
                crate::services::Src::Ai => tx("KI-Vermutung, nicht geprüft"),
            }
            .to_string(),
        ));
    }
    t.push_str(&row(tx("Typ"), esc(&e.qtype)));
    t.push_str(&row(
        tx("Gerät"),
        dash(
            &e.device
                .as_deref()
                .map(|n| app.store.snapshot().device_label(n))
                .unwrap_or_default(),
        ),
    ));
    t.push_str(&row(
        tx("Zeit"),
        txf(
            "{0} (Uhrzeit in {1})",
            &[&time_string(e.ts), &esc(&crate::tz::name())],
        ),
    ));
    t.push_str(&row(tx("Ergebnis"), tag(e.blocked).clone()));
    t.push_str(&row(tx("Grund"), esc(&why_text(&e))));
    t.push_str(&row(tx("Protokoll"), dash(d.proto)));
    t.push_str(&row(tx("Quelle"), src_text(d.src).to_string()));
    if d.ms > 0 {
        t.push_str(&row(tx("Upstream-Zeit"), format!("{} ms", d.ms)));
    }
    if !d.rcode.is_empty() {
        t.push_str(&row(
            tx("Antwort"),
            format!("{} {}", esc(d.rcode), dash(&d.answer)),
        ));
        t.push_str(&row("TTL", format!("{} s", d.ttl)));
    }
    if !d.place.is_empty() {
        t.push_str(&row(tx("Zielstandort"), esc(&d.place)));
    }
    let mut body = format!(
        "<div class=\"row\"><h1>{t1}</h1><a href=\"/log\">{t2}</a></div><table>{t}</table>",
        t1 = tx("Anfrage"),
        t2 = tx("Zurück zum Log")
    );
    let (label, kind) = if e.blocked {
        (tx("Erlauben"), "allow")
    } else {
        (tx("Blocken"), "deny")
    };
    let labels: Vec<&str> = e.qname.split('.').collect();
    let mut targets = vec![e.qname.clone()];
    if labels.len() > 2 {
        targets.push(labels[1..].join("."));
    }
    body.push_str(&txh(
        "<h2>Regel anlegen</h2><p class=\"mute\">Eine Regel gilt auch für alle Subdomains.</p>",
    ));
    let pf = device_profile(&app.store.snapshot(), e.device.as_deref());
    for dom in targets {
        body.push_str(&format!(
            "<form method=\"post\" action=\"/rules/add\" class=\"fields\"><input type=\"hidden\" name=\"domain\" value=\"{0}\"><input type=\"hidden\" name=\"p\" value=\"{pf}\"><input type=\"hidden\" name=\"kind\" value=\"{kind}\"><input type=\"hidden\" name=\"back\" value=\"/log\"><button class=\"btn\">[ {label}: {0} ]</button></form>",
            esc(&dom),
            pf = esc(&pf)
        ));
    }
    body.push_str(&txh(
        "<p class=\"mute\">Nicht erfasst: welche Liste genau geblockt hat.</p>",
    ));
    page("log", tx("Anfrage"), &body, true)
}

fn log_page(app: &App, q: &HashMap<String, String>) -> Resp {
    let profs = app.store.snapshot();
    let aktion = q.get("aktion").map(String::as_str).unwrap_or("alle");
    let geraet = q.get("geraet").map(String::as_str).unwrap_or("");
    let suche = q
        .get("q")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let (who, vst) = (who(), view_state(app));
    let all: Vec<Event> = app
        .log
        .recent(usize::MAX)
        .into_iter()
        .filter(|e| visible_event(&vst, who.as_deref(), e))
        .collect();
    let mut devices: Vec<String> = vst.devices.iter().map(|d| d.name.clone()).collect();
    devices.extend(all.iter().filter_map(|e| e.device.clone()));
    devices.sort();
    devices.dedup();
    let vor: i64 = q.get("vor").and_then(|v| v.parse().ok()).unwrap_or(0);
    let filtered = aktion != "alle" || !geraet.is_empty() || !suche.is_empty() || vor > 0;
    // Ohne Filter zeigt die Seite den RAM-Ring (live, schnell). Mit Filter oder Seitenwechsel wird das ganze
    // gespeicherte Log durchsucht (Datenbank), gleich begrenzt auf das, was der Anfragende sehen darf.
    let mut next: Option<i64> = None;
    let rows: Vec<Event> = if filtered {
        let found = app
            .log
            .search(&crate::logdb::Query {
                scope: log_scope(&vst, who.as_deref()),
                text: suche.clone(),
                device: geraet.to_string(),
                device_like: if suche.is_empty() {
                    vec![]
                } else {
                    vst.devices
                        .iter()
                        .filter(|d| vst.device_label(&d.name).to_lowercase().contains(&suche))
                        .map(|d| d.name.clone())
                        .collect()
                },
                blocked: match aktion {
                    "geblockt" => Some(true),
                    "erlaubt" => Some(false),
                    _ => None,
                },
                before: vor,
                limit: 200,
                ..Default::default()
            })
            .unwrap_or_default();
        if found.len() == 200 {
            next = found.last().map(|r| r.0);
        }
        found.into_iter().map(|r| r.1).collect()
    } else {
        if all.len() > 200 {
            next = Some(i64::MAX);
        }
        all.iter().take(200).cloned().collect()
    };
    let mut c = app.stats.summary(now_secs(), 1);
    if who.is_some() {
        // Zähler nur aus den eigenen Einträgen im Log, nicht aus der Statistik des ganzen Servers.
        c.total = all.len() as u64;
        c.blocked = all.iter().filter(|e| e.blocked).count() as u64;
    }
    let pct = if c.total > 0 {
        c.blocked as f64 * 100.0 / c.total as f64
    } else {
        0.0
    };
    let sel = |v: &str, cur: &str| if v == cur { " selected" } else { "" };
    let dev_opts: String = devices
        .iter()
        .map(|d| {
            format!(
                "<option value=\"{0}\"{1}>{2}</option>",
                esc(d),
                sel(d, geraet),
                esc(&profs.device_label(d))
            )
        })
        .collect();
    let mut body = format!(
        "<div class=\"row\"><h1>Log</h1><button type=\"button\" class=\"live\" id=\"livebtn\" aria-pressed=\"false\" hidden>{t1}</button></div>\
<form method=\"get\" action=\"/log\" class=\"logfilter\" id=\"logfilter\"><select name=\"aktion\" aria-label=\"{t2}\"><option value=\"alle\"{a1}>{t3}</option><option value=\"geblockt\"{a2}>{t4}</option><option value=\"erlaubt\"{a3}>{t5}</option></select>\
<select name=\"geraet\" aria-label=\"{t6}\"><option value=\"\">{t7}</option>{dev_opts}</select>\
<input name=\"q\" value=\"{qv}\" placeholder=\"{t8}\" aria-label=\"{t9}\" autocomplete=\"off\"><button class=\"btn small jsoff\">{t10}</button></form>",
        a1 = sel("alle", aktion),
        a2 = sel("geblockt", aktion),
        a3 = sel("erlaubt", aktion),
        qv = esc(&suche),
        t1 = tx("○ live"),
        t2 = tx("Aktion"),
        t3 = tx("Alle"),
        t4 = tx("Geblockt"),
        t5 = tx("Erlaubt"),
        t6 = tx("Gerät"),
        t7 = tx("Alle Geräte"),
        t8 = tx("Domain oder Gerät"),
        t9 = tx("Suche"),
        t10 = tx("[ Filtern ]")
    );
    let mut inner = format!(
        "<p class=\"mute logcount\">{} {t1} {} {t2}{} %)</p>",
        crate::views::num(c.total),
        crate::views::num(c.blocked),
        crate::i18n::dec(format!("{pct:.1}")),
        t1 = tx("heute ·"),
        t2 = tx("geblockt (")
    );
    if rows.is_empty() {
        let filtered = aktion != "alle" || !geraet.is_empty() || !suche.is_empty();
        if filtered {
            inner.push_str(
                &txh("<p class=\"notice\">Keine Treffer für diesen Filter.</p><p><a class=\"btn small\" href=\"/log\">[ Filter lockern ]</a></p>"),
            );
        } else if profs.devices.is_empty() && who.is_none() {
            inner.push_str(
                &txh("<p class=\"notice\">Noch kein Gerät. Ohne Gerät kommen keine Anfragen an.</p><p><a class=\"btn\" href=\"/setup#neu\">[ Erstes Gerät anlegen ]</a></p>"),
            );
        } else {
            let mut list = String::new();
            if who.is_none() {
                list.push_str("<ul class=\"plain\">");
                for d in &profs.devices {
                    list.push_str(&format!(
                        "<li>{} · <a href=\"/setup\">{t1}</a></li>",
                        esc(&profs.device_label(&d.name)),
                        t1 = tx("Einrichtung")
                    ));
                }
                list.push_str("</ul>");
            }
            inner.push_str(&format!(
                "<p class=\"notice\">{t1}</p>{list}<p><a class=\"btn\" href=\"/setup\">{t2}</a></p>", t1 = tx("Noch keine Anfragen. Ein Gerät muss auf Ostrich umgestellt sein."), t2 = tx("[ Gerät einrichten ]")
            ));
        }
    } else {
        inner.push_str(&txh("<ul class=\"loglist\"><li class=\"lg head\" aria-hidden=\"true\"><span class=\"t\">Zeit</span><span class=\"d\">Domain</span><span class=\"dev\">Gerät</span><span class=\"st\">Status</span><span class=\"act\"></span></li>"));
        // Verdichten: Gleiche Anfragen (Domain, Gerät, Aktion, Grund) innerhalb von 2 Minuten werden eine Zeile
        // mit Zähler. A, AAAA und HTTPS derselben Seite sind so nicht mehr drei Zeilen. Die Reihenfolge bleibt.
        let mut groups: Vec<(&Event, u32, Vec<&str>)> = vec![];
        // Gemerkt wird je Domain und Gerät die letzte Gruppe: Wechselt dazwischen die Aktion (erlaubt, geblockt),
        // beginnt eine neue Zeile.
        let mut at: HashMap<(&str, Option<&str>), usize> = HashMap::new();
        for e in &rows {
            let key = (e.qname.as_str(), e.device.as_deref());
            match at.get(&key) {
                Some(&i)
                    if groups[i].0.blocked == e.blocked
                        && groups[i].0.reason == e.reason
                        && groups[i].0.ts.saturating_sub(e.ts) <= 120 =>
                {
                    groups[i].1 += 1;
                    if !groups[i].2.contains(&e.qtype.as_str()) {
                        groups[i].2.push(e.qtype.as_str());
                    }
                }
                _ => {
                    at.insert(key, groups.len());
                    groups.push((e, 1, vec![e.qtype.as_str()]));
                }
            }
        }
        for (e, n, types) in groups {
            let d = esc(&e.qname);
            let href = esc(&entry_href(e));
            let (label, kind) = if e.blocked {
                (tx("Erlauben"), "allow")
            } else {
                (tx("Blocken"), "deny")
            };
            // Erlaubt = neutral, ohne Text (außer bei einer Regel). Geblockt = markiert, mit Grund.
            let status = if e.blocked {
                let why = esc(&why_text(e));
                format!(
                    "<span class=\"blk\">{t1}</span>{}",
                    if why == "–" {
                        String::new()
                    } else {
                        format!(" <span class=\"why\">{why}</span>")
                    },
                    t1 = tx("GEBLOCKT")
                )
            } else if e.reason == "regel-allow" {
                txh("<span class=\"why\">Regel: erlauben</span>").clone()
            } else {
                String::new()
            };
            let svc = service_line(app, &e.qname);
            inner.push_str(&format!(
                "<li class=\"lg{}\"><span class=\"t\">{}</span><span class=\"d\"><a href=\"{href}\">{d}</a> <small>{}{}</small>{svc}</span><span class=\"dev\">{}</span><span class=\"st\">{status}</span><form class=\"act\" method=\"post\" action=\"/rules/add\"><input type=\"hidden\" name=\"domain\" value=\"{d}\"><input type=\"hidden\" name=\"p\" value=\"{pf}\"><input type=\"hidden\" name=\"kind\" value=\"{kind}\"><input type=\"hidden\" name=\"back\" value=\"/log\"><button class=\"mini\">{label}</button></form></li>",
                if e.blocked { " blocked" } else { "" },
                time_string(e.ts),
                esc(&types.join(", ")),
                if n > 1 {
                    format!(" · ×{n}")
                } else {
                    String::new()
                },
                esc(&e.device.as_deref().map_or_else(|| "–".to_string(), |d| profs.device_label(d))),
                pf = esc(&device_profile(&profs, e.device.as_deref())),
            ));
        }
        inner.push_str("</ul>");
        if let Some(n) = next {
            inner.push_str(&format!(
                "<p><a class=\"btn\" href=\"/log?aktion={}&amp;geraet={}&amp;q={}&amp;vor={n}\">{t1}</a></p>",
                esc(aktion),
                esc(geraet),
                esc(&suche), t1 = tx("[ Ältere Anfragen ]")
            ));
        }
    }
    if q.get("frag").map(String::as_str) == Some("1") {
        return resp(StatusCode::OK, "text/html; charset=utf-8", inner);
    }
    body.push_str(&format!("<div id=\"logbox\">{inner}</div>"));
    body.push_str("<script src=\"/static/log.js\" defer></script>");
    page("log", "Log", &body, true)
}

fn rules_page(app: &App, pid: &str, fehler: Option<&str>) -> Resp {
    let st = app.store.snapshot();
    let p = st.profile(pid);
    let mut body = txh(
        "<div class=\"row\"><h1>Regeln</h1></div><p class=\"mute\">Erlauben gewinnt vor Blocken, Blocken vor den Listen. Gilt auch für Subdomains.</p>",
    );
    if fehler == Some("voll") {
        body.push_str(&txh(
            "<p class=\"notice\">Zu viele Regeln in diesem Profil. Erst einige entfernen.</p>",
        ));
    } else if fehler.is_some() {
        body.push_str(&txh(
            "<p class=\"notice\">Das ist keine gültige Domain (Beispiel: ads.example.com).</p>",
        ));
    }
    body.push_str(&format!(
        "<form method=\"post\" action=\"/rules/add\" class=\"fields\"><label>Domain<input name=\"domain\" required placeholder=\"{t1}\"></label><fieldset class=\"art\"><legend>{t2}</legend>{}</fieldset><input type=\"hidden\" name=\"back\" value=\"/rules\"><button class=\"btn\">{t3}</button></form>",
        crate::views::radios("kind", "allow", &[("allow", tx("Erlauben")), ("deny", tx("Blocken"))]), t1 = tx("ads.example.com"), t2 = tx("Art"), t3 = tx("[ Hinzufügen ]")
    ));
    if p.rules.is_empty() {
        body.push_str(&txh("<p class=\"notice\">Noch keine Regeln. Trage oben eine Domain ein, um sie zu erlauben oder zu blocken.</p>"));
    } else {
        body.push_str(&txh("<table><tr><th>Domain</th><th>Art</th><th></th></tr>"));
        for r in &p.rules {
            let p = esc(&r.pattern);
            body.push_str(&format!(
                "<tr><td class=\"dom\">{p}</td><td>{}</td><td><form method=\"post\" action=\"/rules/del\"><input type=\"hidden\" name=\"pattern\" value=\"{p}\"><button class=\"btn small\">{t1}</button></form></td></tr>",
                if r.kind == RuleKind::Allow { tx("Erlauben") } else { tx("Blocken") }, t1 = tx("Löschen")
            ));
        }
        body.push_str("</table>");
    }
    let body = crate::profui::wrap(&view_state(app), pid, "/rules", &body);
    page("rules", tx("Regeln"), &body, true)
}

/// "HH:MM" in Minuten ab Mitternacht.
fn parse_hm(s: &str) -> Option<u16> {
    let (h, m) = s.split_once(':')?;
    let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

fn hm(min: u16) -> String {
    format!("{:02}:{:02}", min / 60, min % 60)
}

fn days_text(mask: u8) -> String {
    const N: [&str; 7] = [
        txk("Mo"),
        txk("Di"),
        txk("Mi"),
        txk("Do"),
        txk("Fr"),
        txk("Sa"),
        txk("So"),
    ];
    match mask {
        0b1111111 => tx("täglich").into(),
        0b0011111 => tx("Mo–Fr").into(),
        0b1100000 => tx("Sa, So").into(),
        _ => (0..7)
            .filter(|d| mask & (1 << d) != 0)
            .map(|d| tx(N[d]))
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// Auswahl „immer / gesperrt nur zu / gesperrt außer zu“ für eine Kategorie oder einen Dienst.
fn timing_select(st: &crate::state::State, p: &crate::state::Profile, id: &str) -> String {
    if st.schedules.is_empty() {
        return String::new();
    }
    let cur = p.timings.iter().find(|t| t.id == id);
    let sel = |v: &str| {
        let on = match (cur, v.split_once(':')) {
            (None, None) => true,
            (Some(t), Some((m, sid))) => t.schedule == sid && (m == "out") == t.invert,
            _ => false,
        };
        if on { " selected" } else { "" }
    };
    let mut o = format!(
        "<form method=\"post\" action=\"/lists/timing\" class=\"tm\"><input type=\"hidden\" name=\"id\" value=\"{id}\"><select name=\"value\" data-auto aria-label=\"{t1}\"><option value=\"\"{}>{t2}</option>",
        sel(""),
        t1 = tx("Zeitplan"),
        t2 = tx("immer gesperrt")
    );
    for s in &st.schedules {
        let (a, b) = (format!("in:{}", s.id), format!("out:{}", s.id));
        o.push_str(&format!(
            "<option value=\"{a}\"{}>{t1} {}</option><option value=\"{b}\"{}>{t2} {}</option>",
            sel(&a),
            esc(&s.name),
            sel(&b),
            esc(&s.name),
            t1 = tx("nur"),
            t2 = tx("außer")
        ));
    }
    o.push_str("</select><button class=\"mini\">OK</button></form>");
    o
}

fn timing_note(st: &crate::state::State, p: &crate::state::Profile, id: &str) -> String {
    let Some(t) = p.timings.iter().find(|t| t.id == id) else {
        return String::new();
    };
    match st.schedules.iter().find(|s| s.id == t.schedule) {
        Some(s) => format!(
            "<span class=\"cstat\">{} {} {}–{}</span>",
            if t.invert {
                tx("gesperrt außer")
            } else {
                tx("gesperrt nur")
            },
            days_text(s.days),
            hm(s.from),
            hm(s.to)
        ),
        None => txh("<span class=\"cstat err\">Zeitplan fehlt, gesperrt</span>"),
    }
}

/// Kategorien als Schalter: Name, Beschreibung, Zustand und Anzahl der Einträge.
fn categories_html(
    st: &crate::state::State,
    p: &crate::state::Profile,
    status: &[crate::app::ListStatus],
    group: crate::catalog::Group,
    head: &str,
    back: &str,
) -> String {
    let mut o = format!("{head}<ul class=\"cats\">");
    for c in crate::catalog::categories(group) {
        let on = p.categories.iter().any(|e| e == c.id);
        let s = status
            .iter()
            .find(|s| s.name == crate::catalog::list_name(c));
        let info = match (on, s) {
            (false, _) => String::new(),
            (true, Some(s)) if s.entries == 0 && s.error.is_some() => format!(
                "<span class=\"cstat err\">{t1} {}</span>",
                esc(s.error.as_deref().unwrap_or("")),
                t1 = tx("Fehler:")
            ),
            (true, Some(s)) => format!(
                "<span class=\"cstat\"{}>{} {t1} {} MB RAM{}</span>",
                s.error
                    .as_deref()
                    .map(|e| format!(" title=\"{}\"", esc(e)))
                    .unwrap_or_default(),
                crate::views::num(s.entries as u64),
                {
                    let mb = s.entries as f64 * 8.0 / 1_048_576.0;
                    if mb < 0.05 {
                        tx("unter 0,1").to_string()
                    } else {
                        crate::i18n::dec(format!("{mb:.1}"))
                    }
                },
                if s.error.is_some() {
                    tx(" · alte Kopie")
                } else {
                    ""
                },
                t1 = tx("Einträge ·")
            ),
            (true, None) => txh("<span class=\"cstat\">wird geladen</span>").clone(),
        };
        let timing = if on && group == crate::catalog::Group::Inhalt {
            timing_select(st, p, c.id)
        } else {
            String::new()
        };
        o.push_str(&format!(
            "<li class=\"cat{}\"><div class=\"ct\"><b>{}</b><span class=\"mute\">{}</span>{}{timing}</div>{info}<form method=\"post\" action=\"/lists/category\"><input type=\"hidden\" name=\"back\" value=\"{back}\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"tgl\" aria-pressed=\"{on}\">{}</button></form></li>",
            if on { " on" } else { "" },
            esc(tx(c.name)),
            esc(tx(c.desc)),
            if on && group == crate::catalog::Group::Inhalt { timing_note(st, p, c.id) } else { String::new() },
            c.id,
            if on { tx("[ AN ]") } else { tx("[ AUS ]") }
        ));
    }
    o.push_str("</ul>");
    o
}

/// Dienste sperren: ein Schalter je Dienst, mit optionalem Zeitplan.
fn services_html(st: &crate::state::State, p: &crate::state::Profile) -> String {
    let mut o = txh(
        "<h2>Dienste sperren</h2><p class=\"mute\">Sperrt die bekannten Adressen eines Dienstes samt Unteradressen. Die Listen pflege ich von Hand, sie sind nicht vollständig. Apps mit eigenen Servern oder fest eingebauten Adressen kann DNS nicht aufhalten.</p>",
    );
    let mut group = "";
    for sv in crate::catalog::SERVICES
        .iter()
        .filter(|s| s.group != "Sicherheit")
    {
        if sv.group != group {
            if !group.is_empty() {
                o.push_str("</ul></details>");
            }
            group = sv.group;
            let any_on = crate::catalog::SERVICES
                .iter()
                .any(|x| x.group == group && p.services.iter().any(|e| e == x.id));
            o.push_str(&format!(
                "<details class=\"grp\"{}><summary>{}</summary><ul class=\"cats\">",
                if any_on { " open" } else { "" },
                esc(tx(group))
            ));
        }
        let on = p.services.iter().any(|e| e == sv.id);
        let timing = if on {
            timing_select(st, p, sv.id)
        } else {
            String::new()
        };
        o.push_str(&format!(
            "<li class=\"cat{}\"><div class=\"ct\"><b>{}</b>{}{timing}</div><form method=\"post\" action=\"/lists/service\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"tgl\" aria-pressed=\"{on}\">{}</button></form></li>",
            if on { " on" } else { "" },
            esc(tx(sv.name)),
            if on { timing_note(st, p, sv.id) } else { String::new() },
            sv.id,
            if on { tx("[ GESPERRT ]") } else { tx("[ FREI ]") }
        ));
    }
    o.push_str("</ul></details>");
    o
}

/// Seite „Sicherheit“: Schutz vor Schadseiten und Missbrauch, alles über gepflegte Listen und eingebaute Mengen.
fn security_page(app: &App, pid: &str) -> Resp {
    let st = app.store.snapshot();
    let p = st.profile(pid);
    let status = app.list_status.lock().unwrap().clone();
    let total = app.profiles.load().get(pid).filter.entries();
    let rb = p.rebinding.unwrap_or(app.cfg.rebinding_protection);
    let mut body = format!(
        "<div class=\"row\"><h1>{t1}</h1><span class=\"meta\">{} {t2}</span></div><p class=\"mute\">{t3}</p>",
        crate::views::num(total as u64),
        t1 = tx("Sicherheit"),
        t2 = tx("Domains aktiv"),
        t3 = tx(
            "Schutz vor Schadseiten und Missbrauch. Jeder Schalter ist eine gepflegte Liste oder eine kleine eingebaute Menge. Allow-Regeln gewinnen immer, und jede Liste kann Treffer falsch machen: Wenn etwas nicht geht, schau im Log nach."
        )
    );
    body.push_str(&format!(
        "<h2>{t1}</h2><ul class=\"cats\"><li class=\"cat{}\"><div class=\"ct\"><b>{t2}</b><span class=\"mute\">{t3}</span></div><form method=\"post\" action=\"/security/rebinding\"><button class=\"tgl\" aria-pressed=\"{rb}\">{}</button></form></li></ul>",
        if rb { " on" } else { "" },
        if rb { tx("[ AN ]") } else { tx("[ AUS ]") }, t1 = tx("Rebinding-Schutz"), t2 = tx("Lokale Netzwerkadressen schützen"), t3 = tx("Verwirft Antworten, in denen ein öffentlicher Name auf eine Adresse im eigenen Netz zeigt (192.168.x.x, 10.x.x.x, 127.x.x.x). So kann eine fremde Webseite nicht an deinen Router oder dein NAS kommen. Namen der lokalen Zonen (lan, local, home.arpa) bleiben erlaubt.")
    ));
    for (title, name, action, text, on) in [
        (
            tx("Tracker-Tarnung (CNAME)"),
            tx("Tarnnamen entlarven"),
            "/security/cname",
            tx(
                "Manche Tracker verstecken sich hinter einem harmlos aussehenden Namen der Webseite selbst (zum Beispiel stats.shop.de zeigt heimlich auf einen Werbedienst). Ostrich folgt der Namenskette und blockt, wenn am Ende ein Eintrag aus deinen Listen steht. Im Log steht dann „cname-tarnung“.",
            ),
            p.cname_guard.unwrap_or(true),
        ),
        (
            tx("Gefälschte Domains (IDN)"),
            tx("Verwechselbare Schriftzeichen blocken"),
            "/security/idn",
            tx(
                "Betrüger registrieren Namen mit fremden Buchstaben, die wie lateinische aussehen (ein kyrillisches „а“ in apple.com). Ostrich blockt Namen, die Schriften mischen, nur aus Verwechslungs-Zeichen bestehen oder unsichtbare Zeichen enthalten. Normale Umlaut-Namen (bücher.de) und Namen rein in einer Schrift (пример.рф) bleiben frei. Im Log steht „idn-homograph“.",
            ),
            p.idn_guard.unwrap_or(true),
        ),
    ] {
        body.push_str(&format!(
            "<h2>{title}</h2><ul class=\"cats\"><li class=\"cat{}\"><div class=\"ct\"><b>{name}</b><span class=\"mute\">{text}</span></div><form method=\"post\" action=\"{action}\"><button class=\"tgl\" aria-pressed=\"{on}\">{}</button></form></li></ul>",
            if on { " on" } else { "" },
            if on { tx("[ AN ]") } else { tx("[ AUS ]") }
        ));
    }
    body.push_str(&geo_html(app, &st, pid));
    body.push_str(&categories_html(
        &st,
        p,
        &status,
        crate::catalog::Group::Sicherheit,
        &txh("<h2>Listen</h2><p class=\"mute\">Der Speicherbedarf steht nach dem Einschalten dabei (8 Byte je Eintrag).</p>"),
        "/security",
    ));
    body.push_str(&txh("<h2>Dienste</h2><p class=\"mute\">Adressen, über die sich Filter und Netzgrenzen umgehen lassen. Von Hand gepflegt, nicht vollständig.</p><ul class=\"cats\">"));
    for sv in crate::catalog::SERVICES
        .iter()
        .filter(|s| s.group == "Sicherheit")
    {
        let on = p.services.iter().any(|e| e == sv.id);
        body.push_str(&format!(
            "<li class=\"cat{}\"><div class=\"ct\"><b>{}</b><span class=\"mute\">{}</span></div><form method=\"post\" action=\"/lists/service\"><input type=\"hidden\" name=\"back\" value=\"/security\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"tgl\" aria-pressed=\"{on}\">{}</button></form></li>",
            if on { " on" } else { "" },
            esc(tx(sv.name)),
            esc(match sv.id {
                "tunnel" => tx("Dienste, die einen Rechner im Heimnetz oder Firmennetz nach außen öffnen. Auch für Entwickler nützlich, darum aus."),
                _ => tx("Öffentliche Zugänge zu IPFS. Dort liegen auch Phishing-Seiten, die sich schwer löschen lassen."),
            }),
            sv.id,
            if on { tx("[ GESPERRT ]") } else { tx("[ FREI ]") }
        ));
    }
    body.push_str("</ul>");
    let body = crate::profui::wrap(&view_state(app), pid, "/security", &body);
    page("security", tx("Sicherheit"), &body, true)
}

/// Sichere Suche: ein Schalter je Suchmaschine, YouTube dreistufig.
fn safesearch_html(p: &crate::state::Profile) -> String {
    let ss = p.safesearch;
    let mut o = txh(
        "<h2>Sichere Suche</h2><p class=\"mute\">Erzwingt die gefilterte Suche bei der Suchmaschine, für alle Geräte. Ostrich schreibt dazu die Adresse der Suche auf deren Filteradresse um. Browser mit eigenem DNS-über-HTTPS umgehen das.</p><ul class=\"cats\">",
    );
    for (id, name, on) in [
        ("google", "Google", ss.google),
        ("bing", "Bing", ss.bing),
        ("duckduckgo", "DuckDuckGo", ss.duckduckgo),
    ] {
        o.push_str(&format!(
            "<li class=\"cat{}\"><div class=\"ct\"><b>{name}</b></div><form method=\"post\" action=\"/safesearch\"><input type=\"hidden\" name=\"id\" value=\"{id}\"><button class=\"tgl\" aria-pressed=\"{on}\">{}</button></form></li>",
            if on { " on" } else { "" },
            if on { tx("[ AN ]") } else { tx("[ AUS ]") }
        ));
    }
    let opt = |v: u8, t: &str| {
        format!(
            "<option value=\"{v}\"{}>{t}</option>",
            if ss.youtube == v { " selected" } else { "" }
        )
    };
    o.push_str(&format!(
        "<li class=\"cat{}\"><div class=\"ct\"><b>{t1}</b><span class=\"mute\">{t2}</span><form method=\"post\" action=\"/safesearch\" class=\"tm\"><input type=\"hidden\" name=\"id\" value=\"youtube\"><select name=\"value\" data-auto aria-label=\"{t3}\">{}{}{}</select><button class=\"mini\">OK</button></form></div></li></ul>",
        if ss.youtube > 0 { " on" } else { "" },
        opt(0, "aus"),
        opt(1, tx("moderat")),
        opt(2, tx("streng")), t1 = tx("YouTube"), t2 = tx("Eingeschränkter Modus. Moderat blendet viel Unpassendes aus, streng noch mehr."), t3 = tx("YouTube")
    ));
    o
}

/// Ländersperre je Profil: nach Endung (greift sofort) und nach Serverstandort (braucht die Standort-Datenbank).
fn geo_html(app: &App, st: &crate::state::State, pid: &str) -> String {
    let g = st.geo_blocks.iter().find(|g| g.profile == pid);
    let tlds = g.map(|g| g.tlds.join(", ")).unwrap_or_default();
    let cc = g.map(|g| g.countries.join(", ")).unwrap_or_default();
    let mut o = txh(
        "<h2>Länder sperren</h2><p class=\"mute\">Standardmäßig aus. Allow-Regeln gewinnen, im Log steht „Land: RU“.</p>",
    );
    let risky = |v: &str| {
        v.split(',')
            .any(|c| matches!(c.trim(), "US" | "IE" | "us" | "ie"))
    };
    if risky(&cc) || risky(&tlds) {
        o.push_str(&txh(
            "<p class=\"notice\">USA und Irland zu sperren bricht viele Dienste.</p>",
        ));
    }
    if !cc.is_empty() && !(app.geo.enabled() && app.geo.loaded()) {
        o.push_str(&txh("<p class=\"notice\">Serverstandort wirkt nur mit Karte an (rund 130 MB Datenbank).</p>"));
    }
    o.push_str(&format!(
        "<form method=\"post\" action=\"/security/geo\" class=\"tm geo\"><label>{t1}<input name=\"tlds\" value=\"{}\" placeholder=\"ru, cn\" autocomplete=\"off\"></label><label>{t2}<input name=\"countries\" value=\"{}\" placeholder=\"RU, CN\" autocomplete=\"off\"></label><button class=\"mini\">{t3}</button></form>",
        esc(&tlds),
        esc(&cc),
        t1 = tx("Endungen (sofort)"),
        t2 = tx("Serverstandort (Ländercodes)"),
        t3 = tx("[ Speichern ]"),
    ));
    o
}

/// Zeitpläne anlegen und löschen.
fn schedules_html(st: &crate::state::State, bad: bool) -> String {
    // Zeitpläne gelten für alle Nutzer des Servers: Nur der Admin legt sie an oder löscht sie.
    let admin = who().is_none();
    let mut o = txh(
        "<h2>Zeitpläne</h2><p class=\"mute\">Ein Zeitplan ist ein Fenster aus Tagen und Uhrzeiten (in der Zeitzone des Servers). Bei einer Kategorie oder einem Dienst wählst du dann „gesperrt nur zu“ oder „gesperrt außer zu“ diesem Fenster. Beispiel: Soziale Netzwerke gesperrt außer 18:00–20:00.</p>",
    );
    if bad {
        o.push_str(&txh("<p class=\"notice\">Zeitplan nicht angelegt: Name, mindestens ein Tag und zwei verschiedene Uhrzeiten nötig.</p>"));
    }
    if !st.schedules.is_empty() {
        o.push_str(&txh(
            "<table><tr><th>Name</th><th>Tage</th><th>Zeit</th><th></th></tr>",
        ));
        for sc in &st.schedules {
            o.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}–{}</td><td>{}</td></tr>",
                esc(&sc.name),
                days_text(sc.days),
                hm(sc.from),
                hm(sc.to),
                if admin {
                    format!("<form method=\"post\" action=\"/schedules/del\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"btn small\">{t1}</button></form>", sc.id, t1 = tx("Löschen"))
                } else {
                    String::new()
                }
            ));
        }
        o.push_str("</table>");
    }
    if !admin {
        return o;
    }
    o.push_str(&txh("<form method=\"post\" action=\"/schedules/add\" class=\"fields sched\"><label>Name<input name=\"name\" required maxlength=\"30\" placeholder=\"Abends\"></label><label>Von<input type=\"time\" name=\"from\" required value=\"18:00\"></label><label>Bis<input type=\"time\" name=\"to\" required value=\"20:00\"></label><fieldset class=\"days\"><legend>Tage</legend>"));
    for (i, n) in ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]
        .iter()
        .enumerate()
    {
        o.push_str(&format!("<label class=\"dy\"><input type=\"checkbox\" name=\"d{i}\" value=\"1\" checked>{n}</label>"));
    }
    o.push_str(&txh(
        "</fieldset><button class=\"btn\">[ Anlegen ]</button></form>",
    ));
    o
}

/// Packt einen Abschnitt, der mit `<h2>…</h2>` beginnt, in ein einklappbares Element (Titel = Kopfzeile).
/// Ohne führende Überschrift bleibt der Abschnitt unverändert.
pub(crate) fn fold(id: &str, open: bool, html: &str) -> String {
    let Some(rest) = html.strip_prefix("<h2>") else {
        return html.to_string();
    };
    let Some((title, rest)) = rest.split_once("</h2>") else {
        return html.to_string();
    };
    format!(
        "<details class=\"fold\" id=\"f-{id}\"{}><summary><h2>{title}</h2></summary>{rest}</details>",
        if open { " open" } else { "" }
    )
}

fn lists_page(app: &App, pid: &str, bad_time: bool, fehler: Option<&str>) -> Resp {
    let st = app.store.snapshot();
    let p = st.profile(pid);
    let status = app.list_status.lock().unwrap().clone();
    let total = app.profiles.load().get(pid).filter.entries();
    let mut body = format!(
        "<div class=\"row\"><h1>{t1}</h1><span class=\"meta\">{total} {t2}</span></div><p class=\"mute\">{t3} {} {t4}</p>",
        app.cfg.list_update_hours,
        t1 = tx("Listen"),
        t2 = tx("Domains aktiv"),
        t3 = tx("Formate: Hosts, AdBlock (||domain^), reine Domainliste. Aktualisierung alle"),
        t4 = tx("Std.")
    );
    match fehler {
        Some("eingabe") => {
            body.push_str(&txh("<p class=\"notice\">Name oder Adresse ungültig.</p>"));
        }
        Some("adresse") => {
            body.push_str(&txh(
                "<p class=\"notice\">Nur öffentliche https-Adressen sind erlaubt.</p>",
            ));
        }
        Some("voll") => {
            body.push_str(&txh(
                "<p class=\"notice\">Zu viele eigene Listen in diesem Profil. Erst eine entfernen.</p>",
            ));
        }
        _ => {}
    }
    let cats = categories_html(
        &st,
        p,
        &status,
        crate::catalog::Group::Inhalt,
        &txh(
            "<h2>Kategorien</h2><p class=\"mute\">Ein Schalter je Thema. Eine Kategorie lädt ihre Liste beim Einschalten und aktualisiert sie wie alle Listen. Allow-Regeln gewinnen immer.</p>",
        ),
        "/lists",
    );
    body.push_str(&fold("kategorien", true, &cats));
    body.push_str(&fold("dienste", false, &services_html(&st, p)));
    body.push_str(&fold("suche", false, &safesearch_html(p)));
    body.push_str(&fold("zeitplaene", false, &schedules_html(&st, bad_time)));
    let mut own = String::new();
    own.push_str(&txh("<h2>Eigene Listen</h2><form method=\"post\" action=\"/lists/add\" class=\"fields\"><label>Name<input name=\"name\" required maxlength=\"60\" placeholder=\"OISD\"></label><label>URL<input name=\"url\" required placeholder=\"https://…\" size=\"36\"></label><button class=\"btn\">[ Hinzufügen ]</button></form>"));
    if p.lists.is_empty() {
        own.push_str(
            &txh("<p class=\"notice\">Noch keine eigenen Listen. Füge oben eine Listen-Adresse hinzu, sonst blocken nur Kategorien und deine Regeln.</p>"),
        );
    } else {
        own.push_str(&txh(
            "<table><tr><th>Name</th><th>Einträge</th><th>Status</th><th></th></tr>",
        ));
        for l in &p.lists {
            let u = esc(&l.url);
            let s = status.iter().find(|s| s.name == l.name);
            let (n, state) = match (l.enabled, s) {
                (false, _) => ("–".to_string(), tx("Aus").to_string()),
                (true, Some(s)) => (
                    s.entries.to_string(),
                    s.error
                        .as_deref()
                        .map(|e| txf("Fehler: {0}", &[&esc(e)]))
                        .unwrap_or("OK".into()),
                ),
                (true, None) => ("–".into(), tx("nicht geladen").into()),
            };
            own.push_str(&format!(
                "<tr><td>{}<br><span class=\"mute\">{u}</span></td><td>{n}</td><td>{state}</td><td><form method=\"post\" action=\"/lists/toggle\"><input type=\"hidden\" name=\"url\" value=\"{u}\"><button class=\"btn small\">{}</button></form> <form method=\"post\" action=\"/lists/del\"><input type=\"hidden\" name=\"url\" value=\"{u}\"><button class=\"btn small\">{t1}</button></form></td></tr>",
                esc(&l.name),
                if l.enabled { tx("Aus") } else { tx("An") }, t1 = tx("Löschen")
            ));
        }
        own.push_str("</table>");
        if who().is_none() {
            own.push_str(&txh("<form method=\"post\" action=\"/lists/reload\" class=\"fields\"><button class=\"btn\">[ Jetzt aktualisieren ]</button></form>"));
        }
    }
    body.push_str(&fold("eigene", true, &own));
    body.push_str("<script src=\"/static/fold.js\" defer></script>");
    body.push_str("<script src=\"/static/auto.js\" defer></script>");
    let body = crate::profui::wrap(&view_state(app), pid, "/lists", &body);
    page("lists", tx("Listen"), &body, true)
}

/// Anzahl und Größe der Log-Dateien im Datenverzeichnis.
pub(crate) fn sync_keys(app: &App) {
    let st = app.store.snapshot();
    app.live.set_keys(
        st.devices
            .iter()
            .map(|d| (d.hash.clone(), d.name.clone()))
            .collect(),
    );
    // Die Zuordnung Gerät -> Profil steckt in den übersetzten Profilen.
    app.apply_rules();
}

pub async fn serve(listener: TcpListener, app: Arc<App>) {
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let ip = peer.ip();
            let svc = hyper::service::service_fn(move |r| handle(r, app.clone(), ip));
            let _ = Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tcp), svc)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sitzungscookie_mit_host_praefix_nur_ueber_https() {
        let c = session_cookie("abc", true);
        // `__Host-` verlangt Secure, Path=/ und kein Domain-Attribut.
        assert!(c.starts_with("__Host-ostrich_session=abc;"));
        assert!(c.contains("; Secure") && c.contains("Path=/") && !c.contains("Domain"));
        // Lokaler Notzugang über http: alter Name ohne Secure, sonst nähme der Browser das Cookie nicht an.
        let c = session_cookie("abc", false);
        assert!(c.starts_with("ostrich_session=abc;") && !c.contains("Secure"));
        assert!(clear_session_cookie(true).starts_with("__Host-ostrich_session=;"));
        assert!(clear_session_cookie(false).contains("Max-Age=0"));
    }

    #[test]
    fn regelgrenze_gilt_nur_fuer_neue_regeln() {
        let mut st = crate::state::State::default();
        let id = st.profile("x").id.clone();
        assert!(!rules_full(&st, &id, "a.com"));
        for i in 0..MAX_RULES {
            st.profile_mut(&id).rules.push(crate::state::Rule {
                kind: crate::state::RuleKind::Deny,
                pattern: format!("d{i}.com"),
            });
        }
        assert!(rules_full(&st, &id, "neu.com"));
        // Eine vorhandene Regel ändern bleibt möglich.
        assert!(!rules_full(&st, &id, "d7.com"));
    }
    #[test]
    fn forms() {
        let f = parse_form("domain=a%2Eb.com&kind=deny&x=%zz&u=%C3%A4+b&y=%4");
        assert_eq!(f["domain"], "a.b.com");
        assert_eq!(f["x"], "%zz");
        assert_eq!(f["u"], "ä b");
        assert_eq!(f["y"], "%4");
        assert_eq!(
            esc("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        assert_eq!(safe_back("//evil.com"), "/log");
        assert_eq!(safe_back("/rules"), "/rules");
    }
}

/// Karte der Anmeldeseite bei „nur SSO“ und der Fehlerseite: mittig, mit Kontextzeile und Knopf über die ganze Breite.
/// `{host}` im Knopf steht für den Anmeldeserver (Host der Aussteller-Adresse).
fn sso_card(title: &str, note: &str, app: &App, button: &str) -> String {
    let host = crate::oidc::settings(app)
        .issuer
        .split("//")
        .nth(1)
        .and_then(|r| r.split(['/', ':']).next())
        .unwrap_or("SSO")
        .to_string();
    let host = esc(&host);
    format!(
        "<div class=\"login card\"><h1>{title}</h1>{note}<p class=\"mute\">{t1} <b>{host}</b>.</p><p>{}</p></div>",
        button.replace("{host}", &host),
        t1 = tx("Angemeldet wird über dein Konto bei")
    )
}

/// Anmeldung per OIDC: `/login/oidc` schickt zum Anmeldeserver, `/login/oidc/callback` nimmt den Code an.
async fn oidc_route(
    app: &Arc<App>,
    path: &str,
    query: &HashMap<String, String>,
    bind: Option<String>,
    ctx: &LoginCtx,
) -> Resp {
    let secure = if ctx.secure { "; Secure" } else { "" };
    let fail = |why: &str| {
        // Grund nur ins Log der Maschine, die Seite nennt ihn knapp (nie Token oder Secret).
        eprintln!("oidc: Anmeldung abgelehnt: {why}");
        let body = format!(
            "<div class=\"login card\"><h1>{t1}</h1><p class=\"notice\" role=\"alert\">{}</p><p><a class=\"btn wide\" href=\"/login?stay=1\">{t2}</a></p></div>",
            esc(why),
            t1 = tx("SSO-Anmeldung fehlgeschlagen"),
            t2 = tx("[ Zurück ]")
        );
        let mut r = page("", tx("Anmelden"), &body, false);
        *r.status_mut() = StatusCode::FORBIDDEN;
        r.headers_mut().append(
            "set-cookie",
            format!("ostrich_oidc=; Path=/login/oidc; Max-Age=0; HttpOnly; SameSite=Lax{secure}")
                .parse()
                .unwrap(),
        );
        r
    };
    if locked(&ctx.client, now_secs()) {
        return resp(
            StatusCode::TOO_MANY_REQUESTS,
            "text/plain",
            format!("{}\n", tx("zu viele Fehlversuche, später erneut versuchen")),
        );
    }
    if path == "/login/oidc" {
        return match crate::oidc::start(app, &ctx.base_url).await {
            Ok((url, state)) => redirect(
                &url,
                Some(format!(
                    "ostrich_oidc={state}; Path=/login/oidc; Max-Age=600; HttpOnly; SameSite=Lax{secure}"
                )),
            ),
            Err(e) => fail(&e),
        };
    }
    let get = |k: &str| query.get(k).map(String::as_str).unwrap_or("");
    let (state, code) = (get("state"), get("code"));
    // Das Cookie bindet die Anmeldung an diesen Browser (sonst könnte jemand fremde Anmeldungen unterschieben).
    if state.is_empty() || bind.as_deref() != Some(state) {
        note_fail(&ctx.client, now_secs());
        return fail(tx(
            "Anmeldung gehört nicht zu diesem Browser oder ist abgelaufen",
        ));
    }
    if !get("error").is_empty() || code.is_empty() {
        return fail(tx("Der Anmeldeserver hat die Anmeldung abgelehnt"));
    }
    let id = match crate::oidc::finish(app, state, code).await {
        Ok(i) => i,
        Err(e) => {
            note_fail(&ctx.client, now_secs());
            return fail(&e);
        }
    };
    let account = match crate::oidc::provision(app, &id, &id.account).await {
        Ok(u) => u,
        Err(e) => return fail(&e),
    };
    if !id.extras.picture.is_empty() {
        tokio::spawn(crate::avatar::refresh(
            app.clone(),
            account.clone(),
            id.extras.picture.clone(),
        ));
    }
    // Admin: sieht weiter alles (`who` = None), hat aber ein eigenes Konto für eigene Profile und Geräte.
    let (who, me) = match &id.role {
        crate::oidc::Role::Admin => (None, Some(account)),
        crate::oidc::Role::Member(_) => (Some(account), None),
    };
    app.sessions.drop_sub_other_role(&id.sub, &who);
    let t = app.sessions.create_as(now_secs(), who, &id.sub, me);
    // Kein Redirect: Das Session-Cookie ist SameSite=Strict und würde nach einer Weiterleitung, die vom
    // Anmeldeserver ausging, nicht mitgeschickt. Die Seite hier leitet per Meta-Refresh von der eigenen Adresse weiter.
    let body = txh(
        "<div class=\"login\"><h1>Angemeldet</h1><p><a class=\"btn\" href=\"/start\">[ Weiter ]</a></p></div>",
    );
    let mut r = page_head(
        "",
        tx("Angemeldet"),
        &body,
        false,
        "<meta http-equiv=\"refresh\" content=\"0;url=/start\">",
    );
    for c in [
        session_cookie(&t, ctx.secure),
        format!("ostrich_oidc=; Path=/login/oidc; Max-Age=0; HttpOnly; SameSite=Lax{secure}"),
    ] {
        r.headers_mut().append("set-cookie", c.parse().unwrap());
    }
    r
}
