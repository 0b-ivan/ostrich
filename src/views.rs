//! Seiten Statistik, Karte und Einstellungen.
use crate::admin::{Resp, esc, page, page_head};
use crate::app::App;
use crate::i18n::{tx, txf, txh, txk};
use crate::querylog::{now_secs, time_string};
use crate::stats::{quantile_us, top};
use std::collections::HashMap;

pub(crate) fn num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(crate::i18n::thousands());
        }
        out.push(c);
    }
    out
}

pub(crate) fn pct(a: u64, b: u64) -> String {
    if b == 0 {
        "0 %".into()
    } else {
        crate::i18n::dec(format!("{:.1} %", a as f64 * 100.0 / b as f64))
    }
}

fn rank(title: &str, rows: &[(String, u64)], total: u64) -> String {
    let mut s = format!("<h2>{}</h2>", esc(title));
    if rows.is_empty() {
        s.push_str(&txh("<p class=\"mute\">Noch nichts.</p>"));
        return s;
    }
    let max = rows.iter().map(|r| r.1).max().unwrap_or(1).max(1);
    s.push_str(&txh("<table><tr><th>Platz</th><th>Name</th><th>Anfragen</th><th class=\"hide-s\">Anteil</th><th></th></tr>"));
    for (i, (name, n)) in rows.iter().enumerate() {
        s.push_str(&format!(
            "<tr><td>{:02}</td><td>{}</td><td>{}</td><td class=\"hide-s\">{}</td><td class=\"hide-s\"><progress max=\"{max}\" value=\"{n}\"></progress></td></tr>",
            i + 1,
            esc(name),
            num(*n),
            pct(*n, total)
        ));
    }
    s.push_str("</table>");
    s
}

/// Zeit in Mikrosekunden als (Zahl, Einheit): „0,3“ ms, „<0,1“ ms, „70“ ms, „1,2“ s.
fn ms_parts(us: Option<u64>) -> (String, &'static str) {
    match us {
        None => ("–".into(), ""),
        Some(us) if us < 100 => ("<0,1".into(), "ms"),
        Some(us) if us < 10_000 => (crate::i18n::dec(format!("{:.1}", us as f64 / 1000.0)), "ms"),
        Some(us) if us < 1_000_000 => (num(us / 1000), "ms"),
        Some(us) => (crate::i18n::dec(format!("{:.1}", us as f64 / 1e6)), "s"),
    }
}

pub(crate) fn ms_text(us: Option<u64>) -> String {
    let (n, u) = ms_parts(us);
    if u.is_empty() { n } else { format!("{n} {u}") }
}

/// Große Kennzahl: Zahl, kleine Einheit dahinter (nie umbrochen), Beschriftung, optionaler Zusatz.
fn kpi(value: &str, unit: &str, label: &str, sub: &str) -> String {
    format!(
        "<div class=\"kpi\"><div class=\"v\">{}<span class=\"u\">{}</span></div><div class=\"l\">{}</div><div class=\"s\">{}</div></div>",
        esc(value),
        if unit.is_empty() {
            String::new()
        } else {
            format!(" {}", esc(unit))
        },
        esc(label),
        esc(sub)
    )
}

/// Ein Diagramm in zwei Breiten; CSS blendet je nach Bildschirm eines aus.
fn dual(f: impl Fn(f64) -> String) -> String {
    format!(
        "<div class=\"chartbox\"><div class=\"cw\">{}</div><div class=\"cn\">{}</div></div>",
        f(crate::charts::WIDE),
        f(crate::charts::NARROW)
    )
}

/// Eine Reihe Live-Kacheln für einen Ausschnitt. `users`: auch aktive Nutzer zeigen (nur beim Admin über alle).
fn live_kpis(n: &crate::livestats::Numbers, users: bool) -> String {
    let mut o = String::from("<div class=\"kpis\">");
    o.push_str(&kpi(
        &crate::i18n::dec(format!("{:.1}", n.per_min)),
        tx("/ Min"),
        tx("Anfragen pro Minute"),
        tx("Mittel der letzten 5 Minuten"),
    ));
    o.push_str(&kpi(
        &num(n.active_devices as u64),
        "",
        tx("Aktive Geräte"),
        &txf("von {0}", &[&num(n.devices_total as u64)]),
    ));
    if users {
        o.push_str(&kpi(
            &num(n.active_users as u64),
            "",
            tx("Aktive Nutzer"),
            &txf("von {0}", &[&num(n.users_total as u64)]),
        ));
    }
    let rate = pct(n.blocked_24h, n.queries_24h);
    o.push_str(&kpi(
        rate.trim_end_matches(" %"),
        "%",
        tx("Blockquote"),
        &txf("{0} Anfragen in 24 Stunden", &[&num(n.queries_24h)]),
    ));
    o.push_str("</div>");
    o
}

/// Live-Kacheln als Fragment (`/stats/live`, das Skript ersetzt es alle 10 Sekunden). Ein Nutzer sieht nur seine
/// eigenen Geräte. Der Admin sieht alle und, sobald es Nutzer gibt, zusätzlich eine Reihe nur für seine Geräte.
pub(crate) fn live_fragment(app: &App, now: u64) -> String {
    use crate::livestats::{Scope, numbers};
    let st = app.store.snapshot();
    let who = crate::admin::who();
    let own = numbers(&st, &app.stats, now, &Scope::of(who.as_deref()));
    if who.is_some() {
        return live_kpis(&own, false);
    }
    let all = numbers(&st, &app.stats, now, &Scope::All);
    if st.users.is_empty() {
        return live_kpis(&all, false);
    }
    format!(
        "<h3>{t1}</h3>{}<h3>{t2}</h3>{}",
        live_kpis(&all, true),
        live_kpis(&own, false),
        t1 = tx("Alle Nutzer"),
        t2 = tx("Nur meine Geräte")
    )
}

/// Abschnitt „Jetzt“: Live-Kacheln und, wenn gewünscht, der 24-Stunden-Verlauf des eigenen Ausschnitts.
fn live_section(app: &App, now: u64, with_chart: bool) -> String {
    use crate::livestats::{Scope, series};
    let mut b = txh("<h2>Jetzt <span class=\"mute\">· letzte 5 Minuten</span></h2>");
    b.push_str(&format!(
        "<div id=\"live\" data-url=\"/stats/live\">{}</div>",
        live_fragment(app, now)
    ));
    if with_chart {
        let who = crate::admin::who();
        let scope = match who.as_deref() {
            Some(u) => Scope::of(Some(u)),
            None => Scope::All,
        };
        let pts = series(&app.store.snapshot(), &app.stats, now, &scope);
        b.push_str(&format!(
            "<h2>{t1} <span class=\"mute\">{t2}</span></h2>",
            t1 = tx("Letzte 24 Stunden"),
            t2 = tx("· grau alle, weiß geblockt")
        ));
        b.push_str(&dual(|w| {
            crate::charts::requests(
                &pts,
                tx("Anfragen und Geblocktes der letzten 24 Stunden"),
                w,
            )
        }));
    }
    b.push_str("<script src=\"/static/live.js\" defer></script>");
    b
}

pub fn stats_page(app: &App, q: &HashMap<String, String>) -> Resp {
    let days: u64 = match q.get("tage").map(String::as_str) {
        Some("7") => 7,
        Some("30") => 30,
        _ => 1,
    };
    let now = now_secs();
    let d = app.stats.summary(now, days);
    if crate::admin::who().is_some() {
        return stats_member(app, &d, days, now);
    }
    let mut tech = txh("<h2>Technik <span class=\"mute\">· Antwortzeit und Upstream</span></h2>");
    let pts = app.stats.series(now, days);
    let (hc, hu) = app.stats.latency_hists(now, days);
    let sel = |n: u64| {
        if n == days {
            " aria-current=\"page\""
        } else {
            ""
        }
    };
    let mut body = format!(
        "<div class=\"row\"><h1>{t1}</h1><span class=\"meta\"><a href=\"/stats?tage=1\"{}>{t2}</a> · <a href=\"/stats?tage=7\"{}>{t3}</a> · <a href=\"/stats?tage=30\"{}>{t4}</a></span></div>",
        sel(1),
        sel(7),
        sel(30),
        t1 = tx("Statistik"),
        t2 = tx("Heute"),
        t3 = tx("7 Tage"),
        t4 = tx("30 Tage")
    );
    body.push_str(&live_section(app, now, false));
    body.push_str(&format!(
        "<h2>{}</h2>",
        match days {
            1 => tx("Heute"),
            7 => tx("7 Tage"),
            _ => tx("30 Tage"),
        }
    ));
    // Vier große Kennzahlen. Cache-Quote: Anteil der Anfragen ohne Block, die aus dem Cache kamen (nie über 100 %).
    let answered = d.total.saturating_sub(d.blocked);
    let mut both = hc.clone();
    for (i, v) in hu.iter().enumerate() {
        if both.len() <= i {
            both.resize(i + 1, 0);
        }
        both[i] += v;
    }
    let (mv, mu) = ms_parts(quantile_us(&both, 0.5));
    let rate = pct(d.blocked, d.total);
    let quote = pct(d.cache_hits.min(answered), answered);
    body.push_str("<div class=\"kpis\">");
    body.push_str(&kpi(&num(d.total), "", tx("Anfragen"), ""));
    body.push_str(&kpi(
        quote.trim_end_matches(" %"),
        "%",
        tx("Cache-Quote"),
        "",
    ));
    body.push_str(&kpi(
        &mv,
        mu,
        tx("Antwortzeit (Median)"),
        &txf(
            "Cache {0} · Upstream {1}",
            &[
                &ms_text(quantile_us(&hc, 0.5)),
                &ms_text(quantile_us(&hu, 0.5)),
            ],
        ),
    ));
    body.push_str(&kpi(&num(d.blocked), "", tx("Geblockt"), &rate));
    body.push_str("</div>");
    body.push_str(&saved_section(app, &d, days, now));

    let span = match days {
        1 => tx("letzte 24 Stunden"),
        7 => tx("7 Tage, stündlich"),
        _ => tx("30 Tage, täglich"),
    };
    body.push_str(&format!(
        "<h2>{t1} <span class=\"mute\">· {span} {t2}</span></h2>",
        t1 = tx("Anfragen"),
        t2 = tx("· grau alle, weiß geblockt")
    ));
    body.push_str(&dual(|w| {
        crate::charts::requests(&pts, tx("Anfragen und Geblocktes im Zeitverlauf"), w)
    }));
    body.push_str(&rank(
        tx("Meist geblockte Domains"),
        &top(&d.top_blocked, 10),
        d.blocked,
    ));
    body.push_str(&rank(
        tx("Meist erlaubte Domains"),
        &top(&d.top_allowed, 10),
        d.total.saturating_sub(d.blocked),
    ));
    let dev_labels = app.store.snapshot();
    let dev_top: Vec<(String, u64)> = top(&d.devices, 10)
        .into_iter()
        .map(|(n, c)| (dev_labels.device_label(&n), c))
        .collect();
    body.push_str(&rank(tx("Geräte nach Anfragen"), &dev_top, d.total));
    body.push_str(&ai_section(app));
    // Nebenwerte in einer schmalen Zeile.
    let minor = [
        (ms_text(quantile_us(&hu, 0.95)), tx("p95 Upstream")),
        (num(d.upstream_errors), tx("Upstream-Fehler")),
        (num(d.refresh_errors), tx("Hintergrund-Fehler")),
        (num(d.stale_served), tx("veraltet geliefert")),
        (num(d.prefetches), tx("vorab erneuert")),
    ];
    tech.push_str("<p class=\"minor\">");
    for (v, l) in &minor {
        tech.push_str(&format!(
            "<span class=\"nw\"><b>{}</b> {}</span>",
            esc(v),
            l
        ));
    }
    tech.push_str("</p>");

    tech.push_str(&txh(
        "<h2>Antwortzeit <span class=\"mute\">· Median und p95</span></h2>",
    ));
    tech.push_str(&dual(|w| {
        crate::charts::latency(&pts, tx("Antwortzeit im Zeitverlauf"), w)
    }));
    tech.push_str(&txh("<h2>Verteilung der Antwortzeit <span class=\"mute\">· weiß Cache, grau Upstream</span></h2>"));
    tech.push_str(&dual(|w| {
        crate::charts::histogram(&hc, &hu, tx("Verteilung der Antwortzeiten"), w)
    }));

    // Upstream-Zustand
    let st = app.upstream.status_full();
    tech.push_str("<h2>Upstream</h2><table>");
    for (i, t) in st.iter().enumerate() {
        let mut state = vec![
            match (t.ok, t.active) {
                (true, true) => tx("aktiv"),
                (true, false) => tx("bereit"),
                _ => tx("ausgefallen"),
            }
            .to_string(),
        ];
        if let Some(m) = t.ms {
            state.push(format!("{m} ms"));
        }
        tech.push_str(&format!(
            "<tr><td>{}. <code>{}</code></td><td class=\"nw\">{}</td></tr>",
            i + 1,
            esc(t.url.split('/').nth(2).unwrap_or(&t.url)),
            state.join(" · ")
        ));
    }
    tech.push_str("</table>");

    body.push_str(&crate::admin::fold("technik", false, &tech));
    body.push_str("<script src=\"/static/fold.js\" defer></script>");
    body.push_str(&format!(
        "<details class=\"meta hint\"><summary>{t1}</summary><p>{t2} {tz}{t3}</p></details>",
        tz = crate::admin::esc(&crate::tz::name()), t1 = tx("Hinweise"), t2 = tx("Zahlen nach Kalendertagen in der Zeitzone"), t3 = tx(", alle 5 Minuten gesichert. Das Diagramm „heute“ zeigt die letzten 24 Stunden und beginnt bei der ersten Stunde mit Daten. Antwortzeiten sind Schätzwerte aus Zeit-Eimern (Mitte des Bereichs), nicht aus einzelnen Anfragen. Cache-Treffer brauchen Mikrosekunden, Antworten vom Upstream Millisekunden, deshalb ist die Achse logarithmisch. Die Cache-Quote zählt Anfragen ohne Block. „Upstream-Fehler“ sind Anfragen, die scheiterten, „Hintergrund-Fehler“ gescheiterte Erneuerungen von Prefetch und Vorwärmen.")
    ));
    page("stats", tx("Statistik"), &body, true)
}

/// Statistik für Nutzer: nur Zähler der eigenen Geräte. Server-Technik, Diagramme und Top-Listen
/// (nicht pro Nutzer getrennt gezählt) gibt es nur für den Admin.
fn stats_member(app: &App, d: &crate::stats::Day, days: u64, now: u64) -> Resp {
    let st = crate::admin::view_state(app);
    let agg = app.stats.devices(now, days);
    let sel = |n: u64| {
        if n == days {
            " aria-current=\"page\""
        } else {
            ""
        }
    };
    let mut body = format!(
        "<div class=\"row\"><h1>{t1}</h1><span class=\"meta\"><a href=\"/stats?tage=1\"{}>{t2}</a> · <a href=\"/stats?tage=7\"{}>{t3}</a> · <a href=\"/stats?tage=30\"{}>{t4}</a></span></div>",
        sel(1),
        sel(7),
        sel(30),
        t1 = tx("Statistik"),
        t2 = tx("Heute"),
        t3 = tx("7 Tage"),
        t4 = tx("30 Tage")
    );
    body.push_str(&live_section(app, now, true));
    body.push_str(&format!(
        "<h2>{}</h2>",
        match days {
            1 => tx("Heute"),
            7 => tx("7 Tage"),
            _ => tx("30 Tage"),
        }
    ));
    let mut rows: Vec<(String, crate::stats::DevAgg)> = st
        .devices
        .iter()
        .map(|dv| {
            (
                dv.name.clone(),
                agg.get(&dv.name).cloned().unwrap_or_default(),
            )
        })
        .collect();
    let total: u64 = rows.iter().map(|(_, a)| a.q).sum();
    let blocked: u64 = rows.iter().map(|(_, a)| a.blocked).sum();
    body.push_str("<div class=\"kpis\">");
    body.push_str(&kpi(&num(total), "", tx("Anfragen"), ""));
    body.push_str(&kpi(
        &num(blocked),
        "",
        tx("Geblockt"),
        &pct(blocked, total),
    ));
    body.push_str("</div>");
    body.push_str(&saved_section(app, d, days, now));
    if rows.is_empty() {
        body.push_str(&txh(
            "<p class=\"notice\">Noch kein Gerät. Ohne Gerät gibt es keine Zahlen.</p>",
        ));
    } else {
        rows.sort_by(|a, b| b.1.q.cmp(&a.1.q).then(a.0.cmp(&b.0)));
        let dev: Vec<(String, u64)> = rows
            .iter()
            .filter(|(_, a)| a.q > 0)
            .take(10)
            .map(|(n, a)| (st.device_label(n), a.q))
            .collect();
        body.push_str(&rank(tx("Meine Geräte nach Anfragen"), &dev, total));
    }
    body.push_str(&ai_section(app));
    body.push_str(&txh("<p class=\"mute\">Gezählt werden nur deine Geräte. Einzelne Domains findest du im Log.</p>"));
    page("stats", tx("Statistik"), &body, true)
}

/// Abschnitt „KI-Verbrauch“: Admin sieht Summe und alle Nutzer, ein Mitglied nur den eigenen Verbrauch.
fn ai_section(app: &App) -> String {
    let who = crate::admin::who();
    let st = app.svc.ai.status(&app.cfg);
    let set = app.svc.ai.settings();
    let used = app.svc.ai.month_use();
    if !st.configured && used.is_empty() {
        return String::new();
    }
    let mut o = format!("<h2>{}</h2>", tx("KI-Verbrauch"));
    let line = |label: &str, tokens: u64, micro: i64, budget: f64| {
        let cost = crate::ai::dollars(micro);
        let right = if budget > 0.0 {
            txf("{0} von ${1}", &[&cost, &format!("{budget}")])
        } else {
            cost
        };
        format!(
            "<tr><td>{label}</td><td class=\"w\">{}</td><td class=\"w\">{right}</td></tr>",
            num(tokens)
        )
    };
    let head = format!(
        "<table><tr><th></th><th class=\"w\">{}</th><th class=\"w\">{}</th></tr>",
        tx("Token"),
        tx("Kosten")
    );
    match who {
        Some(u) => {
            let me = used.get(&u).cloned().unwrap_or_default();
            o.push_str(&head);
            o.push_str(&line(
                tx("Dieser Monat"),
                me.tokens,
                me.micro,
                crate::ai::budget_for(&set, &u),
            ));
            o.push_str("</table>");
            o.push_str(&format!(
                "<p class=\"mute\">{}</p>",
                tx("Verbrauch der KI-Einordnung, die durch deine Geräte ausgelöst wurde. Ist dein Budget aufgebraucht, werden neue unbekannte Domains nicht mehr eingeordnet.")
            ));
        }
        None => {
            o.push_str(&head);
            o.push_str(&line(tx("Heute"), st.tokens_today, st.cost_today, 0.0));
            o.push_str(&line(
                tx("Dieser Monat"),
                st.tokens_month,
                st.cost_month,
                set.budget_global,
            ));
            let snap = app.store.snapshot();
            let mut ids: Vec<&str> = vec![""];
            ids.extend(snap.users.iter().map(|u| u.id.as_str()));
            for id in ids {
                if let Some(u) = used.get(id) {
                    let name = if id.is_empty() {
                        tx("Admin").to_string()
                    } else {
                        esc(id)
                    };
                    o.push_str(&line(
                        &format!("&nbsp;&nbsp;{name}"),
                        u.tokens,
                        u.micro,
                        crate::ai::budget_for(&set, id),
                    ));
                }
            }
            o.push_str("</table>");
            o.push_str(&format!(
                "<p class=\"mute\">{}</p>",
                tx("Kosten laut OpenRouter in US-Dollar (kostenlose Modelle: $0). Budgets und Schalter stehen in den Einstellungen.")
            ));
        }
    }
    o
}

/// Abschnitt „Eingespart (Schätzung)“: insgesamt, je Profil und je Gerät. Immer als Schätzung gekennzeichnet.
fn saved_section(app: &App, d: &crate::stats::Day, days: u64, now: u64) -> String {
    let who = crate::admin::who();
    let st = crate::admin::view_state(app);
    let mut o = txh("<h2>Eingespart <span class=\"mute\">· Schätzung, keine Messung</span></h2>");
    // Mitglieder sehen nur ihre eigenen Profile und Geräte.
    let devs = app.stats.devices(now, days);
    let mut by_dev: Vec<(String, u64)> = devs
        .iter()
        .filter(|(n, _)| who.is_none() || st.devices.iter().any(|x| &x.name == *n))
        .filter(|(_, a)| a.ads > 0)
        .map(|(n, a)| (n.clone(), a.ads))
        .collect();
    by_dev.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut by_prof: Vec<(String, u64)> = st
        .profiles
        .iter()
        .filter_map(|p| d.ads_prof.get(&p.id).map(|n| (p.name.clone(), *n)))
        .filter(|(_, n)| *n > 0)
        .collect();
    by_prof.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    // Eine Quelle für die Summe, damit Kachel und Tabellen zusammenpassen: Admin = ganzer Server, Nutzer = Summe
    // seiner Profile. Die Zähler je Gerät fehlen für Geräte, die unter einem früheren Namen liefen (zum Beispiel
    // vor dem Umstieg auf zufällige Kennungen). Der Rest steht deshalb als eigene Zeile da.
    let total: u64 = if who.is_none() {
        d.ads
    } else {
        by_prof.iter().map(|(_, n)| n).sum()
    };
    let dev_sum: u64 = by_dev.iter().map(|(_, n)| n).sum();
    let prof_sum: u64 = by_prof.iter().map(|(_, n)| n).sum();
    o.push_str("<div class=\"kpis\">");
    let (lo, mid, hi) = crate::savings::estimate(total);
    let (v, unit) = match total {
        0 => ("–".to_string(), String::new()),
        _ => {
            let t = bytes_round(mid);
            let (a, b) = t.split_once(' ').unwrap_or((&t, ""));
            (format!("≈ {a}"), b.to_string())
        }
    };
    o.push_str(&kpi(
        &v,
        &unit,
        tx("Daten gespart (geschätzt)"),
        &if total == 0 {
            tx("noch keine Werbe-Blocks").to_string()
        } else {
            txf(
                "{0} Anfragen · Spanne {1}–{2}",
                &[&num(total), &bytes_round(lo), &bytes_round(hi)],
            )
        },
    ));
    o.push_str("</div>");
    if total > 0 {
        o.push_str(&txh("<table><tr><th>Profil</th><th class=\"w\">Anfragen</th><th class=\"w\">Geschätzt</th></tr>"));
        for (n, c) in &by_prof {
            o.push_str(&format!(
                "<tr><td>{}</td><td class=\"w\">{}</td><td class=\"w\">{}</td></tr>",
                esc(n),
                num(*c),
                crate::savings::text(*c)
            ));
        }
        // Admin: Rest aus gelöschten Profilen.
        let rest = total.saturating_sub(prof_sum);
        if rest > 0 {
            o.push_str(&format!(
                "<tr><td>{t1}</td><td class=\"w\">{}</td><td class=\"w\">{}</td></tr>",
                num(rest),
                crate::savings::text(rest),
                t1 = tx("Gelöschte Profile")
            ));
        }
        o.push_str(&txh("</table><table><tr><th>Gerät</th><th class=\"w\">Anfragen</th><th class=\"w\">Geschätzt</th></tr>"));
        for (n, c) in by_dev.iter().take(10) {
            o.push_str(&format!(
                "<tr><td>{}</td><td class=\"w\">{}</td><td class=\"w\">{}</td></tr>",
                esc(&st.device_label(n)),
                num(*c),
                crate::savings::text(*c)
            ));
        }
        let rest = total.saturating_sub(dev_sum);
        if rest > 0 {
            o.push_str(&format!(
                "<tr><td>{t1}</td><td class=\"w\">{}</td><td class=\"w\">{}</td></tr>",
                num(rest),
                crate::savings::text(rest),
                t1 = tx("Frühere Geräte")
            ));
        }
        o.push_str("</table>");
    }
    o.push_str(&format!(
        "<p class=\"mute\">{t1} {} {t2} {} {t3} {}{t4}</p>",
        bytes_round(crate::savings::PER_BLOCK.0),
        bytes_round(crate::savings::PER_BLOCK.2),
        bytes_round(crate::savings::PER_BLOCK.1), t1 = tx("DNS sieht keine Datenmengen. Gezählt wird jede Anfrage, die eine Werbe- oder Tracker-Liste blockiert hat, mal eine Annahme von"), t2 = tx("bis"), t3 = tx("je Anfrage (Mitte"), t4 = tx("). Die Spanne ist nicht gemessen und kann weit danebenliegen. Dienste, Erwachsenes und Sicherheit zählen nicht mit.")
    ));
    o
}

/// Auf zwei gültige Stellen gerundet (für Schätzungen, damit keine Scheingenauigkeit entsteht).
pub(crate) fn bytes_round(b: u64) -> String {
    const U: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64 / 1024.0;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    let r = if v >= 10.0 {
        format!("{v:.0}")
    } else {
        crate::i18n::dec(format!("{v:.1}"))
    };
    format!("{r} {}", U[i])
}

pub(crate) fn bytes_text(b: u64) -> String {
    match b {
        0..=1023 => format!("{b} B"),
        1024..=1_048_575 => format!("{} KiB", b / 1024),
        1_048_576..=1_073_741_823 => crate::i18n::dec(format!("{:.1} MiB", b as f64 / 1_048_576.0)),
        _ => crate::i18n::dec(format!("{:.1} GiB", b as f64 / 1_073_741_824.0)),
    }
}

fn duration_text(secs: u64) -> String {
    match secs {
        0..=59 => txf("{0} s", &[&secs]),
        60..=3599 => txf("{0} Min", &[&(secs / 60)]),
        3600..=86399 => txf("{0} Std {1} Min", &[&(secs / 3600), &(secs % 3600 / 60)]),
        _ => txf(
            "{0} Tage {1} Std",
            &[&(secs / 86400), &(secs % 86400 / 3600)],
        ),
    }
}

/// Infofeld zum Server-Punkt für Nutzer: allgemeine Kenndaten des Servers und Zahlen der eigenen Geräte. Nichts
/// von anderen Nutzern (kein Cache-Zähler, keine Ressourcen, keine Listen im Einzelnen).
fn server_panel_member(
    app: &App,
    now: u64,
    close: &str,
    place: &str,
    mine: &std::collections::HashSet<String>,
) -> String {
    let c = &app.cfg;
    let mut o = format!(
        "<div class=\"panel\"><div class=\"row\"><h2>{t1}</h2><a class=\"btn sm\" href=\"{close}\">{t2}</a></div><p>{place}</p>",
        t1 = tx("Ostrich-Server"),
        t2 = tx("[ Schließen ]")
    );
    let mut protos = vec!["DoH"];
    if !c.dot_listen.is_empty() {
        protos.push("DoT");
    }
    if !c.doq_listen.is_empty() {
        protos.push("DoQ");
    }
    let up = app.upstream.status_full();
    let state = match up.iter().find(|t| t.active) {
        Some(t) => match t.ms {
            Some(m) => format!("{} · {m} ms", tx("erreichbar")),
            None => tx("erreichbar").to_string(),
        },
        None => tx("ausgefallen").to_string(),
    };
    let total: usize = app
        .list_status
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.error.is_none())
        .map(|l| l.entries)
        .sum();
    o.push_str("<h3>Server</h3>");
    o.push_str(&kv(&[
        (state, tx("Upstream")),
        (
            duration_text(crate::sysinfo::uptime().as_secs()),
            tx("Laufzeit"),
        ),
        (crate::VERSION.to_string(), tx("Version")),
        (protos.join(" · "), tx("Protokolle")),
        (num(total as u64), tx("Blocklisten-Einträge")),
    ]));
    // Eigene Zahlen heute: nur Geräte dieses Nutzers.
    let devs = app.stats.devices(now, 1);
    let (mut q, mut b, mut hist) = (0u64, 0u64, vec![]);
    for a in devs
        .iter()
        .filter(|(n, _)| mine.contains(n.as_str()))
        .map(|(_, a)| a)
    {
        q += a.q;
        b += a.blocked;
        if hist.len() < a.hist.len() {
            hist.resize(a.hist.len(), 0);
        }
        for (x, y) in hist.iter_mut().zip(&a.hist) {
            *x += y;
        }
    }
    o.push_str(&format!("<h3>{}</h3>", tx("Deine Geräte heute")));
    o.push_str(&kv(&[
        (num(q), tx("Anfragen")),
        (format!("{} ({})", num(b), pct(b, q)), tx("Geblockt")),
        (ms_text(quantile_us(&hist, 0.5)), tx("Antwortzeit (Median)")),
        (ms_text(quantile_us(&hist, 0.95)), tx("Antwortzeit (p95)")),
    ]));
    o.push_str("</div>");
    o
}

/// Infofeld zum Server-Punkt auf der Karte: Cache, Ressourcen des Prozesses, Upstream, Listen.
fn server_panel(app: &App, now: u64, close: &str) -> String {
    let dash = || "–".to_string();
    let d = app.stats.summary(now, 1);
    let answered = d.total.saturating_sub(d.blocked);
    let mut o = format!(
        "<div class=\"panel\"><div class=\"row\"><h2>{t1}</h2><a class=\"btn sm\" href=\"{close}\">{t2}</a></div>",
        t1 = tx("Ostrich-Server"),
        t2 = tx("[ Schließen ]")
    );

    // Cache
    let c = &app.cache;
    o.push_str("<h3>Cache</h3>");
    o.push_str(&kv(&[
        (
            format!("{} / {}", num(c.len() as u64), num(c.capacity() as u64)),
            tx("Einträge"),
        ),
        (
            pct(d.cache_hits.min(answered), answered),
            tx("Treffer heute"),
        ),
        (num(d.stale_served), tx("Veraltet geliefert")),
        (num(d.prefetches), tx("Vorab erneuert")),
        (
            c.preheated()
                .map(|(q, n)| format!("{} / {}", num(q as u64), num(n as u64)))
                .unwrap_or_else(dash),
            tx("Vorgewärmt (Anfr. / Dom.)"),
        ),
    ]));

    // Ressourcen
    let (cpu_min, cpu_all) = crate::sysinfo::cpu_percent();
    let pc = |v: Option<f64>| {
        v.map(|v| crate::i18n::dec(format!("{v:.1} %")))
            .unwrap_or_else(dash)
    };
    o.push_str(&txh("<h3>Ressourcen (Ostrich-Prozess)</h3>"));
    o.push_str(&kv(&[
        (
            crate::sysinfo::rss_bytes()
                .map(bytes_text)
                .unwrap_or_else(dash),
            "RAM",
        ),
        (pc(cpu_min), tx("CPU, letzte Minute")),
        (pc(cpu_all), tx("CPU, seit Start")),
        (
            duration_text(crate::sysinfo::uptime().as_secs()),
            tx("Laufzeit"),
        ),
        (
            crate::sysinfo::threads().map(num).unwrap_or_else(dash),
            tx("Threads"),
        ),
        (
            bytes_text(crate::sysinfo::dir_size(&app.cfg.data_dir)),
            tx("Daten auf der Platte"),
        ),
    ]));
    o.push_str(&txh(
        "<p class=\"meta\">CPU in Prozent eines Kerns. RAM und Threads nur unter Linux.</p>",
    ));

    // Upstream
    let (_, hu) = app.stats.latency_hists(now, 1);
    let ms = |p: f64| {
        crate::stats::quantile_us(&hu, p)
            .map(|us| {
                format!(
                    "≈ {} ms",
                    num(us / 1000).replace(crate::i18n::thousands(), "")
                )
            })
            .unwrap_or_else(dash)
    };
    o.push_str("<h3>Upstream</h3>");
    o.push_str(&kv(&[
        (ms(0.5), tx("Median heute")),
        (ms(0.95), tx("p95 heute")),
        (num(d.upstream_errors), tx("Fehler (Anfragen)")),
        (num(d.refresh_errors), tx("Fehler im Hintergrund")),
    ]));
    let mut rows: Vec<(String, String)> = vec![];
    for (i, t) in app.upstream.status_full().iter().enumerate() {
        let mut state = vec![
            match (t.ok, t.active) {
                (true, true) => "aktiv",
                (true, false) => "bereit",
                _ => "ausgefallen",
            }
            .to_string(),
        ];
        if let Some(m) = t.ms {
            state.push(format!("{m} ms"));
        }
        let host = t.url.split('/').nth(2).unwrap_or(&t.url);
        rows.push((state.join(" · "), format!("{}. {host}", i + 1)));
    }
    o.push_str(&kv(&rows));

    // Listen
    let ls = app.list_status.lock().unwrap().clone();
    let total: usize = ls.iter().map(|l| l.entries).sum();
    o.push_str(&txh("<h3>Blocklisten</h3>"));
    o.push_str(&kv(&[
        (num(total as u64), tx("Einträge gesamt")),
        (num(ls.len() as u64), tx("Listen")),
    ]));
    if !ls.is_empty() {
        o.push_str("<table>");
        for l in &ls {
            o.push_str(&format!(
                "<tr><td>{}</td><td>{}</td></tr>",
                esc(&l.name),
                match &l.error {
                    Some(e) => txf("Fehler: {0}", &[&esc(e)]),
                    None => num(l.entries as u64),
                }
            ));
        }
        o.push_str("</table>");
    }
    o.push_str(&txh(
        "<p><a class=\"btn\" href=\"/stats\">[ Zur Statistik ]</a></p></div>",
    ));
    o
}

/// Zwei Spalten: Bezeichnung, Wert. Kompakter als Kacheln, am Handy lesbar.
fn kv<S: AsRef<str>, T: AsRef<str>>(rows: &[(S, T)]) -> String {
    let mut t = String::from("<table class=\"kv\">");
    for (v, l) in rows {
        t.push_str(&format!(
            "<tr><td>{}</td><td>{}</td></tr>",
            esc(l.as_ref()),
            esc(v.as_ref())
        ));
    }
    t.push_str("</table>");
    t
}

/// Kleine Zähler-Kacheln wie in der Statistik.
fn counters(items: &[(String, &str)]) -> String {
    let mut s = String::from("<div class=\"counters\">");
    for (n, l) in items {
        s.push_str(&format!(
            "<div class=\"counter\"><div class=\"big\">{}</div><div class=\"meta\">{l}</div></div>",
            esc(n)
        ));
    }
    s.push_str("</div>");
    s
}

pub(crate) fn ago(secs: u64) -> String {
    match secs {
        0..=59 => tx("gerade eben").into(),
        60..=3599 => txf("vor {0} Min", &[&(secs / 60)]),
        3600..=86399 => txf("vor {0} Std", &[&(secs / 3600)]),
        _ => txf("vor {0} Tagen", &[&(secs / 86400)]),
    }
}

fn top_by<T: std::hash::Hash + Eq + Clone + Ord>(
    it: impl Iterator<Item = T>,
    n: usize,
) -> Vec<(T, u64)> {
    let mut m: HashMap<T, u64> = HashMap::new();
    for k in it {
        *m.entry(k).or_insert(0) += 1;
    }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

fn named<T: ToString>(v: Vec<(T, u64)>) -> Vec<(String, u64)> {
    v.into_iter().map(|(k, n)| (k.to_string(), n)).collect()
}

/// Echte Anfragen für die Live-Karte: alles nach Nummer `after`. Ohne `after` nur die aktuelle Nummer (kein Rückspiel).
/// Keine Domains, nur Gerät und Zielort.
/// Welche Geräte die Karte zeigen darf: der Admin alle, ein Nutzer nur seine eigenen.
fn map_devices(app: &App) -> Option<std::collections::HashSet<String>> {
    crate::admin::who().map(|_| {
        crate::admin::view_state(app)
            .devices
            .iter()
            .map(|d| d.name.clone())
            .collect()
    })
}

pub fn map_events(app: &App, q: &HashMap<String, String>) -> Resp {
    let mine = map_devices(app);
    let after = q.get("after").and_then(|v| v.parse::<u64>().ok());
    let (seq, ev) = match after {
        Some(a) => app.geo.since_seq(a, 400),
        None => (app.geo.since_seq(u64::MAX, 0).0, vec![]),
    };
    let list: Vec<serde_json::Value> = ev
        .iter()
        .filter(|e| {
            mine.as_ref()
                .is_none_or(|m| e.device.as_deref().is_some_and(|d| m.contains(d)))
        })
        .map(|e| {
            serde_json::json!({"s": e.seq, "m": e.ms, "d": e.device.as_deref(), "k": e.target.key(), "c": e.cached})
        })
        .collect();
    crate::admin::resp(
        hyper::StatusCode::OK,
        "application/json",
        serde_json::json!({"seq": seq, "ev": list}).to_string(),
    )
}

pub fn map_page(app: &App, q: &HashMap<String, String>) -> Resp {
    match map_content(app, q, "/map", false) {
        MapOut::Resp(r) => r,
        MapOut::Body(body, head) => page_head("map", tx("Karte"), &body, true, &head),
    }
}

pub enum MapOut {
    /// Fertige Antwort (nur das SVG-Fragment für das kleine JavaScript).
    Resp(Resp),
    /// Rumpf und `<head>`-Zusatz, in eine Seite einzubetten.
    Body(String, String),
}

/// Karte mit allen Funktionen. `path` ist die Seite, auf der sie steht (`/map` oder `/start`): Alle Links der Karte
/// (Zeitraum, Zoom, Auswahl) führen dorthin zurück.
pub fn map_content(app: &App, q: &HashMap<String, String>, path: &str, embedded: bool) -> MapOut {
    use crate::worldmap::{Client, Scene, Target, View, render};
    let hours: u64 = if q.get("h").map(String::as_str) == Some("1") {
        1
    } else {
        24
    };
    let live = q.get("live").map(String::as_str) == Some("1");
    let now = now_secs();
    let num_q = |k: &str| {
        q.get(k)
            .and_then(|v| v.parse::<f32>().ok())
            .filter(|v| v.is_finite())
    };
    let bw = num_q("bw").unwrap_or(980.0).clamp(280.0, 2400.0);
    let mut view = match (num_q("w"), num_q("cx"), num_q("cy")) {
        (Some(w), Some(lon), Some(lat)) => View::centered(lon, lat, w),
        _ => View::world(),
    };
    let mine = map_devices(app);
    let allowed = |d: &str| mine.as_ref().is_none_or(|m| m.contains(d));
    // Geräte von Nutzern, die ihr Log nicht freigegeben haben: Der Admin sieht davon keine Domains.
    let snap = app.store.snapshot();
    let open = |e: &crate::geo::Ev| {
        e.device
            .as_deref()
            .is_none_or(|d| mine.is_some() || snap.admin_sees_device(d))
    };
    let sel_dev = q
        .get("dev")
        .filter(|d| !d.is_empty() && allowed(d))
        .map(String::as_str);
    let sel_tgt = q.get("ort").filter(|d| !d.is_empty()).map(String::as_str);
    let sel_server = q.get("server").map(String::as_str) == Some("1");

    let mut body = if embedded {
        txh("<h2>Karte</h2>")
    } else {
        txh("<div class=\"row\"><h1>Karte</h1></div>")
    };
    body.push_str(&txh("<p class=\"mute\">Von deinen Geräten über den Ostrich-Server zu den Servern, die sie erreichen. Geblockte Anfragen haben keinen Standort, denn Ostrich löst sie nicht auf.</p>"));
    if !app.geo.loaded() {
        body.push_str(&txh("<p class=\"notice\">Die Standort-Datenbank wird geladen. Das dauert beim ersten Mal etwas. Lade die Seite gleich neu.</p>"));
    }

    // Daten
    let ev: Vec<_> = app
        .geo
        .events_since(now, hours * 3600)
        .into_iter()
        .filter(|e| mine.is_none() || e.device.as_deref().is_some_and(&allowed))
        .filter(|e| open(e))
        .collect();
    let mut tmap: HashMap<String, Target> = HashMap::new();
    for e in &ev {
        let t = tmap.entry(e.target.key()).or_insert_with(|| Target {
            key: e.target.key(),
            label: e.target.label(),
            lat: e.target.lat,
            lon: e.target.lon,
            n: 0,
            age: u64::MAX,
        });
        t.n += 1;
        t.age = t.age.min(now.saturating_sub(e.t));
    }
    let mut targets: Vec<Target> = tmap.into_values().collect();
    targets.sort_by(|a, b| b.n.cmp(&a.n).then(a.key.cmp(&b.key)));
    let mut clients: Vec<Client> = vec![];
    if app.log.mode() != crate::querylog::LogMode::Aus {
        let mut raw = app.geo.clients();
        raw.sort_by(|a, b| a.0.cmp(&b.0));
        for (dev, loc, t) in raw {
            if t + hours * 3600 < now || !allowed(&dev) {
                continue;
            }
            let age = now.saturating_sub(t);
            match clients
                .iter_mut()
                .find(|c| c.city == loc.city && c.lat == loc.lat && c.lon == loc.lon)
            {
                Some(c) => {
                    c.labels.push(snap.device_label(&dev));
                    c.names.push(dev);
                    c.age = c.age.min(age);
                }
                None => clients.push(Client {
                    labels: vec![snap.device_label(&dev)],
                    names: vec![dev],
                    city: loc.city.clone(),
                    lat: loc.lat,
                    lon: loc.lon,
                    coarse: loc.city.is_empty(),
                    age,
                }),
            }
        }
    }
    let server = app.geo.server();

    // Ausgewählte Geräte oder Orte: Ausschnitt bei Bedarf passend setzen ist Sache des Nutzers (Zoom-Links).
    let sel = match (sel_dev, sel_tgt) {
        (Some(d), _) => format!("&amp;dev={}", crate::worldmap::urlenc(d)),
        (_, Some(o)) => format!("&amp;ort={}", crate::worldmap::urlenc(o)),
        _ if sel_server => "&amp;server=1".to_string(),
        _ => String::new(),
    };
    let lv = if live { "&amp;live=1" } else { "" };
    let mk = |v: View, with_sel: bool| {
        let view_q = if v == View::world() {
            String::new()
        } else {
            let (lon, lat) = v.center();
            format!("&amp;w={:.0}&amp;cx={lon:.2}&amp;cy={lat:.2}", v.w)
        };
        format!(
            "{path}?h={hours}{lv}{view_q}&amp;bw={bw:.0}{}",
            if with_sel { sel.as_str() } else { "" }
        )
    };
    let base = mk(view, false);

    // Fragment für das kleine JavaScript: nur das SVG.
    let scene = Scene {
        view,
        bw,
        server: server.as_ref().map(|s| (s.name.as_str(), s.lat, s.lon)),
        targets: &targets,
        clients: &clients,
        sel_dev,
        sel_target: sel_tgt,
        link: &base,
    };
    if !embedded && q.get("frag").map(String::as_str) == Some("1") {
        return MapOut::Resp(crate::admin::resp(
            hyper::StatusCode::OK,
            "text/html; charset=utf-8",
            render(&scene),
        ));
    }

    let tlink = |h: u64, l: bool, text: &str| {
        let cur = if h == hours && l == live {
            " aria-current=\"page\""
        } else {
            ""
        };
        let view_q = if view == View::world() {
            String::new()
        } else {
            let (lon, lat) = view.center();
            format!("&amp;w={:.0}&amp;cx={lon:.2}&amp;cy={lat:.2}", view.w)
        };
        format!(
            "<a href=\"{path}?h={h}{}{view_q}&amp;bw={bw:.0}{sel}\"{cur}>{text}</a>",
            if l { "&amp;live=1" } else { "" }
        )
    };
    body.push_str(&format!(
        "<p class=\"meta\">{t1} {} · {} · {}</p>",
        tlink(1, false, tx("1 Std")),
        tlink(24, false, tx("24 Std")),
        tlink(
            hours,
            !live,
            if live {
                tx("Live aus")
            } else {
                tx("Live an (jede Anfrage)")
            }
        )
        .replace(" aria-current=\"page\"", ""),
        t1 = tx("Zeitraum:")
    ));
    // Zoom ohne JavaScript: Links
    let (slon, slat) = server
        .as_ref()
        .map(|s| (s.lon, s.lat))
        .unwrap_or((10.0, 50.0));
    let mut zb = format!(
        "<a class=\"btn sm\" href=\"{}\">[ + ]</a><a class=\"btn sm\" href=\"{}\">[ − ]</a><a class=\"btn sm\" href=\"{}\">{t1}</a><a class=\"btn sm\" href=\"{}\">{t2}</a><a class=\"btn sm\" href=\"{}\">[ Server ]</a>",
        mk(view.zoomed(1.25), true),
        mk(view.zoomed(1.0 / 1.25), true),
        mk(View::world(), true),
        mk(View::centered(12.0, 50.0, 420.0), true),
        mk(View::centered(slon, slat, 150.0), true),
        t1 = tx("[ Welt ]"),
        t2 = tx("[ Europa ]"),
    );
    if view != View::world() {
        for (t, dx, dy) in [
            ("◄", -0.4, 0.0),
            ("▲", 0.0, -0.4),
            ("▼", 0.0, 0.4),
            ("►", 0.4, 0.0),
        ] {
            zb.push_str(&format!(
                "<a class=\"btn sm\" href=\"{}\" aria-label=\"{t1}\">[ {t} ]</a>",
                mk(view.panned(dx, dy), true),
                t1 = tx("verschieben")
            ));
        }
    }
    view = view.clamp();
    body.push_str(&format!("<p class=\"zoombar\">{zb}</p>"));
    body.push_str(&format!(
        "<div class=\"mapbox\" id=\"mapc\" data-live=\"{}\">{}</div>",
        u8::from(live),
        render(&scene)
    ));
    body.push_str(&format!("<p class=\"meta legend\">{t1}</p><details class=\"meta\"><summary>{t2}</summary><p>{t3} {}{t4}</p></details>", esc(server.as_ref().map_or(tx("unbekannt"), |s| tx(s.source))), t1 = tx("● Server &nbsp;■ Gerät &nbsp;○ Anfrage &nbsp;• Antwort &nbsp;━ aktiv &nbsp;┅ inaktiv"), t2 = tx("Mehr"), t3 = tx("Server-Standort:"), t4 = tx(". Ring = Anfrage auf dem Weg zum Ziel, Punkt = Antwort auf dem Rückweg (aus dem Cache nur bis zum Server). Linie durchgezogen: in den letzten 5 Minuten aktiv, gestrichelt und blasser: länger her. Gerätestandorte kommen aus der Client-IP und nur bei eingeschaltetem Log. Mobilfunk ist oft nur grob (bei reinem Landtreffer gestrichelter Kreis), Geräte im lokalen Netz haben keinen Standort. Geblockte Anfragen haben keinen Zielstandort.")));
    if server.is_none() && app.geo.loaded() {
        body.push_str(&txh("<p class=\"notice\">Der Server-Standort ist unbekannt. Setze <code>public_host</code> oder <code>server_lat</code> und <code>server_lon</code> in der Konfiguration.</p>"));
    }

    // Panels
    if let Some(dev) = sel_dev {
        let log_ev: Vec<_> = app
            .log
            .recent(usize::MAX)
            .into_iter()
            .filter(|e| e.device.as_deref() == Some(dev))
            .collect();
        let blocked = log_ev.iter().filter(|e| e.blocked).count() as u64;
        let allowed = log_ev.len() as u64 - blocked;
        let last = log_ev
            .first()
            .map(|e| ago(now.saturating_sub(e.ts)))
            .unwrap_or_else(|| "–".into());
        body.push_str(&format!("<div class=\"panel\"><div class=\"row\"><h2>{}</h2><a class=\"btn sm\" href=\"{}\">{t1}</a></div>", esc(&app.store.snapshot().device_label(dev)), mk(view, false), t1 = tx("[ Schließen ]")));
        if let Some(c) = clients.iter().find(|c| c.names.iter().any(|n| n == dev))
            && c.names.len() > 1
        {
            body.push_str("<p class=\"zoombar\">");
            for (n, l) in c.names.iter().zip(&c.labels) {
                body.push_str(&format!(
                    "<a class=\"btn sm\" href=\"{}&amp;dev={}\">[ {} ]</a>",
                    mk(view, false),
                    crate::worldmap::urlenc(n),
                    esc(l)
                ));
            }
            body.push_str("</p>");
        }
        body.push_str(&counters(&[
            (num(log_ev.len() as u64), tx("Anfragen im Log")),
            (num(blocked), tx("Geblockt")),
            (pct(blocked, log_ev.len() as u64), tx("Block-Rate")),
            (last, tx("Zuletzt aktiv")),
        ]));
        body.push_str(&rank(
            tx("Meist geblockte Domains"),
            &named(top_by(
                log_ev.iter().filter(|e| e.blocked).map(|e| e.qname.clone()),
                5,
            )),
            blocked,
        ));
        body.push_str(&rank(
            tx("Meist erlaubte Domains"),
            &named(top_by(
                log_ev
                    .iter()
                    .filter(|e| !e.blocked)
                    .map(|e| e.qname.clone()),
                5,
            )),
            allowed,
        ));
        let mine: Vec<_> = ev
            .iter()
            .filter(|e| e.device.as_deref() == Some(dev))
            .collect();
        body.push_str(&rank(
            tx("Ziele nach Ort"),
            &named(top_by(mine.iter().map(|e| e.target.label()), 5)),
            mine.len() as u64,
        ));
        if let Some(c) = clients.iter().find(|c| c.names.iter().any(|n| n == dev)) {
            body.push_str(&format!(
                "<p class=\"meta\">{t1} {}{}{t2}</p>",
                if c.city.is_empty() {
                    tx("nur Land bekannt").to_string()
                } else {
                    esc(&c.city)
                },
                if c.coarse { tx(" (grob)") } else { "" },
                t1 = tx("Standort:"),
                t2 = tx(", aus der Client-IP.")
            ));
        } else {
            body.push_str(&txh("<p class=\"meta\">Kein Standort: lokale Adresse, Log aus oder noch nicht gesehen.</p>"));
        }
        body.push_str(&format!(
            "<p><a class=\"btn\" href=\"/log?geraet={}\">{t1}</a></p></div>",
            crate::worldmap::urlenc(dev),
            t1 = tx("[ Im Log zeigen ]")
        ));
    } else if sel_server {
        if let Some(m) = &mine {
            let place = server.as_ref().map_or_else(
                || tx("Standort unbekannt.").to_string(),
                |s| txf("Standort: {0}.", &[&esc(&s.name)]),
            );
            body.push_str(&server_panel_member(app, now, &mk(view, false), &place, m));
        } else {
            body.push_str(&server_panel(app, now, &mk(view, false)));
        }
    } else if let Some(key) = sel_tgt {
        let mine: Vec<_> = ev.iter().filter(|e| e.target.key() == key).collect();
        let label = mine
            .first()
            .map(|e| e.target.label())
            .unwrap_or_else(|| key.split('|').next().unwrap_or("").to_string());
        let cc = key.rsplit('|').next().unwrap_or("");
        let country = crate::countries::lookup(cc).map(|c| c.0).unwrap_or(cc);
        let domains: std::collections::HashSet<_> = mine.iter().map(|e| e.domain.clone()).collect();
        let devs: std::collections::HashSet<_> =
            mine.iter().filter_map(|e| e.device.clone()).collect();
        let last = mine
            .last()
            .map(|e| ago(now.saturating_sub(e.t)))
            .unwrap_or_else(|| "–".into());
        body.push_str(&format!("<div class=\"panel\"><div class=\"row\"><h2>{} ({})</h2><a class=\"btn sm\" href=\"{}\">{t1}</a></div>", esc(&label), esc(country), mk(view, false), t1 = tx("[ Schließen ]")));
        body.push_str(&counters(&[
            (num(mine.len() as u64), tx("Anfragen")),
            (num(domains.len() as u64), tx("Domains")),
            (num(devs.len() as u64), tx("Geräte")),
            (last, tx("Zuletzt")),
        ]));
        body.push_str(&rank(
            tx("Hier aufgelöste Domains"),
            &named(top_by(mine.iter().map(|e| e.domain.to_string()), 10)),
            mine.len() as u64,
        ));
        let dev_snap = app.store.snapshot();
        body.push_str(&rank(
            tx("Angefragt von"),
            &named(top_by(
                mine.iter().map(|e| {
                    e.device.as_deref().map_or_else(
                        || tx("(ohne Namen)").to_string(),
                        |d| dev_snap.device_label(d),
                    )
                }),
                5,
            )),
            mine.len() as u64,
        ));
        body.push_str(&txh("<p class=\"meta\">Der Ort kommt aus der IP des Zielservers. Bei CDNs ist das der nächste Knoten, nicht der Firmensitz.</p></div>"));
    }

    // Länder
    let located = ev.len() as u64;
    let blocked_today = match &mine {
        None => app.stats.summary(now, 1).blocked,
        Some(m) => app
            .stats
            .devices(now, 1)
            .iter()
            .filter(|(n, _)| m.contains(n.as_str()))
            .map(|(_, a)| a.blocked)
            .sum(),
    };
    body.push_str(&format!(
        "<p class=\"mute\">{} {t1} {} {t2}</p><h2>{t3}</h2>",
        num(located),
        num(blocked_today),
        t1 = tx("Anfragen mit Standort ·"),
        t2 = tx("geblockt heute (ohne Standort)"),
        t3 = tx("Länder")
    ));
    let by_cc = top_by(ev.iter().map(|e| e.target.cc_str().to_string()), 15);
    if by_cc.is_empty() {
        body.push_str(&txh(
            "<p class=\"notice\">Noch keine Anfragen mit Standort.</p>",
        ));
    } else {
        let max = by_cc.first().map(|c| c.1).unwrap_or(1).max(1);
        body.push_str(&txh("<table><tr><th>Platz</th><th>Land</th><th>Anfragen</th><th class=\"hide-s\"></th></tr>"));
        for (i, (cc, n)) in by_cc.iter().enumerate() {
            let name = crate::countries::lookup(cc)
                .map(|c| c.0)
                .unwrap_or(cc.as_str());
            body.push_str(&format!(
                "<tr><td>{:02}</td><td>{}</td><td>{}</td><td class=\"hide-s\"><progress max=\"{max}\" value=\"{n}\"></progress></td></tr>",
                i + 1,
                esc(name),
                num(*n)
            ));
        }
        body.push_str("</table>");
    }
    if live {
        body.push_str(&txh(
            "<h2>Zuletzt</h2><table><tr><th>Zeit</th><th>Domain</th><th>Ort</th></tr>",
        ));
        for e in app
            .geo
            .recent(64)
            .into_iter()
            .filter(|e| mine.is_none() || e.device.as_deref().is_some_and(&allowed))
            .filter(|e| open(e))
            .take(8)
        {
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                time_string(e.t),
                esc(&e.domain),
                esc(&e.target.label())
            ));
        }
        body.push_str("</table>");
    }
    body.push_str(&txh("<p class=\"mute\">Standortdaten: <a href=\"https://db-ip.com\">IP Geolocation by DB-IP</a> (CC BY 4.0). Karte: Natural Earth (Public Domain).</p>"));
    body.push_str("<script src=\"/static/map.js\" defer></script>");
    let head = if live {
        "<noscript><meta http-equiv=\"refresh\" content=\"5\"></noscript>"
    } else {
        ""
    };
    MapOut::Body(body, head.to_string())
}

pub(crate) fn radios(name: &str, current: &str, opts: &[(&str, &str)]) -> String {
    let items: String = opts
        .iter()
        .map(|(v, l)| format!("<label class=\"radio\"><input type=\"radio\" name=\"{name}\" value=\"{v}\"{}><span>{l}</span></label>", if *v == current { " checked" } else { "" }))
        .collect();
    // Kurze Beschriftungen bleiben auch am Handy nebeneinander, lange stehen untereinander.
    let short = if opts.iter().all(|(_, l)| l.chars().count() <= 10) {
        " short"
    } else {
        ""
    };
    format!("<div class=\"seg{short}\" role=\"radiogroup\">{items}</div>")
}

/// Port-Teil (`:8443` oder leer) der öffentlichen DoH-Adresse. Standardports entfallen.
pub(crate) fn public_port_part(listen: &str, public_port: u16, tls: bool) -> String {
    let default_port: u16 = if tls { 443 } else { 80 };
    let port = if public_port != 0 {
        public_port
    } else {
        // Automatisch: Der interne Port zählt nur, wenn Ostrich auf allen Adressen lauscht. Bei einer
        // bestimmten Adresse (z. B. 127.0.0.1 oder dem Docker-Netz) sitzt ein Reverse-Proxy davor.
        let (ip, p) = listen.rsplit_once(':').unwrap_or(("", ""));
        let open = matches!(ip.trim_matches(['[', ']']), "0.0.0.0" | "::" | "");
        if open {
            p.parse().unwrap_or(default_port)
        } else {
            default_port
        }
    };
    if port == default_port {
        String::new()
    } else {
        format!(":{port}")
    }
}

/// Öffentlicher Hostname, falls einer eingestellt ist (`public_host`, sonst ACME- oder DoT-Domain).
fn public_host(app: &App) -> Option<&str> {
    let c = &app.cfg;
    [&c.public_host, &c.acme_domain, &c.dot_domain]
        .into_iter()
        .find(|h| !h.is_empty())
        .map(String::as_str)
}

/// `https://host[:port]` (oder `http://`), wenn ein öffentlicher Host bekannt ist.
pub(crate) fn known_base(app: &App) -> Option<String> {
    let c = &app.cfg;
    let host = public_host(app)?;
    let tls = c.tls_cert.is_some() || !c.acme_domain.is_empty();
    let port = public_port_part(&c.listen, c.public_port, tls);
    Some(format!(
        "{}://{host}{port}",
        if tls { "https" } else { "http" }
    ))
}

/// Wie `known_base`, mit Platzhalter, solange kein Host bekannt ist.
pub(crate) fn public_base(app: &App) -> String {
    known_base(app).unwrap_or_else(|| {
        let c = &app.cfg;
        let tls = c.tls_cert.is_some() || !c.acme_domain.is_empty();
        format!(
            "{}://{}{}",
            if tls { "https" } else { "http" },
            tx("dein.host"),
            public_port_part(&c.listen, c.public_port, tls)
        )
    })
}

pub(crate) fn doh_address(app: &App, slug: &str, device: &str) -> String {
    format!("{}/dns-query/{slug}/{device}", public_base(app))
}

/// DoT-Hostname `<gerät>--<schlüssel>.<dot_domain>`, nur wenn DoT konfiguriert ist.
pub(crate) fn dot_hostname(app: &App, slug: &str, device: &str) -> Option<String> {
    let c = &app.cfg;
    (!c.dot_listen.is_empty() && !c.dot_domain.is_empty())
        .then(|| format!("{device}--{slug}.{}", c.dot_domain))
}

/// DoQ-Adresse `<gerät>--<schlüssel>.<dot_domain>` mit Port, nur wenn DoQ konfiguriert ist (nutzt `dot_domain`).
pub(crate) fn doq_address(app: &App, slug: &str, device: &str) -> Option<String> {
    let c = &app.cfg;
    (!c.doq_listen.is_empty() && !c.dot_domain.is_empty()).then(|| {
        let host = format!("{device}--{slug}.{}", c.dot_domain);
        match c.doq_listen.rsplit_once(':') {
            Some((_, p)) if p != "853" => format!("quic://{host}:{p}"),
            _ => format!("quic://{host}"),
        }
    })
}

/// iOS-Konfigurationsprofil (verschlüsseltes DNS über HTTPS) für ein Gerät. `None` ohne TLS oder bei
/// ungültigem Gerätenamen: iOS nimmt nur HTTPS.
pub fn mobileconfig(app: &App, key: &str, device: &str) -> Option<String> {
    let tls = app.cfg.tls_cert.is_some() || !app.cfg.acme_domain.is_empty();
    if !tls || !crate::ident::valid_label(device, 32) {
        return None;
    }
    let url = doh_address(app, key, device);
    let uuid = |tag: &str| {
        let d = ring::digest::digest(
            &ring::digest::SHA256,
            format!("ostrich|{tag}|{device}|{url}").as_bytes(),
        );
        let h: String = d.as_ref()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    };
    let id = format!("org.ostrich.dns.{device}");
    Some(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadIdentifier</key><string>{id}</string>
  <key>PayloadUUID</key><string>{u1}</string>
  <key>PayloadDisplayName</key><string>Ostrich DNS ({dev})</string>
  <key>PayloadDescription</key><string>Verschlüsseltes DNS mit Werbefilter</string>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadIdentifier</key><string>{id}.dns</string>
      <key>PayloadUUID</key><string>{u2}</string>
      <key>PayloadDisplayName</key><string>Ostrich DNS</string>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key><string>HTTPS</string>
        <key>ServerURL</key><string>{url}</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>
"#,
        id = esc(&id),
        u1 = uuid("a"),
        u2 = uuid("b"),
        dev = esc(&app.store.snapshot().device_label(device)),
        url = esc(&url),
    ))
}

pub fn settings_page(app: &App, q: &HashMap<String, String>) -> Resp {
    let msg = match q.get("m").map(String::as_str) {
        Some("ok") => tx("Passwort geändert. Andere Sitzungen wurden abgemeldet."),
        Some("alt") => tx("Das alte Passwort stimmt nicht."),
        Some("kurz") => tx("Das neue Passwort braucht mindestens 10 Zeichen."),
        Some("gleich") => tx("Die beiden neuen Passwörter sind verschieden."),
        Some("fehler") => tx("Speichern fehlgeschlagen. Ist das Datenverzeichnis beschreibbar?"),
        Some("eingabe") => tx("Ungültige Eingabe."),
        Some("gespeichert") => tx("Gespeichert."),
        Some("geloescht") => tx("Gelöscht."),
        Some("up_url") => tx(
            "Nichts gespeichert: Eine Upstream-Adresse ist ungültig (https:// mit öffentlichem Host oder dns://host:port).",
        ),
        Some("up_test") => {
            tx("Nichts gespeichert: Die Testanfrage an den Upstream ist fehlgeschlagen.")
        }
        Some("up_test_fb") => {
            tx("Nichts gespeichert: Die Testanfrage an das Ausweichziel ist fehlgeschlagen.")
        }
        Some("rotiert") => tx("Neuer Pfad ist aktiv. Der alte gilt noch 7 Tage."),
        _ => "",
    };
    let mut b = txh("<div class=\"row\"><h1>Einstellungen</h1></div>");
    if !msg.is_empty() {
        b.push_str(&format!("<p class=\"notice\">{msg}</p>"));
    }
    let blk = app.live.block_response();
    let mut f = String::from("<form method=\"post\" action=\"/settings/save\" class=\"saveform\">");
    f.push_str(&format!(
        "<h2>{t1}</h2><div class=\"fields\">{}</div><p class=\"mute\">{t2}</p>",
        radios(
            "value",
            blk.as_str(),
            &[
                ("nxdomain", tx("Gibt es nicht (NXDOMAIN)")),
                ("null", tx("Leere Adresse (0.0.0.0)")),
                ("refused", tx("Verweigert"))
            ]
        ),
        t1 = tx("Antwort bei geblockter Domain"),
        t2 = tx("Empfohlen: „Gibt es nicht“. Apps geben dann am schnellsten auf.")
    ));
    f.push_str(&format!(
        "<h2>Log</h2><div class=\"fields cols\"><fieldset><legend>{t1}</legend>{}</fieldset><fieldset><legend>{t2}</legend>{}</fieldset></div>",
        radios("mode", app.log.mode().as_str(), &[("alles", tx("Alles")), ("geblockt", tx("Nur Geblocktes")), ("aus", tx("Aus"))]),
        radios("days", &app.live.retention_days().to_string(), &[("1", tx("1 Tag")), ("7", tx("7 Tage")), ("30", tx("30 Tage"))]), t1 = tx("Umfang"), t2 = tx("Aufbewahrung")
    ));
    f.push_str(&format!(
        "<h2>{t1}</h2><div class=\"fields\">{}</div><p class=\"mute\">{t2}</p>",
        radios("map", if app.geo.enabled() { "an" } else { "aus" }, &[("an", tx("An")), ("aus", tx("Aus"))]), t1 = tx("Karte"), t2 = tx("An: Ostrich schlägt zu jeder erlaubten Antwort die Stadt des Servers nach. Dazu lädt Ostrich einmal im Monat die Städte-Datenbank von DB-IP herunter (etwa 130 MB) und hält sie im Speicher (geschätzt 100 bis 200 MB). Aus: keine Datenbank im Speicher, und der Reiter „Karte“ verschwindet.")
    ));
    f.push_str(&upstream_fields(app));
    f.push_str(&txh(
        "<div class=\"savebar\"><button class=\"btn\">[ Speichern ]</button></div></form>",
    ));
    b.push_str(&f);

    if app.cfg.tls_cert.is_some() || !app.cfg.acme_domain.is_empty() {
        b.push_str(&txh("<h2>Gerät einrichten</h2><p class=\"mute\">Anleitung mit deiner DoH-Adresse für iPhone, Android, Windows, Linux und Browser.</p><p><a class=\"btn\" href=\"/setup\">[ Gerät einrichten ]</a></p>"));
    }
    let slug = app.live.slugs().current.clone();
    if app.live.legacy_on() {
        b.push_str(&format!(
        "<h2 class=\"danger\">{t1}</h2><p class=\"mute\">{t2}</p><table><tr><td>{t3}</td><td><code>{}</code></td></tr>",
        esc(&doh_address(app, &slug, "handy")), t1 = tx("Altzugang"), t2 = tx("Wer diese Adresse kennt, kann Ostrich mitbenutzen. Rotiere sie, wenn du ihr Abfließen vermutest. Der alte Pfad gilt danach noch 7 Tage."), t3 = tx("DoH-Adresse")
    ));
        if let Some(h) = dot_hostname(app, &slug, "handy") {
            b.push_str(&format!(
                "<tr><td>{t1}</td><td><code>{}</code></td></tr>",
                esc(&h),
                t1 = tx("DoT-Hostname")
            ));
        }
        b.push_str(&txh("<tr><td colspan=\"2\" class=\"mute\">Beispiele für das Gerät „handy“. Den Namen ersetzt du pro Gerät.</td></tr>"));
        b.push_str("</table>");
        if q.get("rotate").map(String::as_str) == Some("1") {
            b.push_str(&txh("<p class=\"notice\"><strong>Achtung:</strong> Neuen Pfad erzeugen? Alle Geräte brauchen danach die neue Adresse. Das Internet auf Geräten mit dem alten Pfad geht nach 7 Tagen nicht mehr.</p><form method=\"post\" action=\"/settings/rotate\" class=\"fields\"><button class=\"btn\">[ Pfad rotieren ]</button> <a href=\"/settings\">Abbrechen</a></form>"));
        } else {
            b.push_str(&txh(
                "<p><a class=\"btn\" href=\"/settings?rotate=1\">[ Pfad rotieren ]</a></p>",
            ));
        }
        b.push_str(&txh("<p class=\"mute\">Der Schlüssel steckt bei DoH im Pfad und bei DoT im Hostnamen. Beide wechseln zusammen. Port 53 gehört nie offen ins Netz.</p>"));
    }

    b.push_str(&format!("<h2>Version</h2><p class=\"mute\">{t1}{} {t2} {} · <a href=\"https://github.com/0b-ivan/ostrich/blob/main/CHANGELOG.md\" rel=\"noopener\">{t3}</a></p>", crate::VERSION, crate::COMMIT, t1 = tx("Ostrich v"), t2 = tx("· Build"), t3 = tx("Änderungsprotokoll")));
    b.push_str(&txh("<h2 class=\"danger\">Daten</h2><p class=\"mute\">Statistik und Verlauf löschen. Einstellungen, Regeln, Listen, Geräte und Schlüssel bleiben. Das ist kein Werksreset.</p><div class=\"actions\"><a class=\"btn\" href=\"/data/confirm?action=stats\">[ Statistik zurücksetzen ]</a><a class=\"btn\" href=\"/data/confirm?action=all\">[ Alle meine Daten löschen ]</a></div>"));

    b.push_str(&txh("<h2 class=\"danger\">Passwort ändern</h2><form method=\"post\" action=\"/settings/password\" class=\"fields\"><label>Altes Passwort<input name=\"old\" type=\"password\" autocomplete=\"current-password\" required></label><label>Neues Passwort<input name=\"new\" type=\"password\" autocomplete=\"new-password\" minlength=\"10\" required></label><label>Wiederholen<input name=\"again\" type=\"password\" autocomplete=\"new-password\" minlength=\"10\" required></label><button class=\"btn\">[ Ändern ]</button></form>"));
    let c = &app.cfg;
    b.push_str(&format!(
        "<h2>{t1}</h2><table><tr><td>Cache</td><td>{} {t2}</td></tr><tr><td>{t3}</td><td>{} {t4}</td></tr><tr><td>{t5}</td><td>{t6} {} {t7}</td></tr></table><p class=\"mute\">{t8}</p>",
        c.cache_size, c.serve_stale_hours, c.list_update_hours, t1 = tx("Betrieb"), t2 = tx("Einträge max."), t3 = tx("Veraltet liefern"), t4 = tx("Std."), t5 = tx("Listen-Update"), t6 = tx("alle"), t7 = tx("Std."), t8 = tx("Cache und Listen-Update stehen in der Konfigurationsdatei und gelten nach einem Neustart.")
    ));
    b.push_str(&services_block(app));
    page("settings", tx("Einstellungen"), &b, true)
}

/// Einstellungen: Dienste-Datenbank (Quelle, Stand) und KI-Einordnung (Zähler, Not-Aus).
fn services_block(app: &App) -> String {
    let c = &app.cfg;
    let mut b = format!("<h2>{}</h2>", tx("Dienste im Log"));
    let (own, cat) = (app.svc.label_count(), app.svc.catalog_len());
    let src = format!(
        "<a href=\"{}\" rel=\"noopener\">AdGuard companiesdb</a>",
        crate::services::ADGUARD_HOME
    );
    b.push_str(&format!(
        "<p class=\"mute\">{}</p>",
        if c.services_db {
            txf(
                "Das Log nennt zu vielen Domains Dienst, Firma und Zweck. Quellen: {0} eigene Beschriftungen und die Firmendaten der {1} (CC BY-SA 4.0) mit {2} Domains. Die Anzeige ändert keinen Filter.",
                &[&num(own as u64), &src, &num(cat as u64)],
            )
        } else {
            txf(
                "Das Log nennt zu {0} Domains Dienst, Firma und Zweck aus eigenen Beschriftungen. Die Firmendaten sind aus (`services_db = false`).",
                &[&num(own as u64)],
            )
        }
    ));
    let s = app.svc.ai.status(c);
    let set = app.svc.ai.settings();
    let row = |k: &str, v: String| format!("<tr><td>{k}</td><td>{v}</td></tr>");
    if s.configured {
        let state = if !s.running {
            tx("Gestoppt (Not-Aus)")
        } else if s.budget_stop {
            tx("Monatsbudget erreicht")
        } else if s.paused_secs > 0 {
            tx("Pausiert nach Fehlern")
        } else {
            tx("Läuft")
        };
        let mut t = String::new();
        t.push_str(&row(tx("KI-Einordnung"), esc(state)));
        t.push_str(&row(
            tx("Modell"),
            format!("{} · {}", esc(&s.model), esc(&s.host)),
        ));
        t.push_str(&row(
            tx("Token heute"),
            txf("{0} von {1}", &[&num(s.tokens_today), &num(s.tokens_limit)]),
        ));
        t.push_str(&row(tx("Token im Monat"), num(s.tokens_month)));
        t.push_str(&row(
            tx("Kosten heute"),
            esc(&crate::ai::dollars(s.cost_today)),
        ));
        let month = crate::ai::dollars(s.cost_month);
        t.push_str(&row(
            tx("Kosten im Monat"),
            if s.budget_global > 0.0 {
                txf("{0} von ${1}", &[&month, &format!("{}", s.budget_global)])
            } else {
                month
            },
        ));
        t.push_str(&row(
            tx("Anfragen heute"),
            txf(
                "{0} von {1}",
                &[
                    &num(u64::from(s.requests_today)),
                    &num(u64::from(s.requests_limit)),
                ],
            ),
        ));
        t.push_str(&row(tx("Fehler heute"), num(u64::from(s.errors_today))));
        t.push_str(&row(
            tx("Domains in der Warteschlange"),
            num(s.waiting as u64),
        ));
        t.push_str(&row(tx("Gespeicherte Einordnungen"), num(s.labels as u64)));
        if !s.last_error.is_empty() {
            t.push_str(&row(tx("Letzter Fehler"), esc(&s.last_error)));
        }
        b.push_str(&format!("<table>{t}</table>"));
        let btn = |action: &str, label: &str| {
            format!(
                "<form method=\"post\" action=\"/settings/ai\"><input type=\"hidden\" name=\"action\" value=\"{action}\"><button class=\"btn\">{label}</button></form>"
            )
        };
        b.push_str(&format!(
            "<div class=\"actions\">{}{}</div>",
            if s.running {
                btn("stop", tx("[ KI stoppen ]"))
            } else {
                btn("start", tx("[ KI wieder starten ]"))
            },
            btn("clear", tx("[ KI-Einordnungen löschen ]")),
        ));
    } else {
        b.push_str(&txh("<p class=\"mute\">KI-Einordnung: aus. Sie ordnet Domains ein, die keine Quelle kennt. Gesendet werden nur Domainnamen, die KI sperrt nie.</p>"));
    }
    // Einstellungen: An/Aus, Endpunkt, Modell, Grenzen, Budgets.
    let num_in = |name: &str, v: String, ph: &str| {
        format!(
            "<input name=\"{name}\" value=\"{}\" placeholder=\"{}\" inputmode=\"decimal\" size=\"8\">",
            esc(&v),
            esc(ph)
        )
    };
    let usd = |v: f64| {
        if v > 0.0 {
            format!("{v}")
        } else {
            String::new()
        }
    };
    let st = app.store.snapshot();
    let used = app.svc.ai.month_use();
    let mut users = String::new();
    let mut ids: Vec<&str> = vec![""];
    ids.extend(st.users.iter().map(|u| u.id.as_str()));
    for id in ids {
        let u = used.get(id).cloned().unwrap_or_default();
        let own = set.budgets.get(id).copied();
        let shown = if id.is_empty() {
            tx("Admin").to_string()
        } else {
            esc(id)
        };
        users.push_str(&format!(
            "<tr><td>{shown}</td><td class=\"w\">{}</td><td class=\"w\">{}</td><td>{}</td></tr>",
            num(u.tokens),
            crate::ai::dollars(u.micro),
            num_in(
                &format!("ub_{id}"),
                own.map(usd).unwrap_or_default(),
                &if id.is_empty() {
                    String::new()
                } else {
                    usd(set.budget_user)
                },
            ),
        ));
    }
    b.push_str(&format!(
        "<h3>{t_set}</h3><form method=\"post\" action=\"/settings/ai/save\" class=\"fields\">\
<label class=\"chk\"><input type=\"checkbox\" name=\"enabled\" value=\"1\"{chk}><span>{t_on}</span></label>\
<label>{t_url}<input name=\"url\" value=\"{url}\" placeholder=\"https://openrouter.ai/api/v1\"></label>\
<label>{t_model}<input name=\"model\" value=\"{model}\" placeholder=\"z. B. meta-llama/llama-3.3-70b-instruct:free\"></label>\
<label>{t_dt}{dt}</label><label>{t_dr}{dr}</label>\
<label>{t_bg}{bg}</label><label>{t_bu}{bu}</label>\
<table><tr><th>{t_u}</th><th class=\"w\">{t_tok}</th><th class=\"w\">{t_cost}</th><th>{t_bud}</th></tr>{users}</table>\
<button class=\"btn\">{t_save}</button></form>",
        t_set = tx("KI einrichten"),
        chk = if s.enabled { " checked" } else { "" },
        t_on = tx("KI-Einordnung einschalten"),
        t_url = tx("Endpunkt (OpenAI-kompatibel)"),
        url = esc(&set.url),
        t_model = tx("Modell"),
        model = esc(&set.model),
        t_dt = tx("Token pro Tag"),
        dt = num_in("daily_tokens", set.daily_tokens.map(|v| v.to_string()).unwrap_or_default(), &c.ai_daily_tokens.to_string()),
        t_dr = tx("Anfragen pro Tag"),
        dr = num_in("daily_requests", set.daily_requests.map(|v| v.to_string()).unwrap_or_default(), &c.ai_daily_requests.to_string()),
        t_bg = tx("Monatsbudget gesamt in $ (leer = ohne Grenze)"),
        bg = num_in("budget_global", usd(set.budget_global), ""),
        t_bu = tx("Monatsbudget je Nutzer in $ (Vorgabe, leer = ohne Grenze)"),
        bu = num_in("budget_user", usd(set.budget_user), ""),
        t_u = tx("Nutzer"),
        t_tok = tx("Token im Monat"),
        t_cost = tx("Kosten im Monat"),
        t_bud = tx("Eigenes Budget in $"),
        t_save = tx("[ KI-Einstellungen speichern ]"),
    ));
    let key_state = match s.key_src {
        crate::ai::KeySrc::Env => tx("aus der Umgebung (.env), hat Vorrang").to_string(),
        crate::ai::KeySrc::Ui => format!("{} {}", tx("gesetzt"), esc(&s.key_hint)),
        crate::ai::KeySrc::Toml => format!("{} {}", tx("aus ostrich.toml"), esc(&s.key_hint)),
        crate::ai::KeySrc::None => tx("nicht gesetzt").to_string(),
    };
    b.push_str(&format!(
        "<h3>{t_key}</h3><p class=\"mute\">{key_state}</p>\
<form method=\"post\" action=\"/settings/ai/key\" class=\"fields\"><label>{t_new}<input type=\"password\" name=\"key\" autocomplete=\"off\" required></label><button class=\"btn\">{t_s}</button></form>{del}\
<p class=\"mute\">{t_note}</p>",
        t_key = tx("OpenRouter-Schlüssel"),
        t_new = tx("Neuer Schlüssel"),
        t_s = tx("[ Schlüssel speichern ]"),
        del = if s.key_src == crate::ai::KeySrc::Ui {
            format!("<form method=\"post\" action=\"/settings/ai/key\"><input type=\"hidden\" name=\"delete\" value=\"1\"><button class=\"btn\">{}</button></form>", tx("[ Schlüssel löschen ]"))
        } else {
            String::new()
        },
        t_note = tx("Der Schlüssel liegt in einer Datei mit Rechten 0600 im Datenverzeichnis (nicht verschlüsselt, wie das SSO-Secret) und wird nie wieder angezeigt, nur die letzten vier Zeichen. Der Schlüssel aus .env (OSTRICH_AI_KEY) hat Vorrang."),
    ));
    b.push_str(&format!(
        "<p class=\"mute\">{}</p>",
        tx("Die KI bekommt nur registrierbare Domains (z. B. signal.org), nie Gerät, Zeit oder Nutzer, und nur von Geräten, deren Log du sehen darfst. Ihre Antworten sind Vermutungen, im Log mit „(KI)“ markiert. Sie ändern keinen Filter. Kosten meldet OpenRouter in US-Dollar. Sie werden dem Nutzer zugeschrieben, dessen Anfragen die Einordnung ausgelöst haben. Ist sein Monatsbudget aufgebraucht, werden seine neuen Domains nicht mehr eingeordnet, vorhandene Einordnungen sieht er weiter. Das Tageslimit gilt pro Tag (UTC), das Monatsbudget pro Kalendermonat (UTC).")
    ));
    b
}

/// Voreinstellungen für den Upstream (DoH).
pub const UPSTREAM_PRESETS: &[(&str, &str)] = &[
    ("quad9", "https://dns.quad9.net/dns-query"),
    (
        "cf-security",
        "https://security.cloudflare-dns.com/dns-query",
    ),
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("nextdns", "https://dns.nextdns.io"),
    ("unbound", "dns://127.0.0.1:5335"),
];

/// Beschriftung der Voreinstellungen in der Oberfläche.
pub const UPSTREAM_LABELS: [(&str, &str); 5] = [
    ("quad9", txk("Quad9 (filtert Schadseiten)")),
    (
        "cf-security",
        txk("Cloudflare Security (filtert Schadseiten)"),
    ),
    ("cloudflare", txk("Cloudflare (ohne Filter)")),
    ("nextdns", txk("NextDNS (ohne eigene Konfiguration)")),
    (
        "unbound",
        txk("Unbound (lokal, fragt selbst nach, kein Anbieter)"),
    ),
];

/// Kurzer Name eines Upstreams für die Anzeige der Kette (bekannte Voreinstellung, sonst der Host).
pub fn upstream_label(url: &str) -> String {
    let short = |k: &str| match k {
        "quad9" => "Quad9",
        "cf-security" => "Cloudflare Security",
        "cloudflare" => "Cloudflare",
        "nextdns" => "NextDNS",
        "unbound" => "Unbound",
        _ => "",
    };
    UPSTREAM_PRESETS
        .iter()
        .find(|(_, u)| *u == url)
        .map(|(k, _)| short(k).to_string())
        .unwrap_or_else(|| {
            url.trim_start_matches("https://")
                .trim_start_matches("dns://")
                .split('/')
                .next()
                .unwrap_or(url)
                .to_string()
        })
}

/// Auswahl eines Profils: Nummer (ab 1, für den Cache-Schlüssel) und Adresse. Nur feste Voreinstellungen,
/// nie eine frei eingegebene Adresse (sonst könnte jeder Nutzer den Server beliebige Ziele abfragen lassen).
pub fn preset_choice(key: &str) -> Option<(u8, String)> {
    UPSTREAM_PRESETS
        .iter()
        .position(|(k, _)| *k == key)
        .map(|i| (i as u8 + 1, UPSTREAM_PRESETS[i].1.to_string()))
}

pub fn preset_url(key: &str) -> Option<&'static str> {
    UPSTREAM_PRESETS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, u)| *u)
}

/// Zwei Zeilen: Upstream und Ausweichziel, je mit Auswahl und Zustand. Das Feld „Eigene Adresse“ steht direkt
/// unter der Auswahl und erscheint, wenn „Eigene Adresse“ gewählt ist (CSS, ohne Skript).
fn upstream_fields(app: &App) -> String {
    let st = app.upstream.status_full();
    let names = UPSTREAM_LABELS;
    let row = |title: &str, name: &str, cur: Option<&crate::upstream::TargetStatus>| {
        let preset = cur.and_then(|c| UPSTREAM_PRESETS.iter().find(|(_, u)| *u == c.url));
        let mut o = String::new();
        if name == "fb" {
            o.push_str(&format!(
                "<option value=\"\"{}>{t1}</option>",
                if cur.is_none() { " selected" } else { "" },
                t1 = tx("Keiner")
            ));
        }
        for (k, l) in names {
            let sel = preset.is_some_and(|(pk, _)| *pk == k);
            o.push_str(&format!(
                "<option value=\"{k}\"{}>{}</option>",
                if sel { " selected" } else { "" },
                tx(l)
            ));
        }
        let custom = cur.is_some() && preset.is_none();
        o.push_str(&format!(
            "<option value=\"eigen\"{}>{t1}</option>",
            if custom { " selected" } else { "" },
            t1 = tx("Eigene Adresse …")
        ));
        let val = if custom {
            cur.map(|c| c.url.as_str()).unwrap_or("")
        } else {
            ""
        };
        let state = match cur {
            None => txh("<span class=\"mute\">kein Ausweichziel</span>").clone(),
            Some(c) => {
                let mut t = vec![
                    if c.ok {
                        tx("erreichbar")
                    } else {
                        tx("zuletzt ausgefallen")
                    }
                    .to_string(),
                ];
                if let Some(ms) = c.ms {
                    t.push(format!("{ms} ms"));
                }
                if c.active {
                    t.push("aktiv".into());
                }
                format!(
                    "<span class=\"{}\">{}</span>",
                    if c.ok { "ok" } else { "down" },
                    t.join(" · ")
                )
            }
        };
        format!(
            "<div class=\"uprow\"><label>{title}<select name=\"{name}\">{o}</select></label><div class=\"upstate\">{state}</div><label class=\"upcustom\">{t1}<input name=\"{name}_url\" value=\"{}\" placeholder=\"{t2}\" maxlength=\"200\"></label></div>",
            esc(val),
            t1 = tx("Eigene Adresse"),
            t2 = tx("https://…/dns-query oder dns://host:port")
        )
    };
    format!(
        "<h2>Upstream</h2>{}{}<p class=\"mute\">{t1}</p>",
        row("Upstream", "up", st.first()),
        row(tx("Ausweichziel"), "fb", st.get(1)),
        t1 = tx(
            "DoH über https oder Klartext-DNS an einen lokalen Resolver (dns://host:port, z. B. Unbound). Jede Adresse wird beim Speichern getestet. Ein DoH-Anbieter sieht jede Domain, die du aufrufst."
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formatting() {
        assert_eq!(num(0), "0");
        assert_eq!(num(999), "999");
        assert_eq!(num(1234567), "1.234.567");
        assert_eq!(pct(1, 4), "25,0 %");
        assert_eq!(pct(0, 0), "0 %");
    }
}

#[cfg(test)]
mod adress_tests {
    use super::public_port_part;

    #[test]
    fn oeffentlicher_port() {
        // hinter Reverse-Proxy: gebundene Adresse ist nicht offen, Port entfällt
        assert_eq!(public_port_part("172.27.0.1:9453", 0, true), "");
        assert_eq!(public_port_part("127.0.0.1:8443", 0, true), "");
        // direkt erreichbar
        assert_eq!(public_port_part("0.0.0.0:8443", 0, true), ":8443");
        assert_eq!(public_port_part("[::]:8443", 0, true), ":8443");
        assert_eq!(public_port_part("0.0.0.0:443", 0, true), "");
        assert_eq!(public_port_part("0.0.0.0:80", 0, false), "");
        // ausdrücklich gesetzt gewinnt immer
        assert_eq!(public_port_part("0.0.0.0:9453", 443, true), "");
        assert_eq!(public_port_part("127.0.0.1:9453", 8443, true), ":8443");
    }
}
