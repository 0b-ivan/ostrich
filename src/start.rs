//! Startseite nach dem Login: Zustand in einem Satz, Zahlen von heute, eigene Geräte, offene Hinweise,
//! Schnellaktionen. Nutzer ohne Admin-Rechte sehen nur ihre Geräte und deren Zähler.
use crate::admin::{Resp, esc, view_state, who};
use crate::app::App;
use crate::i18n::{tx, txf, txh};
use crate::views::{ago, num, pct};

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

/// Ein Satz zum Zustand. Nur der Admin sieht Technik wie den Upstream.
fn status(app: &App, admin: bool) -> (bool, String) {
    if !admin {
        return (true, tx("Ostrich läuft.").into());
    }
    let up = app.upstream.status();
    let bad = up.iter().filter(|(_, ok)| !ok).count();
    if !up.is_empty() && bad == up.len() {
        (
            false,
            tx("Kein Upstream erreichbar. Anfragen ohne Cache-Treffer scheitern.").into(),
        )
    } else if bad > 0 {
        (
            false,
            tx("Ein Upstream antwortet nicht, Ostrich nutzt den Ausweichserver.").into(),
        )
    } else {
        (true, tx("Alles in Ordnung.").into())
    }
}

pub fn start_page(app: &App, q: &std::collections::HashMap<String, String>) -> Resp {
    let now = crate::querylog::now_secs();
    let admin = who().is_none();
    let st = view_state(app);
    let agg = app.stats.devices(now, 7);
    let today = app.stats.devices(now, 1);

    // Zahlen von heute: Admin = ganzer Server, Nutzer = nur eigene Geräte.
    let (total, blocked, ads) = if admin {
        let d = app.stats.summary(now, 1);
        (d.total, d.blocked, d.ads)
    } else {
        // Ersparnis aus den Profil-Zählern, wie in der Statistik. Die Zähler je Gerät fehlen für Geräte, die früher
        // unter anderem Namen liefen.
        let prof = app.stats.summary(now, 1).ads_prof;
        let ads = st
            .profiles
            .iter()
            .map(|p| prof.get(&p.id).copied().unwrap_or(0))
            .sum();
        let (q, b) = st.devices.iter().fold((0, 0), |a, d| {
            let x = today.get(&d.name).cloned().unwrap_or_default();
            (a.0 + x.q, a.1 + x.blocked)
        });
        (q, b, ads)
    };

    let (ok, sentence) = status(app, admin);
    let mut o = txh("<div class=\"row\"><h1>Start</h1></div>");
    o.push_str(&format!(
        "<p class=\"{}\">{}</p>",
        if ok { "mute" } else { "notice" },
        esc(&sentence)
    ));

    o.push_str("<div class=\"kpis\">");
    o.push_str(&kpi(&num(total), "", tx("Anfragen heute"), ""));
    o.push_str(&kpi(
        &num(blocked),
        "",
        tx("Geblockt"),
        &pct(blocked, total),
    ));
    let (sv, su, ssub) = if ads == 0 {
        (
            "–".to_string(),
            String::new(),
            tx("nur geschätzt").to_string(),
        )
    } else {
        let (lo, mid, hi) = crate::savings::estimate(ads);
        let t = crate::views::bytes_round(mid);
        let (a, b) = t.split_once(' ').unwrap_or((&t, ""));
        (
            format!("≈ {a}"),
            b.to_string(),
            txf(
                "Spanne {0}–{1}",
                &[
                    &crate::views::bytes_round(lo),
                    &crate::views::bytes_round(hi),
                ],
            ),
        )
    };
    o.push_str(&kpi(&sv, &su, tx("Gespart (geschätzt)"), &ssub));
    o.push_str("</div>");

    // Karte (nur wenn zentral aktiv), mit allen Funktionen; Nutzer sehen nur ihre Geräte.
    let mut head = String::new();
    if app.geo.enabled() && crate::geo::map_visible() {
        let mut mq = q.clone();
        mq.remove("frag");
        if let crate::views::MapOut::Body(b, h) =
            crate::views::map_content(app, &mq, "/start", true)
        {
            o.push_str(&b);
            head = h;
        }
    }

    // Geräte
    o.push_str(&txh("<h2>Meine Geräte</h2>"));
    if st.devices.is_empty() {
        o.push_str(&txh("<p class=\"notice\">Noch kein Gerät. Ohne Gerät kommen keine Anfragen an.</p><p><a class=\"btn\" href=\"/setup#neu\">[ Erstes Gerät anlegen ]</a></p>"));
    } else {
        let mut rows: Vec<_> = st
            .devices
            .iter()
            .map(|d| (d, agg.get(&d.name).map_or(0, |a| a.last)))
            .collect();
        rows.sort_by_key(|(_, last)| std::cmp::Reverse(*last));
        o.push_str(&txh(
            "<table class=\"devtab\"><tr><th>Gerät</th><th>Zuletzt gesehen</th><th>Stand</th></tr>",
        ));
        for (d, last) in rows.iter().take(8) {
            let (seen, stand) = if *last == 0 {
                (
                    tx("noch nie").to_string(),
                    txh("<a href=\"/setup\">Einrichtung fehlt</a>").clone(),
                )
            } else {
                (ago(now.saturating_sub(*last)), "eingerichtet".to_string())
            };
            o.push_str(&format!(
                "<tr><td class=\"nm\"><a href=\"/log?geraet={}\">{}</a></td><td>{seen}</td><td>{stand}</td></tr>",
                esc(&d.name),
                esc(&st.device_label(&d.name))
            ));
        }
        o.push_str("</table>");
        if rows.len() > 8 {
            o.push_str(&format!(
                "<p class=\"mute\">{t1} {} {t2} <a href=\"/setup\">{t3}</a></p>",
                rows.len() - 8,
                t1 = tx("und"),
                t2 = tx("weitere,"),
                t3 = tx("alle Geräte")
            ));
        }
    }

    // Offene Hinweise (Glocke)
    {
        let notes = crate::watch::notices_for(app, who().as_deref());
        if !notes.is_empty() {
            o.push_str(&txh("<h2>Hinweise</h2><ul class=\"plain\">"));
            for n in notes.iter().take(3) {
                o.push_str(&format!(
                    "<li><a href=\"/notices\">{}</a></li>",
                    esc(&n.title)
                ));
            }
            o.push_str("</ul>");
            if notes.len() > 3 {
                o.push_str(&format!(
                    "<p class=\"mute\">{t1} {} {t2} <a href=\"/notices\">{t3}</a></p>",
                    notes.len() - 3,
                    t1 = tx("und"),
                    t2 = tx("weitere,"),
                    t3 = tx("alle Hinweise")
                ));
            }
        }
    }

    // Schnellaktionen
    o.push_str(&txh("<h2>Schnellaktionen</h2><div class=\"actions\">"));
    o.push_str(&txh(
        "<a class=\"btn small\" href=\"/setup#neu\">[ Gerät hinzufügen ]</a>",
    ));
    o.push_str(&if admin {
        txh("<a class=\"btn small\" href=\"/rules\">[ Domain erlauben oder blocken ]</a>")
    } else {
        txh("<a class=\"btn small\" href=\"/profiles\">[ Meine Profile ]</a>")
    });
    o.push_str(&txh(
        "<a class=\"btn small\" href=\"/log\">[ Log öffnen ]</a>",
    ));
    o.push_str(&txh(
        "<a class=\"btn small\" href=\"/stats\">[ Statistik ]</a>",
    ));
    o.push_str("</div>");
    crate::admin::page_head("start", tx("Start"), &o, true, &head)
}
