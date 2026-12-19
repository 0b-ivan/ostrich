//! Seiten Statistik, Karte und Einstellungen.
use crate::admin::{esc, page, page_head, Mode, Resp};
use crate::app::App;
use crate::querylog::{now_secs, time_string};
use crate::stats::top;
use std::collections::HashMap;

fn num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(c);
    }
    out
}

fn pct(a: u64, b: u64) -> String {
    if b == 0 {
        "0 %".into()
    } else {
        format!("{:.1} %", a as f64 * 100.0 / b as f64).replace('.', ",")
    }
}

fn rank(title: &str, rows: &[(String, u64)], total: u64) -> String {
    let mut s = format!("<h2>{}</h2>", esc(title));
    if rows.is_empty() {
        s.push_str("<p class=\"mute\">Noch nichts.</p>");
        return s;
    }
    let max = rows.iter().map(|r| r.1).max().unwrap_or(1).max(1);
    s.push_str("<table><tr><th>Platz</th><th>Name</th><th>Anfragen</th><th class=\"hide-s\">Anteil</th><th></th></tr>");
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

pub fn stats_page(app: &App, q: &HashMap<String, String>, mode: Mode) -> Resp {
    let days: u64 = if q.get("tage").map(String::as_str) == Some("7") {
        7
    } else {
        1
    };
    let d = app.stats.summary(now_secs(), days);
    let sel = |n: u64| {
        if n == days {
            " aria-current=\"page\""
        } else {
            ""
        }
    };
    let mut body = format!(
        "<div class=\"row\"><h1>Statistik</h1><span class=\"meta\"><a href=\"/stats?tage=1\"{}>Heute</a> · <a href=\"/stats?tage=7\"{}>7 Tage</a></span></div><p class=\"mute\">Zahlen nach UTC-Tagen, alle 5 Minuten gesichert.</p>",
        sel(1),
        sel(7)
    );
    body.push_str("<div class=\"counters\">");
    for (n, l) in [
        (num(d.total), "Anfragen"),
        (num(d.blocked), "Geblockt"),
        (pct(d.blocked, d.total), "Block-Rate"),
        (
            pct(d.cache_hits, d.total.saturating_sub(d.blocked)),
            "Aus dem Cache",
        ),
        (num(d.upstream_errors), "Upstream-Fehler"),
    ] {
        body.push_str(&format!("<div class=\"counter\"><div class=\"big\">{n}</div><div class=\"meta\">{l}</div></div>"));
    }
    body.push_str("</div>");
    body.push_str(&rank(
        "Meist geblockte Domains",
        &top(&d.top_blocked, 10),
        d.blocked,
    ));
    body.push_str(&rank(
        "Meist erlaubte Domains",
        &top(&d.top_allowed, 10),
        d.total.saturating_sub(d.blocked),
    ));
    body.push_str(&rank("Geräte nach Anfragen", &top(&d.devices, 10), d.total));
    page("stats", "Statistik", &body, true, mode)
}

pub fn map_page(app: &App, q: &HashMap<String, String>, mode: Mode) -> Resp {
    let hours: u64 = if q.get("h").map(String::as_str) == Some("1") {
        1
    } else {
        24
    };
    let live = q.get("live").map(String::as_str) == Some("1");
    let now = now_secs();
    let mut body = String::from("<div class=\"row\"><h1>Karte</h1></div>");
    if !app.geo.enabled() {
        body.push_str("<p class=\"notice\">Die Karte ist aus. Es ist keine Standort-Datenbank geladen. <a href=\"/settings\">Einstellungen öffnen</a></p>");
        return page("map", "Karte", &body, true, mode);
    }
    body.push_str("<p class=\"mute\">Wo die Server stehen, die deine Geräte erreichen. Geblockte Anfragen haben keinen Standort, denn Ostrich löst sie nicht auf.</p>");
    if !app.geo.loaded() {
        body.push_str("<p class=\"notice\">Die Standort-Datenbank wird geladen. Das dauert beim ersten Mal etwas. Lade die Seite gleich neu.</p>");
    }
    let link = |h: u64, l: bool, text: &str| {
        let cur = if h == hours && l == live {
            " aria-current=\"page\""
        } else {
            ""
        };
        format!(
            "<a href=\"/map?h={h}{}\"{cur}>{text}</a>",
            if l { "&amp;live=1" } else { "" }
        )
    };
    body.push_str(&format!(
        "<p class=\"meta\">Zeitraum: {} · {} · {}</p>",
        link(1, false, "1 Std"),
        link(24, false, "24 Std"),
        link(
            hours,
            !live,
            if live {
                "Live aus"
            } else {
                "Live an (alle 5 s)"
            }
        )
        .replace(" aria-current=\"page\"", "")
    ));
    let counts = app.geo.counts(now, hours * 3600);
    let max = counts.iter().map(|c| c.1).max().unwrap_or(1).max(1);
    let mut svg = format!(
        "<svg viewBox=\"0 0 {} {}\" role=\"img\" aria-label=\"Weltkarte mit Standorten der Zielserver\" class=\"map\"><path d=\"{}\" fill=\"#3a3a3a\"/>",
        crate::worldmap::COLS,
        crate::worldmap::ROWS,
        crate::worldmap::land_path()
    );
    for (cc, n) in counts.iter().rev() {
        if let Some((name, lat, lon)) = crate::countries::lookup(cc) {
            let (x, y) = crate::worldmap::position(lat, lon);
            let s = 1.2 + 2.6 * (*n as f32 / max as f32).sqrt();
            svg.push_str(&format!(
                "<rect x=\"{:.2}\" y=\"{:.2}\" width=\"{:.2}\" height=\"{:.2}\" fill=\"#141414\"/><rect x=\"{:.2}\" y=\"{:.2}\" width=\"{s:.2}\" height=\"{s:.2}\" fill=\"#fff\"><title>{}: {}</title></rect>",
                x - s / 2.0 - 0.25,
                y - s / 2.0 - 0.25,
                s + 0.5,
                s + 0.5,
                x - s / 2.0,
                y - s / 2.0,
                esc(name),
                num(*n)
            ));
        }
    }
    svg.push_str("</svg>");
    body.push_str(&svg);
    let located: u64 = counts.iter().map(|c| c.1).sum();
    let blocked = app.stats.summary(now, 1).blocked;
    body.push_str(&format!(
        "<p class=\"mute\">{} Anfragen mit Standort. Heute {} geblockt, ohne Standort. Seit dem Start gezählt.</p><h2>Länder</h2>",
        num(located),
        num(blocked)
    ));
    if counts.is_empty() {
        body.push_str("<p class=\"notice\">Noch keine Anfragen mit Standort.</p>");
    } else {
        body.push_str("<table><tr><th>Platz</th><th>Land</th><th>Anfragen</th><th class=\"hide-s\"></th></tr>");
        for (i, (cc, n)) in counts.iter().take(15).enumerate() {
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
    let recent = app.geo.recent(8);
    if !recent.is_empty() {
        body.push_str("<h2>Zuletzt</h2><table>");
        for (t, cc, domain) in recent {
            let name = crate::countries::lookup(&cc)
                .map(|c| c.0)
                .unwrap_or(cc.as_str())
                .to_string();
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                time_string(t),
                esc(&domain),
                esc(&name)
            ));
        }
        body.push_str("</table>");
    }
    body.push_str("<p class=\"mute\">Standortdaten: <a href=\"https://db-ip.com\">IP Geolocation by DB-IP</a> (CC BY 4.0).</p>");
    let head = if live {
        "<meta http-equiv=\"refresh\" content=\"5\">"
    } else {
        ""
    };
    page_head("map", "Karte", &body, true, mode, head)
}

fn radios(name: &str, current: &str, opts: &[(&str, &str)]) -> String {
    opts.iter()
        .map(|(v, l)| format!("<label class=\"radio\"><input type=\"radio\" name=\"{name}\" value=\"{v}\"{}> {l}</label>", if *v == current { " checked" } else { "" }))
        .collect()
}

fn doh_address(app: &App, slug: &str) -> String {
    let c = &app.cfg;
    let host = [&c.public_host, &c.acme_domain, &c.dot_domain]
        .into_iter()
        .find(|h| !h.is_empty())
        .map(String::as_str)
        .unwrap_or("dein.host");
    let tls = c.tls_cert.is_some() || !c.acme_domain.is_empty();
    let port = c.listen.rsplit(':').next().unwrap_or("");
    let default_port = if tls { "443" } else { "80" };
    let port = if port.is_empty() || port == default_port {
        String::new()
    } else {
        format!(":{port}")
    };
    format!(
        "{}://{host}{port}/dns-query/{slug}",
        if tls { "https" } else { "http" }
    )
}

pub fn settings_page(app: &App, q: &HashMap<String, String>, mode: Mode) -> Resp {
    let msg = match q.get("m").map(String::as_str) {
        Some("ok") => "Passwort geändert. Andere Sitzungen wurden abgemeldet.",
        Some("alt") => "Das alte Passwort stimmt nicht.",
        Some("kurz") => "Das neue Passwort braucht mindestens 10 Zeichen.",
        Some("gleich") => "Die beiden neuen Passwörter sind verschieden.",
        Some("fehler") => "Speichern fehlgeschlagen. Ist das Datenverzeichnis beschreibbar?",
        Some("eingabe") => "Ungültige Eingabe.",
        Some("gespeichert") => "Gespeichert.",
        Some("rotiert") => "Neuer Pfad ist aktiv. Der alte gilt noch 7 Tage.",
        _ => "",
    };
    let mut b = String::from("<div class=\"row\"><h1>Einstellungen</h1></div>");
    if !msg.is_empty() {
        b.push_str(&format!("<p class=\"notice\">{msg}</p>"));
    }
    let blk = app.live.block_response();
    b.push_str(&format!(
        "<h2>Antwort bei geblockter Domain</h2><form method=\"post\" action=\"/settings/block\" class=\"fields\">{}<button class=\"btn\">[ Speichern ]</button></form><p class=\"mute\">Empfohlen: „Gibt es nicht“. Apps geben dann am schnellsten auf.</p>",
        radios("value", blk.as_str(), &[("nxdomain", "Gibt es nicht (NXDOMAIN)"), ("null", "Leere Adresse (0.0.0.0)"), ("refused", "Verweigert")])
    ));
    b.push_str(&format!(
        "<h2>Log</h2><form method=\"post\" action=\"/settings/log\" class=\"fields\"><div>{}</div><div>{}</div><button class=\"btn\">[ Speichern ]</button></form>",
        radios("mode", app.log.mode().as_str(), &[("alles", "Alles"), ("geblockt", "Nur Geblocktes"), ("aus", "Aus")]),
        radios("days", &app.live.retention_days().to_string(), &[("1", "1 Tag"), ("7", "7 Tage"), ("30", "30 Tage")])
    ));
    if crate::geo::AVAILABLE {
        b.push_str(&format!(
            "<h2>Karte</h2><form method=\"post\" action=\"/settings/map\" class=\"fields\">{}<button class=\"btn\">[ Speichern ]</button></form><p class=\"mute\">An: Ostrich schlägt zu jeder erlaubten Antwort das Land des Servers nach. Die Länder-Datenbank (DB-IP Lite) belegt einige zehn MB Speicher. Aus: keine Datenbank im Speicher.</p>",
            radios("value", if app.geo.enabled() { "an" } else { "aus" }, &[("an", "An"), ("aus", "Aus")])
        ));
    } else {
        b.push_str("<h2>Karte</h2><p class=\"mute\">Dieser Build enthält das Karten-Modul nicht (kleiner Build für den Pi Zero).</p>");
    }
    b.push_str(&format!(
        "<h2>Upstream</h2><p class=\"mute\">{}</p>",
        esc(&app.cfg.upstream)
    ));

    let slug = app.live.slugs().current.clone();
    b.push_str(&format!(
        "<h2>Zugang</h2><p class=\"mute\">Wer diese Adresse kennt, kann Ostrich mitbenutzen. Rotiere sie, wenn du ihr Abfließen vermutest. Der alte Pfad gilt danach noch 7 Tage.</p><table><tr><td>DoH-Adresse</td><td><code>{}/&lt;gerät&gt;</code></td></tr>",
        esc(&doh_address(app, &slug))
    ));
    if !app.cfg.dot_listen.is_empty() && !app.cfg.dot_domain.is_empty() {
        b.push_str(&format!(
            "<tr><td>DoT-Hostname</td><td><code>&lt;gerät&gt;--{}.{}</code></td></tr>",
            esc(&slug),
            esc(&app.cfg.dot_domain)
        ));
    }
    b.push_str("</table>");
    if q.get("rotate").map(String::as_str) == Some("1") {
        b.push_str("<p class=\"notice\"><strong>Achtung:</strong> Neuen Pfad erzeugen? Alle Geräte brauchen danach die neue Adresse. Das Internet auf Geräten mit dem alten Pfad geht nach 7 Tagen nicht mehr.</p><form method=\"post\" action=\"/settings/rotate\" class=\"fields\"><button class=\"btn\">[ Pfad rotieren ]</button> <a href=\"/settings\">Abbrechen</a></form>");
    } else {
        b.push_str("<p><a class=\"btn\" href=\"/settings?rotate=1\">[ Pfad rotieren ]</a></p>");
    }
    b.push_str("<p class=\"mute\">Der Schlüssel steckt bei DoH im Pfad und bei DoT im Hostnamen. Beide wechseln zusammen. Port 53 gehört nie offen ins Netz.</p>");

    if mode == Mode::Local {
        b.push_str("<h2>Passwort ändern</h2><form method=\"post\" action=\"/settings/password\" class=\"fields\"><label>Altes Passwort<input name=\"old\" type=\"password\" autocomplete=\"current-password\" required></label><label>Neues Passwort<input name=\"new\" type=\"password\" autocomplete=\"new-password\" minlength=\"10\" required></label><label>Wiederholen<input name=\"again\" type=\"password\" autocomplete=\"new-password\" minlength=\"10\" required></label><button class=\"btn\">[ Ändern ]</button></form>");
    } else {
        b.push_str("<p class=\"mute\">Die Anmeldung läuft über Cloudflare Access. Ein Passwort gibt es hier nicht.</p>");
    }
    let c = &app.cfg;
    b.push_str(&format!(
        "<h2>Betrieb</h2><table><tr><td>Cache</td><td>{} Einträge max.</td></tr><tr><td>Listen-Update</td><td>alle {} Std.</td></tr></table><p class=\"mute\">Cache und Listen-Update stehen in der Konfigurationsdatei und gelten nach einem Neustart.</p>",
        c.cache_size, c.list_update_hours
    ));
    page("settings", "Einstellungen", &b, true, mode)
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
