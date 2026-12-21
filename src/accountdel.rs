//! Konto löschen: alle Daten eines Nutzers und den Nutzer selbst entfernen, samt Anleitung zum Abmelden der Geräte.

use crate::admin::{Resp, esc, page};
use crate::app::App;
use crate::i18n::{tx, txf, txh};
use crate::state::State;

/// Was beim Löschen entfernt wurde (für die Rückmeldung und die Tests).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Wiped {
    pub profiles: usize,
    pub devices: usize,
}

/// Darf dieses Konto gelöscht werden? Ein Admin-Konto bleibt, wenn es der letzte Weg in die Oberfläche wäre:
/// kein anderes Admin-Konto per SSO und der Passwort-Login abgeschaltet.
pub fn can_delete(st: &State, id: &str) -> Result<(), &'static str> {
    let Some(u) = st.users.iter().find(|u| u.id == id) else {
        return Err(tx("Konto unbekannt"));
    };
    if u.is_admin {
        let other = st.users.iter().any(|x| x.is_admin && x.id != id);
        if !other && st.password_login_off {
            return Err(tx("Das letzte Admin-Konto lässt sich nicht löschen"));
        }
    }
    Ok(())
}

/// Darf das Mitglied sein Konto selbst löschen? Admin-Konten und Konten mit Kinderprofil nicht.
pub fn can_self_delete(st: &State, id: &str) -> Result<(), &'static str> {
    can_delete(st, id)?;
    if st.users.iter().any(|u| u.id == id && u.is_admin) {
        return Err(tx("Admin-Konten löscht ein anderer Admin"));
    }
    if st
        .profiles
        .iter()
        .any(|p| p.owner.as_deref() == Some(id) && p.kid)
    {
        return Err(tx("Kinderprofile und ihre Konten löscht nur der Admin"));
    }
    Ok(())
}

/// Entfernt Nutzer, Profile, Geräte, Log, Statistik, Foto und Sitzungen. Einrichtungslinks sind mit den
/// Geräten ungültig (der Link gilt nur, solange das Gerät mit passendem Schlüssel besteht).
pub fn wipe(app: &App, id: &str) -> Result<Wiped, String> {
    let st = app.store.snapshot();
    let profiles: Vec<String> = st
        .profiles
        .iter()
        .filter(|p| p.owner.as_deref() == Some(id))
        .map(|p| p.id.clone())
        .collect();
    let devices: Vec<String> = st
        .devices
        .iter()
        .filter(|d| profiles.contains(&d.profile))
        .map(|d| d.name.clone())
        .collect();
    let sub = st
        .users
        .iter()
        .find(|u| u.id == id)
        .map(|u| u.oidc.clone())
        .unwrap_or_default();
    let (uid, ps, ds) = (id.to_string(), profiles.clone(), devices.clone());
    app.store.update(|s| {
        s.users.retain(|u| u.id != uid);
        s.profiles.retain(|p| !ps.contains(&p.id));
        s.devices.retain(|d| !ds.contains(&d.name));
    })?;
    app.sessions.drop_user(id);
    app.sessions.drop_sub(&sub);
    crate::avatar::remove(app, id);
    app.log.forget_devices(&devices);
    let _ = app.stats.forget(&devices, &profiles);
    crate::admin::sync_keys(app);
    Ok(Wiped {
        profiles: profiles.len(),
        devices: devices.len(),
    })
}

/// Ein Gerät gilt als abgemeldet, wenn es so lange keine Anfrage mehr gestellt hat.
const SILENT_SECS: u64 = 300;

/// Welche Anleitung zu einer Verbindungsart passt. DoH (iOS, Mac, Windows, Browser) und DoT (Android, Linux)
/// verraten die Plattform nicht genau, die Gruppe reicht, um die richtigen Anleitungen aufzuklappen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guide {
    Apple,
    Windows,
    Browser,
    Android,
    Linux,
    Router,
}

const GUIDES: [Guide; 6] = [
    Guide::Apple,
    Guide::Android,
    Guide::Windows,
    Guide::Browser,
    Guide::Linux,
    Guide::Router,
];

fn guide_for(g: Guide) -> (&'static str, String) {
    match g {
        Guide::Apple => (
            tx("iPhone, iPad und Mac"),
            txh(
                "<ol><li><b>iPhone/iPad:</b> Einstellungen → Allgemein → VPN &amp; Geräteverwaltung öffnen.</li>\
<li>„Ostrich DNS“ antippen, dann „Profil entfernen“.</li>\
<li><b>Mac:</b> Systemeinstellungen → Datenschutz &amp; Sicherheit → Profile öffnen.</li>\
<li>„Ostrich DNS“ wählen und auf das Minus klicken.</li></ol>",
            ),
        ),
        Guide::Android => (
            tx("Android"),
            txh(
                "<ol><li>Einstellungen → Netzwerk &amp; Internet → Privates DNS öffnen (je nach Hersteller unter Verbindungen → Weitere Verbindungseinstellungen).</li>\
<li>„Aus“ oder „Automatisch“ wählen.</li></ol>",
            ),
        ),
        Guide::Windows => (
            tx("Windows"),
            txh(
                "<ol><li>Einstellungen → Netzwerk &amp; Internet → WLAN oder Ethernet → Eigenschaften öffnen.</li>\
<li>Bei „DNS-Serverzuweisung“ auf Bearbeiten gehen und „Automatisch (DHCP)“ wählen.</li>\
<li>Hast du DNS über HTTPS von Hand eingetragen, den Eintrag dort entfernen.</li></ol>",
            ),
        ),
        Guide::Browser => (
            tx("Browser"),
            txh(
                "<ol><li>In Chrome, Edge oder Firefox die Einstellung „Sicheres DNS“ („DNS über HTTPS“) öffnen.</li>\
<li>Auf „Aus“ oder den Standard stellen, wenn dort die Ostrich-Adresse steht.</li></ol>",
            ),
        ),
        Guide::Linux => (
            tx("Linux"),
            txh(
                "<ol><li>Den Ostrich-Eintrag in <code>systemd-resolved</code> oder im <code>NetworkManager</code> entfernen.</li>\
<li>Dienst neu starten oder die Verbindung neu aufbauen.</li></ol>",
            ),
        ),
        Guide::Router => (
            tx("Router und Netzwerk"),
            txh(
                "<ol><li>Im Router die Ostrich-Adresse als DNS-Server streichen.</li>\
<li>Danach holen sich die Geräte im Netz wieder den Standard.</li></ol>",
            ),
        ),
    }
}

/// Anleitungen, die zur Verbindungsart eines Geräts passen.
fn guides_for_proto(a: &crate::stats::DevAgg) -> Vec<Guide> {
    let mut v = vec![];
    if a.doh > 0 {
        v.extend([Guide::Apple, Guide::Windows, Guide::Browser]);
    }
    if a.dot > 0 || a.doq > 0 {
        v.extend([Guide::Android, Guide::Linux]);
    }
    if a.dns > 0 {
        v.push(Guide::Router);
    }
    v
}

fn counted_devices(n: usize) -> String {
    if n == 1 {
        tx("1 Gerät").to_string()
    } else {
        txf("{0} Geräte", &[&n])
    }
}

fn counted_profiles(n: usize) -> String {
    if n == 1 {
        tx("1 Profil").to_string()
    } else {
        txf("{0} Profile", &[&n])
    }
}

/// Seite „Konto löschen“ für ein Mitglied.
pub fn page_for(app: &App, st: &State, user: &str, sso: bool, msg: Option<&str>) -> Resp {
    let mut o = txh("<div class=\"row\"><h1>Konto löschen</h1></div>");
    if msg == Some("name") {
        o.push_str(&txh(
            "<p class=\"notice\">Der eingetippte Name stimmt nicht. Nichts wurde gelöscht.</p>",
        ));
    } else if msg == Some("fehler") {
        o.push_str(&txh(
            "<p class=\"notice\">Löschen fehlgeschlagen. Nichts wurde gelöscht.</p>",
        ));
    }
    if let Err(why) = can_self_delete(st, user) {
        o.push_str(&format!(
            "<p class=\"notice\">{}{t1}</p><p><a href=\"/account\">{t2}</a></p>",
            esc(why),
            t1 = tx(". Bitte den Admin."),
            t2 = tx("Zurück")
        ));
        return page("account", tx("Konto löschen"), &o, true);
    }
    let profiles = st
        .profiles
        .iter()
        .filter(|p| p.owner.as_deref() == Some(user))
        .count();
    let mine: Vec<_> = st
        .devices
        .iter()
        .filter(|d| {
            st.profiles
                .iter()
                .any(|p| p.id == d.profile && p.owner.as_deref() == Some(user))
        })
        .collect();

    // Was die Geräte gerade tun: Ostrich sieht selbst, ob ein Gerät noch fragt.
    let now = crate::querylog::now_secs();
    let seen = app.stats.devices(now, 7);
    let mut rows = String::new();
    let mut active = 0usize;
    let mut needed: Vec<Guide> = vec![];
    for d in &mine {
        let a = seen.get(&d.name).cloned().unwrap_or_default();
        let label = if d.label.is_empty() {
            &d.name
        } else {
            &d.label
        };
        let (cls, text) = if a.last == 0 {
            ("ok", tx("hat noch nie gefragt").to_string())
        } else if now.saturating_sub(a.last) < SILENT_SECS {
            active += 1;
            for g in guides_for_proto(&a) {
                if !needed.contains(&g) {
                    needed.push(g);
                }
            }
            (
                "down",
                txf(
                    "fragt noch Ostrich ({0})",
                    &[&crate::views::ago(now.saturating_sub(a.last))],
                ),
            )
        } else {
            (
                "ok",
                txf(
                    "still seit {0}",
                    &[&crate::views::ago(now.saturating_sub(a.last))],
                ),
            )
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td class=\"{cls}\">{}</td></tr>",
            esc(label),
            esc(&text)
        ));
    }

    o.push_str(&format!("<h2>{}</h2>", tx("Deine Geräte")));
    if mine.is_empty() {
        o.push_str(&format!(
            "<p class=\"mute\">{}</p>",
            tx("Du hast keine Geräte.")
        ));
    } else {
        o.push_str(&format!("<table class=\"status\">{rows}</table>"));
        if active == 0 {
            o.push_str(&txh(
                "<p class=\"notice\">Alle Geräte sind still. Du kannst gefahrlos löschen.</p>",
            ));
        } else {
            let warn = if active == 1 {
                txh(
                    "<p class=\"notice\">1 Gerät fragt noch Ostrich. Mit dem Konto verschwinden die Schlüssel, danach hat es <b>kein Internet</b>. Melde es zuerst ab, dann zeigt dir „Neu prüfen“ es als still.</p>",
                )
            } else {
                let n = active.to_string();
                format!(
                    "<p class=\"notice\">{}</p>",
                    txf(
                        "{0} Geräte fragen noch Ostrich. Mit dem Konto verschwinden die Schlüssel, danach haben sie <b>kein Internet</b>. Melde sie zuerst ab, dann zeigt dir „Neu prüfen“ sie als still.",
                        &[&n],
                    )
                )
            };
            o.push_str(&warn);
            for g in GUIDES.iter().filter(|g| needed.contains(g)) {
                let (t, steps) = guide_for(*g);
                o.push_str(&format!(
                    "<details class=\"guide\" open><summary>{t}</summary>{steps}</details>"
                ));
            }
            let rest: Vec<_> = GUIDES.iter().filter(|g| !needed.contains(g)).collect();
            if !rest.is_empty() {
                o.push_str(&format!("<h3>{}</h3>", tx("Weitere Anleitungen")));
                for g in rest {
                    let (t, steps) = guide_for(*g);
                    o.push_str(&format!(
                        "<details class=\"guide\"><summary>{t}</summary>{steps}</details>"
                    ));
                }
            }
        }
        o.push_str(&format!(
            "<p><a class=\"btn\" href=\"/account/delete\">{}</a></p>",
            tx("[ Neu prüfen ]")
        ));
    }

    o.push_str(&format!(
        "<h2>{t1}</h2><p>{t2} <b>{u}</b>: {p} {t3}, {d} {t4}, {t5}</p>",
        u = esc(user),
        p = counted_profiles(profiles),
        d = counted_devices(mine.len()),
        t1 = tx("Was gelöscht wird"),
        t2 = tx("Dein Konto"),
        t3 = tx("samt Listen und Regeln"),
        t4 = tx("samt Schlüsseln und Einrichtungslinks"),
        t5 = tx("dein Log, deine Statistik, dein Foto und alle Sitzungen. Das lässt sich nicht rückgängig machen.")
    ));
    if sso {
        o.push_str(&txh("<p class=\"notice\">Dein Konto beim Anmeldeserver bleibt bestehen. Meldest du dich bei Ostrich später wieder per SSO an, entsteht ein neues, leeres Konto.</p>"));
    }
    let form = format!(
        "<form method=\"post\" action=\"/account/delete\" class=\"fields\"><label>{t2} <b>{u}</b> {t3}<input name=\"confirm\" autocomplete=\"off\" autocapitalize=\"off\" spellcheck=\"false\" required></label><div class=\"actions\"><button class=\"btn\">{t4}</button><a href=\"/account\">{t5}</a></div></form>",
        u = esc(user),
        t2 = tx("Tippe"),
        t3 = tx("zur Bestätigung"),
        t4 = tx("[ Konto endgültig löschen ]"),
        t5 = tx("Abbrechen")
    );
    o.push_str(&format!("<h2>{}</h2>", tx("Bestätigen")));
    if active == 0 {
        o.push_str(&form);
    } else {
        o.push_str(&format!(
            "<details class=\"guide\"><summary>{}</summary>{form}</details>",
            tx("Trotzdem löschen")
        ));
    }
    page("account", tx("Konto löschen"), &o, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Profile, User};

    fn st() -> State {
        let mut s = State::default();
        s.migrate();
        s.users = vec![
            User {
                id: "anna".into(),
                ..Default::default()
            },
            User {
                id: "kim".into(),
                ..Default::default()
            },
            User {
                id: "root".into(),
                is_admin: true,
                ..Default::default()
            },
        ];
        s.profiles.push(Profile {
            id: "k".into(),
            name: "k".into(),
            owner: Some("kim".into()),
            kid: true,
            ..Default::default()
        });
        s
    }

    #[test]
    fn mitglied_loescht_sich_selbst_aber_kind_und_admin_nicht() {
        let s = st();
        assert!(can_self_delete(&s, "anna").is_ok());
        assert!(can_self_delete(&s, "kim").is_err());
        assert!(can_self_delete(&s, "root").is_err());
        assert!(can_self_delete(&s, "niemand").is_err());
        // Der Admin darf Kinderkonten löschen.
        assert!(can_delete(&s, "kim").is_ok());
    }

    #[test]
    fn letztes_admin_konto_bleibt_nur_ohne_passwort_login() {
        let mut s = st();
        assert!(can_delete(&s, "root").is_ok());
        s.password_login_off = true;
        assert!(can_delete(&s, "root").is_err());
        s.users.push(User {
            id: "root2".into(),
            is_admin: true,
            ..Default::default()
        });
        assert!(can_delete(&s, "root").is_ok());
    }

    #[test]
    fn anleitung_passt_zur_verbindungsart() {
        let doh = crate::stats::DevAgg {
            doh: 1,
            ..Default::default()
        };
        let dot = crate::stats::DevAgg {
            dot: 1,
            ..Default::default()
        };
        assert_eq!(
            guides_for_proto(&doh),
            vec![Guide::Apple, Guide::Windows, Guide::Browser]
        );
        assert_eq!(guides_for_proto(&dot), vec![Guide::Android, Guide::Linux]);
        for g in GUIDES {
            let (title, steps) = guide_for(g);
            assert!(!title.is_empty() && steps.contains("<ol>"));
        }
    }

    #[test]
    fn mehrzahl() {
        assert_eq!(counted_devices(1), "1 Gerät");
        assert_eq!(counted_devices(3), "3 Geräte");
        assert_eq!(counted_profiles(1), "1 Profil");
        assert_eq!(counted_profiles(0), "0 Profile");
    }
}
