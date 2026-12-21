//! Konto löschen: alle Daten eines Nutzers und den Nutzer selbst entfernen, samt Anleitung zum Abmelden der Geräte.

use crate::admin::{Resp, esc, page};
use crate::app::App;
use crate::i18n::{tx, txh};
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

/// Anleitung: Geräte abmelden, bevor das Konto verschwindet. Sonst fragen sie ins Leere und haben kein Internet.
pub fn unlink_guide() -> String {
    txh("<h2>Geräte zuerst abmelden</h2>\
<p class=\"notice\">Mit dem Konto verschwinden die Geräteschlüssel. Ein Gerät, das noch Ostrich als DNS hat, bekommt danach keine Antwort mehr und hat <b>kein Internet</b>. Mach das auf jedem Gerät, bevor du löschst:</p>\
<h3>iPhone, iPad und Mac</h3>\
<p>Die Ostrich-Einstellung ist ein Profil. iPhone/iPad: Einstellungen → Allgemein → VPN &amp; Geräteverwaltung → „Ostrich DNS“ → Profil entfernen. Mac: Systemeinstellungen → Datenschutz &amp; Sicherheit → Profile → „Ostrich DNS“ → Minus.</p>\
<h3>Android</h3>\
<p>Einstellungen → Netzwerk &amp; Internet → Privates DNS → „Aus“ oder „Automatisch“. Je nach Hersteller liegt es unter Verbindungen → Weitere Verbindungseinstellungen.</p>\
<h3>Windows</h3>\
<p>Einstellungen → Netzwerk &amp; Internet → WLAN oder Ethernet → Eigenschaften → DNS-Serverzuweisung → Bearbeiten → „Automatisch (DHCP)“. Hast du DNS über HTTPS von Hand eingetragen, entfernst du den Eintrag dort.</p>\
<h3>Browser, Linux und Router</h3>\
<p>Steht die Ostrich-Adresse in Chrome, Edge oder Firefox unter „Sicheres DNS“ („DNS über HTTPS“), auf „Aus“ oder auf den Standard stellen. Unter Linux den Eintrag in <code>systemd-resolved</code> oder <code>NetworkManager</code> entfernen. Im Router die Ostrich-Adresse als DNS streichen.</p>\
<p class=\"mute\">Danach öffnest du eine beliebige Seite. Lädt sie, ist das Gerät abgemeldet.</p>")
}

/// Seite „Konto löschen“ für ein Mitglied.
pub fn page_for(st: &State, user: &str, sso: bool, msg: Option<&str>) -> Resp {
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
    let devices = st
        .devices
        .iter()
        .filter(|d| {
            st.profiles
                .iter()
                .any(|p| p.id == d.profile && p.owner.as_deref() == Some(user))
        })
        .count();
    o.push_str(&unlink_guide());
    o.push_str(&format!(
        "<h2>{t1}</h2><p>{t2} <b>{u}</b> {t3} {profiles} {t4} {devices} {t5}</p>",
        u = esc(user), t1 = tx("Was gelöscht wird"), t2 = tx("Dein Konto"), t3 = tx("mit"), t4 = tx("Profil(en) samt Listen und Regeln,"), t5 = tx("Gerät(en) samt Schlüsseln und Einrichtungslinks, dein Log, deine Statistik, dein Foto und alle Sitzungen. Das lässt sich nicht rückgängig machen.")
    ));
    if sso {
        o.push_str(&txh("<p class=\"notice\">Dein Konto beim Anmeldeserver bleibt bestehen. Meldest du dich bei Ostrich später wieder per SSO an, entsteht ein neues, leeres Konto.</p>"));
    }
    o.push_str(&format!(
        "<h2>{t1}</h2><form method=\"post\" action=\"/account/delete\" class=\"fields\"><label>{t2} <b>{u}</b> {t3}<input name=\"confirm\" autocomplete=\"off\" autocapitalize=\"off\" spellcheck=\"false\" required></label><div class=\"actions\"><button class=\"btn\">{t4}</button><a href=\"/account\">{t5}</a></div></form>",
        u = esc(user), t1 = tx("Bestätigen"), t2 = tx("Tippe"), t3 = tx("zur Bestätigung"), t4 = tx("[ Konto endgültig löschen ]"), t5 = tx("Abbrechen")
    ));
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
    fn anleitung_nennt_alle_plattformen() {
        let g = unlink_guide();
        for w in [
            "iPhone",
            "Mac",
            "Android",
            "Privates DNS",
            "Windows",
            "Browser",
        ] {
            assert!(g.contains(w), "{w}");
        }
    }
}
