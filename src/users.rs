//! Mehrere Nutzer: Rechte-Prüfung für Mitglieder und die Seiten „Nutzer“ (Admin) und „Konto“ (Mitglied).
//!
//! Der Admin (Config `admin_user`) darf alles. Ein Mitglied sieht und ändert nur Profile, die ihm gehören,
//! und die Geräte dieser Profile. Kinderprofile ändert nur der Admin.

use crate::admin::{Resp, esc, page};
use crate::i18n::{tx, txh};
use crate::state::{STANDARD, State};
use std::collections::HashMap;

/// Höchstzahl Profile und Geräte je Mitglied.
pub const MAX_PROFILES: usize = 5;
pub const MAX_DEVICES: usize = 10;
pub const MAX_USERS: usize = 20;

/// Grenze für Profile eines Nutzers: sein eigener Wert (vom Anmeldeserver), sonst die Vorgabe.
pub fn max_profiles_for(st: &State, user: &str) -> usize {
    st.users
        .iter()
        .find(|u| u.id == user)
        .map(|u| u.max_profiles as usize)
        .filter(|n| *n > 0)
        .unwrap_or(MAX_PROFILES)
}

pub fn max_devices_for(st: &State, user: &str) -> usize {
    st.users
        .iter()
        .find(|u| u.id == user)
        .map(|u| u.max_devices as usize)
        .filter(|n| *n > 0)
        .unwrap_or(MAX_DEVICES)
}

/// Seiten, die ein Mitglied aufrufen darf. Alles andere (Einstellungen, Statistik, Karte, Nutzer, Zeitpläne,
/// Listen neu laden, Altzugang) ist dem Admin vorbehalten.
const ALLOWED: &[&str] = &[
    "/",
    "/stats",
    "/stats/live",
    "/map",
    "/map/events",
    "/start",
    "/notices",
    "/notices/unbound-profile",
    "/recs/block",
    "/recs/keep",
    "/recs/explain",
    "/recs/list",
    "/security/geo",
    "/recs/trial",
    "/recs/trial/keep",
    "/recs/trial/undo",
    "/recs/trial/drop",
    "/avatar",
    "/lang",
    "/log",
    "/log/entry",
    "/rules",
    "/rules/add",
    "/rules/del",
    "/lists",
    "/lists/add",
    "/lists/del",
    "/lists/toggle",
    "/lists/category",
    "/lists/service",
    "/lists/timing",
    "/security",
    "/security/rebinding",
    "/security/cname",
    "/security/idn",
    "/safesearch",
    "/profiles",
    "/profiles/new",
    "/profiles/rename",
    "/profiles/upstream",
    "/profiles/confirm",
    "/profiles/edit",
    "/profiles/delete",
    "/setup",
    "/devices",
    "/setup/confirm",
    "/setup/new",
    "/setup/rotate",
    "/setup/delete",
    "/setup/profile",
    "/setup/iphone",
    "/setup/iphone/qr",
    "/logout",
    "/account",
    "/account/password",
    "/account/delete",
    "/account/share",
];

/// Pfade, die auf das Profil `p` zugreifen und es verändern.
fn pid_scoped(path: &str) -> bool {
    ["/rules", "/lists", "/security", "/safesearch", "/recs"]
        .iter()
        .any(|b| path == *b || path.starts_with(&format!("{b}/")))
}

fn mine<'a>(st: &'a State, user: &str, id: &str) -> Option<&'a crate::state::Profile> {
    st.find_profile(id)
        .filter(|p| p.owner.as_deref() == Some(user))
}

fn unlocked(st: &State, user: &str, id: &str) -> bool {
    mine(st, user, id).is_some_and(|p| !p.kid)
}

fn own_device(st: &State, user: &str, name: &str) -> bool {
    st.devices
        .iter()
        .find(|d| d.name == name)
        .is_some_and(|d| mine(st, user, &d.profile).is_some())
}

/// Das Profil, auf das sich eine Anfrage eines Mitglieds bezieht: das gewünschte, wenn es ihm gehört,
/// sonst sein erstes. `Err` = fremdes Profil gewünscht.
#[allow(clippy::result_unit_err)]
pub fn pid_for(st: &State, user: &str, wanted: &str) -> Result<Option<String>, ()> {
    if !wanted.is_empty() {
        return mine(st, user, wanted).map(|p| Some(p.id.clone())).ok_or(());
    }
    Ok(st
        .profiles
        .iter()
        .find(|p| p.owner.as_deref() == Some(user))
        .map(|p| p.id.clone()))
}

/// Darf das Mitglied diese Anfrage stellen? `pid` ist das (schon geprüfte) Profil der Seite.
pub fn check(
    st: &State,
    user: &str,
    post: bool,
    path: &str,
    pid: Option<&str>,
    form: &HashMap<String, String>,
    query: &HashMap<String, String>,
) -> Result<(), &'static str> {
    if !ALLOWED.contains(&path) {
        return Err(tx("Nur für den Admin"));
    }
    let get = |k: &str| {
        form.get(k)
            .or(query.get(k))
            .map(String::as_str)
            .unwrap_or("")
    };
    if post && pid_scoped(path) && !pid.is_some_and(|p| unlocked(st, user, p)) {
        return Err(tx("Dieses Profil ist gesperrt"));
    }
    let own_profiles = st
        .profiles
        .iter()
        .filter(|p| p.owner.as_deref() == Some(user))
        .count();
    let own_devices = st
        .devices
        .iter()
        .filter(|d| mine(st, user, &d.profile).is_some())
        .count();
    match path {
        "/profiles/new" => {
            if own_profiles >= max_profiles_for(st, user) {
                return Err(tx("Zu viele Profile"));
            }
            if let Some(src) = get("from").strip_prefix("copy:")
                && mine(st, user, src).is_none()
            {
                return Err(tx("Fremdes Profil"));
            }
        }
        "/profiles/rename"
        | "/profiles/upstream"
        | "/notices/unbound-profile"
        | "/profiles/delete"
        | "/profiles/confirm"
        | "/profiles/edit" => {
            if !unlocked(st, user, get("id")) {
                return Err(tx("Fremdes oder gesperrtes Profil"));
            }
        }
        "/account/delete" => {
            if post && crate::accountdel::can_self_delete(st, user).is_err() {
                return Err(tx("Nur der Admin löscht dieses Konto"));
            }
        }
        "/setup/new" => {
            if own_devices >= max_devices_for(st, user) {
                return Err(tx("Zu viele Geräte"));
            }
            if !unlocked(st, user, get("profile")) {
                return Err(tx("Fremdes oder gesperrtes Profil"));
            }
        }
        "/setup/rotate" | "/setup/delete" => {
            if !own_device(st, user, get("name")) {
                return Err(tx("Fremdes Gerät"));
            }
        }
        "/setup/confirm" => {
            if get("action") == "legacy" || !own_device(st, user, get("name")) {
                return Err(tx("Fremdes Gerät"));
            }
        }
        "/setup/profile" => {
            let cur_ok = st
                .devices
                .iter()
                .find(|d| d.name == get("name"))
                .is_some_and(|d| unlocked(st, user, &d.profile));
            if !cur_ok || !unlocked(st, user, get("profile")) {
                return Err(tx("Fremdes oder gesperrtes Profil"));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Anmeldename: klein, a-z, 0-9 und „-“, 2 bis 20 Zeichen, nicht „admin“-ähnlich zum Admin-Namen.
pub fn valid_id(s: &str, admin_user: &str) -> bool {
    (2..=20).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && s != admin_user.to_lowercase()
        && s != STANDARD
}

/// Seite „Nutzer“ (nur Admin).
pub fn users_page(st: &State, msg: Option<&str>) -> Resp {
    let mut o = txh("<div class=\"row\"><h1>Nutzer</h1></div>");
    match msg {
        Some("name") => o.push_str(&txh("<p class=\"notice\">Name ungültig oder schon vergeben (a–z, 0–9, „-“, 2–20 Zeichen).</p>")),
        Some("pw") => o.push_str(&txh("<p class=\"notice\">Passwort zu kurz (mindestens 10 Zeichen).</p>")),
        Some("viele") => o.push_str(&txh("<p class=\"notice\">Zu viele Nutzer.</p>")),
        Some("admin") => o.push_str(&txh("<p class=\"notice\">Das letzte Admin-Konto lässt sich nicht löschen.</p>")),
        Some("fehler") => o.push_str(&txh("<p class=\"notice\">Speichern fehlgeschlagen.</p>")),
        Some("ok") => o.push_str(&txh("<p class=\"notice\">Gespeichert.</p>")),
        _ => {}
    }
    if st.users.is_empty() {
        o.push_str(&txh("<p class=\"notice\">Noch kein Nutzer. Lege unten einen an. Er bekommt ein eigenes Profil und meldet sich mit Name und Passwort an.</p>"));
    } else {
        o.push_str(&txh("<table class=\"devtab utab\"><tr><th>Nutzer</th><th>Profile</th><th>Log für Admin</th><th></th></tr>"));
        for u in &st.users {
            let profs: Vec<String> = st
                .profiles
                .iter()
                .filter(|p| p.owner.as_deref() == Some(u.id.as_str()))
                .map(|p| format!("{}{}", esc(&p.name), if p.kid { tx(" (Kind)") } else { "" }))
                .collect();
            o.push_str(&format!(
                "<tr><td class=\"nm\">{id}{who}</td><td class=\"pf\">{profs}</td><td class=\"sh\">{t4} {share}</td><td class=\"ux\"><form method=\"post\" action=\"/users/password\" class=\"actions\"><input type=\"hidden\" name=\"id\" value=\"{id}\"><input name=\"password\" type=\"password\" minlength=\"10\" placeholder=\"{t1}\" autocomplete=\"new-password\" required><button class=\"btn small\">{t2}</button></form> <a href=\"/users/confirm?id={id}\">{t3}</a></td></tr>",
                id = esc(&u.id),
                who = {
                    let mut t: Vec<String> = vec![];
                    if u.is_admin {
                        t.push(tx("Admin").into());
                    }
                    if !u.oidc.is_empty() {
                        t.push("SSO".into());
                    }
                    if !u.name.is_empty() {
                        t.push(esc(&u.name));
                    }
                    if !u.email.is_empty() {
                        t.push(esc(&u.email));
                    }
                    if t.is_empty() {
                        String::new()
                    } else {
                        format!("<br><span class=\"mute\">{}</span>", t.join(" · "))
                    }
                },
                profs = if profs.is_empty() { "–".into() } else { profs.join(", ") },
                share = if u.share_log || u.is_admin { tx("sichtbar") } else { tx("nur Zähler") }, t1 = tx("neues Passwort"), t2 = tx("[ Setzen ]"), t3 = tx("Löschen"), t4 = tx("Log für Admin:"),
            ));
        }
        o.push_str("</table>");
    }
    o.push_str(&txh("<h2>Neuer Nutzer</h2><form method=\"post\" action=\"/users/new\" class=\"fields\"><label>Name<input name=\"id\" autocomplete=\"off\" required></label><label>Passwort (mindestens 10 Zeichen)<input name=\"password\" type=\"password\" minlength=\"10\" autocomplete=\"new-password\" required></label><label><input type=\"checkbox\" name=\"kid\" value=\"1\"> Kinderprofil (nur ich ändere es, ich sehe das Log)</label><button class=\"btn\">[ Nutzer anlegen ]</button></form>"));
    page("users", tx("Nutzer"), &o, true)
}

pub fn delete_confirm(id: &str) -> Resp {
    let n = esc(id);
    let body = format!(
        "<div class=\"row\"><h1>{t1}</h1></div><p class=\"notice\"><strong>{t2}</strong> <b>{n}</b> {t3}</p>\
<h2>{t4}</h2><p>{t5}</p><form method=\"post\" action=\"/users/delete\" class=\"actions\"><input type=\"hidden\" name=\"id\" value=\"{n}\"><input type=\"hidden\" name=\"mode\" value=\"alles\"><button class=\"btn\">{t6}</button></form>\
<h2>{t7}</h2><p>{t8}</p><form method=\"post\" action=\"/users/delete\" class=\"actions\"><input type=\"hidden\" name=\"id\" value=\"{n}\"><button class=\"btn\">{t9}</button><a href=\"/users\">{t10}</a></form>",
        t1 = tx("Nutzer löschen"),
        t2 = tx("Achtung:"),
        t3 = tx("wird gelöscht. Das lässt sich nicht rückgängig machen. Du hast zwei Wege:"),
        t4 = tx("Alles löschen"),
        t5 = tx(
            "Profile, Geräte samt Schlüsseln, Log, Statistik und Foto verschwinden. Die Geräte des Nutzers haben danach kein Internet mehr, bis er sie umstellt."
        ),
        t6 = tx("[ Alles löschen ]"),
        t7 = tx("Nur das Konto löschen"),
        t8 = tx("Profile und Geräte gehen an dich (Admin) über und filtern weiter."),
        t9 = tx("[ Konto löschen, Daten übernehmen ]"),
        t10 = tx("Abbrechen")
    );
    page("users", tx("Nutzer löschen"), &body, true)
}

/// Seite „Konto“ (Mitglied): Passwort und Log-Sichtbarkeit.
pub fn account_page(st: &State, user: &str, msg: Option<&str>) -> Resp {
    let u = st.users.iter().find(|u| u.id == user);
    let mut o = format!(
        "<div class=\"row\"><h1>{t1}</h1></div><p class=\"mute\">{t2} {}.</p>",
        esc(user),
        t1 = tx("Einstellungen"),
        t2 = tx("Angemeldet als")
    );
    match msg {
        Some("ok") => o.push_str(&txh("<p class=\"notice\">Gespeichert.</p>")),
        Some("falsch") => o.push_str(&txh("<p class=\"notice\">Altes Passwort falsch.</p>")),
        Some("pw") => {
            o.push_str(&txh(
                "<p class=\"notice\">Neues Passwort zu kurz (mindestens 10 Zeichen).</p>",
            ));
        }
        Some("fehler") => o.push_str(&txh("<p class=\"notice\">Speichern fehlgeschlagen.</p>")),
        _ => {}
    }
    let share = u.is_some_and(|u| u.share_log);
    o.push_str(&format!(
        "<h2>Log</h2><form method=\"post\" action=\"/account/share\" class=\"fields\"><label class=\"chk\"><input type=\"checkbox\" name=\"share\" value=\"1\"{}><span>{t1}</span></label><button class=\"btn\">{t2}</button></form>",
        if share { " checked" } else { "" }, t1 = tx("Der Admin darf meine Abfragen (Domains) sehen. Ohne Haken sieht er nur Zähler. Kinderprofile sieht er immer."), t2 = tx("[ Speichern ]")
    ));
    if u.is_some_and(|u| !u.oidc.is_empty()) {
        o.push_str(&txh("<h2>Anmeldung</h2><p class=\"mute\">Du meldest dich über SSO an. Passwort und zweiter Faktor verwaltest du beim Anmeldeserver.</p>"));
    } else {
        o.push_str(&txh("<h2>Passwort ändern</h2><form method=\"post\" action=\"/account/password\" class=\"fields\"><label>Altes Passwort<input name=\"old\" type=\"password\" autocomplete=\"current-password\" required></label><label>Neues Passwort (mindestens 10 Zeichen)<input name=\"new\" type=\"password\" minlength=\"10\" autocomplete=\"new-password\" required></label><button class=\"btn\">[ Ändern ]</button></form>"));
    }
    o.push_str(&txh("<h2>Konto löschen</h2><p class=\"mute\">Löscht dein Konto mit allen Profilen, Geräten, dem Log und der Statistik. Vorher zeigt dir die nächste Seite, wie du deine Geräte abmeldest.</p><p><a class=\"btn\" href=\"/account/delete\">[ Konto löschen … ]</a></p>"));
    page("account", tx("Einstellungen"), &o, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{DeviceKey, Profile, User};

    fn st() -> State {
        let mut s = State::default();
        s.migrate();
        for (id, owner, kid) in [
            ("anna", "anna", false),
            ("tom", "tom", false),
            ("kind", "anna", true),
        ] {
            s.profiles.push(Profile {
                id: id.into(),
                name: id.into(),
                owner: Some(owner.into()),
                kid,
                ..Default::default()
            });
        }
        for (n, p) in [
            ("a1", "anna"),
            ("t1", "tom"),
            ("k1", "kind"),
            ("s1", "standard"),
        ] {
            s.devices.push(DeviceKey {
                label: String::new(),
                name: n.into(),
                hash: n.into(),
                created: 0,
                profile: p.into(),
            });
        }
        s.users = vec![
            User {
                id: "anna".into(),
                hash: String::new(),
                share_log: false,
                ..Default::default()
            },
            User {
                id: "tom".into(),
                hash: String::new(),
                share_log: true,
                ..Default::default()
            },
        ];
        s
    }

    fn hm(v: &[(&str, &str)]) -> HashMap<String, String> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn sicht_ist_auf_eigene_profile_und_geraete_begrenzt() {
        let s = st().scoped(Some("anna"));
        let p: Vec<_> = s.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(p, ["anna", "kind"]);
        let d: Vec<_> = s.devices.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(d, ["a1", "k1"]);
        assert_eq!(st().scoped(None).profiles.len(), 4);
    }

    #[test]
    fn fremdes_profil_und_admin_seiten_sind_gesperrt() {
        let s = st();
        assert_eq!(pid_for(&s, "anna", "tom"), Err(()));
        assert_eq!(pid_for(&s, "anna", "standard"), Err(()));
        assert_eq!(pid_for(&s, "anna", ""), Ok(Some("anna".into())));
        let no = HashMap::new();
        assert!(check(&s, "anna", false, "/settings", None, &no, &no).is_err());
        assert!(check(&s, "anna", false, "/users", None, &no, &no).is_err());
        assert!(check(&s, "anna", true, "/lists/reload", None, &no, &no).is_err());
        assert!(check(&s, "anna", true, "/rules/add", Some("anna"), &no, &no).is_ok());
        let own = HashMap::from([("id".to_string(), "anna".to_string())]);
        let fremd = HashMap::from([("id".to_string(), "tom".to_string())]);
        let kind = HashMap::from([("id".to_string(), "kind".to_string())]);
        assert!(check(&s, "anna", true, "/profiles/upstream", None, &own, &no).is_ok());
        assert!(check(&s, "anna", true, "/profiles/upstream", None, &fremd, &no).is_err());
        assert!(check(&s, "anna", true, "/profiles/upstream", None, &kind, &no).is_err());
        // Kinderprofil: lesen ja, schreiben nein
        assert!(check(&s, "anna", false, "/rules", Some("kind"), &no, &no).is_ok());
        assert!(check(&s, "anna", true, "/rules/add", Some("kind"), &no, &no).is_err());
        // Block-Empfehlungen: eigenes Profil ja, Kinderprofil nein
        assert!(check(&s, "anna", true, "/recs/block", Some("anna"), &no, &no).is_ok());
        assert!(check(&s, "anna", true, "/recs/keep", Some("anna"), &no, &no).is_ok());
        assert!(check(&s, "anna", true, "/recs/block", Some("kind"), &no, &no).is_err());
    }

    #[test]
    fn konto_loeschen_nicht_mit_kinderprofil() {
        let s = st();
        let no = HashMap::new();
        // Anna besitzt ein Kinderprofil, Tom nicht.
        assert!(check(&s, "anna", false, "/account/delete", None, &no, &no).is_ok());
        assert!(check(&s, "anna", true, "/account/delete", None, &no, &no).is_err());
        assert!(check(&s, "tom", true, "/account/delete", None, &no, &no).is_ok());
    }

    #[test]
    fn geraete_nur_in_eigenen_profilen() {
        let s = st();
        let no = HashMap::new();
        let ok =
            |p: &str, f: &[(&str, &str)]| check(&s, "anna", true, p, None, &hm(f), &no).is_ok();
        assert!(ok("/setup/new", &[("name", "x"), ("profile", "anna")]));
        assert!(!ok("/setup/new", &[("name", "x"), ("profile", "tom")]));
        assert!(!ok("/setup/new", &[("name", "x")]));
        assert!(!ok("/setup/new", &[("name", "x"), ("profile", "kind")]));
        assert!(ok("/setup/delete", &[("name", "a1")]));
        assert!(!ok("/setup/delete", &[("name", "t1")]));
        assert!(!ok("/setup/delete", &[("name", "s1")]));
        assert!(!ok("/setup/profile", &[("name", "a1"), ("profile", "tom")]));
        assert!(!ok(
            "/setup/profile",
            &[("name", "k1"), ("profile", "anna")]
        ));
        assert!(!ok("/profiles/delete", &[("id", "standard")]));
        assert!(!ok("/profiles/new", &[("from", "copy:standard")]));
        assert!(ok("/profiles/new", &[("from", "copy:anna")]));
    }

    #[test]
    fn log_fuer_den_admin() {
        let s = st();
        assert!(!s.admin_sees_device("a1")); // Anna teilt nicht
        assert!(s.admin_sees_device("k1")); // Kinderprofil immer
        assert!(s.admin_sees_device("t1")); // Tom teilt
        assert!(s.admin_sees_device("s1")); // Admin selbst
    }

    #[test]
    fn namen() {
        assert!(valid_id("anna", "admin"));
        assert!(!valid_id("Anna", "admin"));
        assert!(!valid_id("admin", "admin"));
        assert!(!valid_id("a", "admin"));
        assert!(!valid_id("standard", "admin"));
    }
}
