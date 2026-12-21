//! Seite „SSO“ (Einstellungen): Werte eintragen, Verbindung testen und Anleitungen für gängige Anbieter.
//! Das Client-Secret wird hier nur geschrieben, nie angezeigt (Umgebung `OSTRICH_OIDC_SECRET` oder `data/secrets.toml`).
use crate::admin::{Resp, esc, page_head};
use crate::app::App;
use crate::i18n::{tx, txh, txk};
use std::collections::HashMap;

/// Eine Anleitung. `{R}` wird zur Rücksprung-Adresse, `{B}` zur Back-Channel-Adresse.
pub struct Guide {
    pub key: &'static str,
    pub name: &'static str,
    /// So sieht die Aussteller-Adresse aus.
    pub issuer: &'static str,
    /// Vorschlag für „Gruppen-Feld“ und „Bereiche“.
    pub groups_claim: &'static str,
    pub scopes: &'static str,
    pub steps: &'static [&'static str],
    pub note: &'static str,
}

pub const GUIDES: &[Guide] = &[
    Guide {
        key: "authentik",
        name: "Authentik",
        issuer: "https://auth.example.com/application/o/<slug>/",
        groups_claim: "groups",
        scopes: "openid profile email",
        steps: &[
            txk(
                "Anwendungen → Anwendungen → „Mit Assistent erstellen“. Anbieter-Typ: OAuth2/OpenID.",
            ),
            txk("Client-Typ: Vertraulich. Umleitungs-URI (Strict): <code>{R}</code>"),
            txk(
                "Signaturschlüssel: ein Zertifikat wählen (RS256). Ohne Schlüssel signiert Authentik mit HS256, das geht auch.",
            ),
            txk(
                "Bereiche: openid, profile, email. Die Gruppen kommen als Feld <code>groups</code> im Bereich profile mit.",
            ),
            txk(
                "Aussteller-Adresse: steht an der Anwendung als „OpenID-Konfigurations-Aussteller“ (<code>…/application/o/&lt;slug&gt;/</code>, mit dem letzten Schrägstrich). Client-ID und Secret stehen am Anbieter.",
            ),
            txk(
                "Gruppen anlegen (z. B. ostrich-admin, ostrich-user) und Personen zuordnen. Mit einer Richtlinien-Bindung an der Anwendung bestimmst du, wer sich überhaupt anmelden darf.",
            ),
            txk(
                "Eigene Angaben: Anpassung → Eigenschafts-Zuordnungen → Bereichs-Zuordnung mit Ausdruck wie <code>return {\"ostrich_max_devices\": request.user.attributes.get(\"ostrich_max_devices\", 10)}</code>, dann im Anbieter unter Bereiche auswählen.",
            ),
            txk(
                "Back-Channel-Logout: wenn dein Anbieter die Abmeldemethode „Back-channel“ anbietet, dort <code>{B}</code> eintragen.",
            ),
        ],
        note: txk(
            "Authentik meldet in <code>amr</code> den zweiten Faktor, die 2FA-Pflicht für Admin funktioniert also.",
        ),
    },
    Guide {
        key: "keycloak",
        name: "Keycloak",
        issuer: "https://keycloak.example.com/realms/<realm>",
        groups_claim: "groups",
        scopes: "openid profile email",
        steps: &[
            txk(
                "Clients → Create client → OpenID Connect. Client authentication: On, Standard flow: On.",
            ),
            txk("Valid redirect URIs: <code>{R}</code>"),
            txk("Reiter Credentials: Client secret."),
            txk(
                "Gruppen in den Token: Clients → dein Client → Client scopes → <i>…-dedicated</i> → Add mapper → By configuration → Group Membership. Token Claim Name: <code>groups</code>, Full group path: Off, Add to ID token: On.",
            ),
            txk(
                "Eigene Angaben: derselbe Weg mit „User Attribute“. Claim JSON type bei Zahlen: int, bei ja/nein: boolean.",
            ),
            txk(
                "Back-Channel-Logout: im Client „Backchannel logout URL“ = <code>{B}</code>, „Backchannel logout session required“ an.",
            ),
        ],
        note: txk(
            "Keycloak meldet <code>amr</code> nur mit passender Konfiguration (Authentication-Flow mit Level of Authentication). Ohne sie nicht die 2FA-Pflicht anschalten.",
        ),
    },
    Guide {
        key: "authelia",
        name: "Authelia",
        issuer: "https://auth.example.com",
        groups_claim: "groups",
        scopes: "openid profile email groups",
        steps: &[
            txk(
                "In <code>configuration.yml</code> unter <code>identity_providers.oidc.clients</code> einen Client eintragen: <code>client_id</code>, <code>client_secret</code> (als Hash, erzeugt mit <code>authelia crypto hash generate pbkdf2</code>), <code>redirect_uris: ['{R}']</code>, <code>scopes: [openid, profile, email, groups]</code>, <code>token_endpoint_auth_method: client_secret_post</code>.",
            ),
            txk(
                "Der Klartext des Secrets kommt in die <code>.env</code> von Ostrich, der Hash in die Authelia-Konfiguration.",
            ),
            txk(
                "Aussteller-Adresse: die Adresse von Authelia ohne Pfad. Bereiche in Ostrich: <code>openid profile email groups</code>.",
            ),
            txk(
                "Ab Authelia 4.39 stehen Gruppen nur dann im ID-Token, wenn der Client eine <code>claims_policy</code> hat, die sie dort einträgt. Sonst bleibt das Gruppen-Feld leer und niemand kommt herein.",
            ),
        ],
        note: txk(
            "Back-Channel-Logout kennt Authelia nach meinem Kenntnisstand nicht. Gesperrte Nutzer bleiben bis zum Ablauf der Sitzung (12 Std.) drin.",
        ),
    },
    Guide {
        key: "zitadel",
        name: "Zitadel",
        issuer: "https://<instanz>.zitadel.cloud",
        groups_claim: "urn:zitadel:iam:org:project:roles",
        scopes: "openid profile email urn:zitadel:iam:org:project:roles",
        steps: &[
            txk(
                "Projekt anlegen, darin Rollen (z. B. ostrich-admin, ostrich-user) und eine Anwendung vom Typ Web. Authentifizierungsmethode: Post (Client-Secret im Body).",
            ),
            txk("Redirect URI: <code>{R}</code>"),
            txk(
                "Im Projekt „Rollen im Token“ (assert roles on authentication) und an der Anwendung „Rollen im ID-Token“ anschalten.",
            ),
            txk("Nutzern die Rollen zuweisen (Autorisierungen)."),
            txk(
                "Gruppen-Feld in Ostrich: <code>urn:zitadel:iam:org:project:roles</code>. Zitadel liefert die Rollen als Objekt, Ostrich nimmt deren Namen. Als Bereich <code>urn:zitadel:iam:org:project:roles</code> anfordern.",
            ),
            txk(
                "Back-Channel-Logout: <code>{B}</code> kann in der Anwendung als Logout-URI eingetragen werden, wenn deine Version es anbietet.",
            ),
        ],
        note: txk("Aussteller ist die Adresse deiner Instanz ohne Pfad."),
    },
    Guide {
        key: "entra",
        name: "Microsoft Entra ID",
        issuer: "https://login.microsoftonline.com/<Verzeichnis-ID>/v2.0",
        groups_claim: "roles",
        scopes: "openid profile email",
        steps: &[
            txk(
                "App-Registrierungen → Neue Registrierung. Plattform Web, Umleitungs-URI: <code>{R}</code>",
            ),
            txk(
                "Zertifikate &amp; Geheimnisse → Neuer geheimer Clientschlüssel. Den <b>Wert</b> kopieren, nicht die ID.",
            ),
            txk(
                "Rollen: unter „App-Rollen“ Rollen anlegen (Wert z. B. ostrich-admin, ostrich-user) und in der Unternehmens-Anwendung Personen zuweisen. Gruppen-Feld in Ostrich: <code>roles</code>.",
            ),
            txk(
                "Alternative: Token-Konfiguration → Gruppenanspruch hinzufügen. Dann stehen Objekt-IDs (GUIDs) im Token, und du trägst die GUID als Gruppenname ein. Bei vielen Gruppen liefert Entra keine Liste mehr, nimm dann App-Rollen.",
            ),
            txk("Aussteller-Adresse mit deiner Verzeichnis-ID (Mandant) und <code>/v2.0</code>."),
        ],
        note: txk(
            "Entra meldet <code>amr</code> (pwd, mfa), die 2FA-Pflicht für Admin funktioniert. Back-Channel-Logout bietet Entra nicht an.",
        ),
    },
    Guide {
        key: "google",
        name: "Google",
        issuer: "https://accounts.google.com",
        groups_claim: "",
        scopes: "openid profile email",
        steps: &[
            txk(
                "Google Cloud Console → APIs &amp; Dienste → OAuth-Zustimmungsbildschirm einrichten, dann Anmeldedaten → OAuth-Client-ID, Typ „Webanwendung“.",
            ),
            txk("Autorisierte Weiterleitungs-URI: <code>{R}</code>"),
            txk("Client-ID und Secret kopieren."),
            txk(
                "Google liefert keine Gruppen. Rolle nur über „Admin-E-Mail“: Wer sich mit dieser bestätigten Adresse anmeldet, wird Admin. Normale Nutzer lassen sich mit Google nicht abbilden.",
            ),
        ],
        note: txk(
            "Nur sinnvoll, wenn du allein Admin bist und kein Authentik o. ä. betreiben willst. Back-Channel-Logout und 2FA-Pflicht gibt es hier nicht.",
        ),
    },
    Guide {
        key: "pocketid",
        name: "Pocket ID",
        issuer: "https://id.example.com",
        groups_claim: "groups",
        scopes: "openid profile email groups",
        steps: &[
            txk(
                "OIDC Clients → Add: Callback URL <code>{R}</code>. Client-ID und Secret werden danach angezeigt.",
            ),
            txk(
                "Benutzergruppen anlegen (ostrich-admin, ostrich-user) und Personen zuordnen. Am Client „Allowed User Groups“ setzen, wenn nur sie sich anmelden dürfen.",
            ),
            txk(
                "Bereiche in Ostrich: <code>openid profile email groups</code>. Das Gruppen-Feld heißt <code>groups</code>.",
            ),
            txk("Back-Channel-Logout: Logout Callback URL = <code>{B}</code>."),
        ],
        note: txk("Aussteller ist die Adresse von Pocket ID ohne Pfad."),
    },
];

fn field(label: &str, name: &str, value: &str, hint: &str) -> String {
    format!(
        "<label>{label}<input name=\"{name}\" value=\"{}\" maxlength=\"300\" autocomplete=\"off\" spellcheck=\"false\"><span class=\"mute\">{hint}</span></label>",
        esc(value)
    )
}

pub fn sso_page(app: &App, base_url: &str, q: &HashMap<String, String>, via_sso: bool) -> Resp {
    let set = crate::oidc::settings(app);
    let from_ui = app.store.snapshot().oidc.is_some();
    let src = crate::oidc::secret_source();
    let secret = src != crate::oidc::SecretSource::None;
    let on = crate::oidc::enabled(&set);
    let mut o = String::from("<div class=\"row\"><h1>SSO</h1></div>");
    if let Some(m) = q.get("m") {
        let (ok, text) = match m.as_str() {
            "ok" | "pw" | "direkt" => (true, tx("Gespeichert.").to_string()),
            "reset" => (
                true,
                tx("Zurückgesetzt. Es gelten die Werte aus der Konfigurationsdatei.").into(),
            ),
            "test" => (true, q.get("e").cloned().unwrap_or_default()),
            "fehler" => (
                false,
                tx("Verbindungstest fehlgeschlagen: ").to_string()
                    + q.get("e").map(String::as_str).unwrap_or(""),
            ),
            "secret_ok" => (true, tx("Secret gespeichert.").into()),
            "secret_del" => (true, tx("Secret gelöscht. SSO ist aus, bis wieder eines gesetzt ist.").into()),
            "secret_leer" => (false, tx("Kein Secret eingegeben. Es wurde nichts geändert.").into()),
            "secret_lang" => (false, tx("Das Secret ist zu lang (höchstens 500 Zeichen).").into()),
            "secret_fehler" => (false, tx("Secret nicht gespeichert: Es kommt aus der Umgebung (.env) oder die Datei ist nicht schreibbar.").into()),
            "pwsperre" => (false, tx("Nicht abgeschaltet: Das geht nur, wenn SSO läuft und du gerade per SSO angemeldet bist.").into()),
            "eingabe" => (
                false,
                tx("Ungültige Eingabe: Die Aussteller-Adresse muss mit https:// beginnen.").into(),
            ),
            _ => (false, tx("Speichern fehlgeschlagen.").into()),
        };
        o.push_str(&format!(
            "<p class=\"notice\"{}>{}</p>",
            if ok { "" } else { " role=\"alert\"" },
            esc(&text)
        ));
    }
    o.push_str(&format!(
        "<p>{t1} <b>{}</b>{t2} <b>{}</b>{t3} {}.</p>",
        if on { "an" } else { "aus" },
        if secret { "gesetzt" } else { "fehlt" },
        if from_ui {
            tx("dieser Seite")
        } else {
            tx("der Konfigurationsdatei")
        },
        t1 = tx(
            "Anmeldung über deinen Anmeldeserver (OpenID Connect), zusätzlich zum Passwort. Status:"
        ),
        t2 = tx(". Client-Secret:"),
        t3 = tx(". Werte aus:"),
    ));
    o.push_str(&txh("<h2>Client-Secret</h2>"));
    match src {
        crate::oidc::SecretSource::Env => o.push_str(&txh("<p>Gesetzt ✓ <span class=\"mute\">aus <code>.env</code> (<code>OSTRICH_OIDC_SECRET</code>), hier nicht änderbar. Zum Ändern die Umgebung auf dem Server anpassen.</span></p>")),
        _ => {
            if src == crate::oidc::SecretSource::File {
                o.push_str(&txh("<p>Gesetzt ✓ <span class=\"mute\">liegt in <code>data/secrets.toml</code> und wird nie wieder angezeigt.</span></p>"));
            } else {
                o.push_str(&txh("<p class=\"notice\">Noch kein Secret. Füge es hier ein (aus der Anwendung beim Anmeldeserver) oder setze <code>OSTRICH_OIDC_SECRET</code> in <code>deploy/.env</code>.</p>"));
            }
            o.push_str(&format!(
                "<form method=\"post\" action=\"/sso/secret\" class=\"actions\"><label>{}<input type=\"password\" name=\"secret\" autocomplete=\"off\" spellcheck=\"false\" maxlength=\"500\" required></label> <button class=\"btn\">[ {} ]</button></form>",
                if src == crate::oidc::SecretSource::File { tx("Neues Secret") } else { tx("Secret") },
                if src == crate::oidc::SecretSource::File { tx("Ersetzen") } else { tx("Speichern") }
            ));
            if src == crate::oidc::SecretSource::File {
                o.push_str(&txh("<form method=\"post\" action=\"/sso/secret\" class=\"actions\"><input type=\"hidden\" name=\"aktion\" value=\"loeschen\"><button class=\"btn small\">[ Secret löschen ]</button></form>"));
            }
        }
    }
    let red = crate::oidc::redirect_url(&set, base_url);
    let back = format!("{base_url}/login/oidc/backchannel");
    let cp = |label: &str, v: &str| {
        format!(
            "<div class=\"cp\"><span class=\"cpl\">{label}</span><code>{}</code><button type=\"button\" class=\"mini cpb\" data-copy=\"{}\" hidden>{t1}</button></div>",
            esc(v),
            esc(v),
            t1 = tx("Kopieren")
        )
    };
    o.push_str(&txh("<h2>Das trägst du beim Anmeldeserver ein</h2>"));
    o.push_str(&cp(tx("Rücksprung-Adresse (Redirect URI)"), &red));
    o.push_str(&cp(tx("Back-Channel-Logout-Adresse (optional)"), &back));
    // Vorschlag aus der Anleitung, nur für leere Felder.
    let preset = q.get("p").and_then(|k| GUIDES.iter().find(|g| g.key == k));
    let pick = |cur: &str, sug: &str| {
        if cur.is_empty() {
            sug.to_string()
        } else {
            cur.to_string()
        }
    };
    let (gc, sc) = match preset {
        Some(g) => (
            pick(&set.groups_claim, g.groups_claim),
            pick(&set.scopes, g.scopes),
        ),
        None => (set.groups_claim.clone(), set.scopes.clone()),
    };
    o.push_str(&txh(
        "<h2>Verbindung</h2><form method=\"post\" action=\"/sso/save\" class=\"sso-form\">",
    ));
    o.push_str(&field(
        tx("Aussteller-Adresse (Issuer)"),
        "issuer",
        &set.issuer,
        tx("https://… so, wie sie der Anmeldeserver als OpenID-Konfiguration nennt"),
    ));
    o.push_str(&field(tx("Client-ID"), "client_id", &set.client_id, ""));
    o.push_str(&field(
        tx("Bereiche (Scopes)"),
        "scopes",
        &sc,
        tx("leer = openid profile email"),
    ));
    o.push_str(&field(
        tx("Gruppen-Feld im Token"),
        "groups_claim",
        &gc,
        tx("leer = groups"),
    ));
    o.push_str(&field(
        tx("Admin-Gruppe"),
        "admin_group",
        &set.admin_group,
        tx("Mitglieder werden Admin"),
    ));
    o.push_str(&field(tx("Nutzer-Gruppe"), "user_group", &set.user_group, tx("Mitglieder werden normale Nutzer mit eigenem Profil. Wer in keiner Gruppe steht, kommt nicht herein.")));
    o.push_str(&field(tx("Admin-E-Mail (optional)"), "admin_email", &set.admin_email, tx("Wer sich mit dieser bestätigten Adresse anmeldet, wird Admin. Für Anbieter ohne Gruppen, z. B. Google.")));
    o.push_str(&field(
        tx("Rücksprung-Adresse (nur wenn abweichend)"),
        "redirect_url",
        &set.redirect_url,
        tx("leer = oben angezeigte Adresse"),
    ));
    o.push_str(&format!(
        "<label><input type=\"checkbox\" name=\"require_mfa\" value=\"1\"{}> {t1} <code>{t2}</code> {t3}</label>",
        if set.require_mfa { " checked" } else { "" }, t1 = tx("Admin nur mit zweitem Faktor (der Anmeldeserver muss"), t2 = tx("amr"), t3 = tx("melden)")
    ));
    o.push_str(&txh("<button class=\"btn\">[ Speichern ]</button></form>"));
    o.push_str(&txh("<form method=\"post\" action=\"/sso/test\" class=\"actions\"><button class=\"btn\">[ Verbindung testen ]</button> <span class=\"mute\">prüft nur, ob der Anmeldeserver erreichbar ist und zur Adresse passt</span></form>"));
    if from_ui {
        o.push_str(&txh("<form method=\"post\" action=\"/sso/reset\" class=\"actions\"><button class=\"btn small\">[ Auf Konfigurationsdatei zurücksetzen ]</button></form>"));
    }

    // Passwort-Login abschalten (mit Schutz gegen Aussperren).
    let st = app.store.snapshot();
    let only_pw = st
        .users
        .iter()
        .filter(|u| u.oidc.is_empty() && !u.hash.is_empty())
        .count();
    o.push_str(&txh("<h2>Passwort-Login</h2>"));
    if st.password_login_off {
        o.push_str(&txh("<p>Der Passwort-Login der Weboberfläche ist <b>abgeschaltet</b>. Angemeldet wird nur per SSO. Vom Server selbst (<code>http://127.0.0.1:8090</code>) geht das Passwort immer, als Notzugang. Die API mit Token ist nicht betroffen.</p><form method=\"post\" action=\"/sso/passwordlogin\" class=\"actions\"><input type=\"hidden\" name=\"value\" value=\"an\"><button class=\"btn\">[ Passwort-Login wieder einschalten ]</button></form><p class=\"mute\">Auf dem Server geht es auch mit <code>ostrich ctl password-login on</code>.</p>"));
        let direct = !st.sso_direct_off;
        o.push_str(&format!(
            "<p>{t1} {} <span class=\"mute\">{t2}<code>127.0.0.1</code>{t3}</span></p><form method=\"post\" action=\"/sso/direct\" class=\"actions\"><input type=\"hidden\" name=\"value\" value=\"{}\"><button class=\"btn\">[ {} ]</button></form>",
            if direct { txh("<b>an</b>") } else { txh("<b>aus</b>") },
            if direct { "aus" } else { "an" },
            if direct { tx("Direkt-Weiterleitung abschalten") } else { tx("Direkt-Weiterleitung einschalten") }, t1 = tx("Weiterleitung:"), t2 = tx("Ostrich zeigt die Anmeldeseite gar nicht, sondern schickt gleich zum Anmeldeserver. Nach dem Abmelden und nach Fehlern erscheint die Seite trotzdem (mit „Mit SSO anmelden“), damit keine Endlosschleife entsteht. Vom Server selbst ("), t3 = tx(") bleibt die normale Seite.")
        ));
    } else {
        o.push_str(&txh("<p>Wenn SSO bei dir läuft, kannst du den Passwort-Login abschalten. Dann gilt für die Weboberfläche nur noch SSO. Der Notzugang vom Server selbst (<code>http://127.0.0.1:8090</code>, ohne Proxy) und die API mit Token bleiben. Das Abschalten beendet alle Passwort-Sitzungen.</p>"));
        if only_pw > 0 {
            o.push_str(&format!("<p class=\"notice\">{only_pw} {t1}</p>", t1 = tx("Nutzer haben nur ein Passwort und kämen danach nicht mehr herein (nur lokal). Prüfe das vorher unter „Nutzer“.")));
        }
        if !on {
            o.push_str(&txh(
                "<p class=\"mute\">Erst möglich, wenn SSO eingerichtet ist.</p>",
            ));
        } else if !via_sso {
            o.push_str(&txh("<p class=\"mute\">Du bist per Passwort angemeldet. Melde dich einmal per SSO an (abmelden, „Mit SSO anmelden“), dann ist das Abschalten möglich. So ist sicher, dass SSO bei dir klappt.</p>"));
        } else {
            o.push_str(&txh("<form method=\"post\" action=\"/sso/passwordlogin\" class=\"actions\"><input type=\"hidden\" name=\"value\" value=\"aus\"><button class=\"btn\">[ Passwort-Login abschalten ]</button></form>"));
        }
    }

    o.push_str(&txh("<h2>Anleitung je Anbieter</h2><p class=\"mute\">Wähle deinen Anbieter. „Vorschlag übernehmen“ füllt Bereiche und Gruppen-Feld oben vor, gespeichert wird erst mit „Speichern“.</p>"));
    let (r_esc, b_esc) = (esc(&red), esc(&back));
    for g in GUIDES {
        let open = if preset.is_some_and(|p| p.key == g.key) {
            " open"
        } else {
            ""
        };
        let steps: String = g
            .steps
            .iter()
            .map(|s| {
                format!(
                    "<li>{}</li>",
                    tx(s).replace("{R}", &r_esc).replace("{B}", &b_esc)
                )
            })
            .collect();
        o.push_str(&format!(
            "<details class=\"guide\" id=\"guide-{key}\"{open}><summary>{name}</summary><p>{t1} <code>{issuer}</code><br>{t2} <code>{gc}</code> {t3} <code>{sc}</code></p><ol>{steps}</ol><p class=\"mute\">{note}</p><p><a class=\"btn small\" href=\"/sso?p={key}#guide-{key}\">{t4}</a></p></details>",
            name = esc(g.name),
            issuer = esc(g.issuer),
            gc = if g.groups_claim.is_empty() { "–" } else { g.groups_claim },
            sc = g.scopes,
            note = tx(g.note),
            key = g.key, t1 = tx("Aussteller-Adresse:"), t2 = tx("Gruppen-Feld:"), t3 = tx("· Bereiche:"), t4 = tx("[ Vorschlag übernehmen ]"),
        ));
    }

    o.push_str(&txh("<h2>Optionale Angaben aus dem Anmeldeserver</h2><p class=\"mute\">Fehlt ein Wert, gilt, was du in Ostrich eingestellt hast. Sie werden bei jedem Login übernommen, außer dem Startprofil (nur beim ersten Login). Wo sie herkommen, hängt vom Anbieter ab (Attribute am Nutzer oder an der Gruppe, als Claim im ID-Token).</p>"));
    o.push_str(&txh("<table><tr><th>Feld im Token</th><th>Wirkung</th></tr>\
<tr><td><code>name</code>, <code>email</code></td><td>werden bei „Nutzer“ angezeigt</td></tr>\
<tr><td><code>ostrich_profile</code></td><td>Name eines deiner Profile als Vorlage für das erste Profil des Nutzers (z. B. „Kind“). Persönliche Regeln und Zeitpläne gehen nie mit.</td></tr>\
<tr><td><code>ostrich_max_profiles</code>, <code>ostrich_max_devices</code></td><td>Grenzen für diesen Nutzer (1 bis 100) statt 5 Profile und 10 Geräte</td></tr>\
<tr><td><code>ostrich_locked</code></td><td>true: seine Profile sind Kinderprofile, nur du änderst sie und siehst deren Log</td></tr>\
<tr><td><code>ostrich_log</code></td><td>true: du darfst sein Log lesen, false: nur Zähler</td></tr>\
<tr><td><code>amr</code></td><td>zweiter Faktor, nötig für „Admin nur mit zweitem Faktor“</td></tr></table>"));
    o.push_str(&txh("<p class=\"mute\">Zeitzone und Sprache (<code>zoneinfo</code>, <code>locale</code>) werden nicht ausgewertet: Zeitpläne laufen in der Zeitzone des Servers, die Oberfläche ist deutsch. Die DNS-Anfragen der Geräte laufen weiter über den Geräteschlüssel in der Adresse, denn Handys können für DNS kein SSO.</p>"));
    page_head(
        "sso",
        "SSO",
        &o,
        true,
        "<script src=\"/static/copy.js\" defer></script>",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anleitungen_sind_vollstaendig() {
        let mut keys: Vec<_> = GUIDES.iter().map(|g| g.key).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), GUIDES.len(), "Schlüssel doppelt");
        for g in GUIDES {
            assert!(!g.steps.is_empty() && g.issuer.starts_with("https://"));
            assert!(
                g.steps.iter().any(|s| s.contains("{R}")),
                "{}: Rücksprung-Adresse fehlt",
                g.name
            );
            assert!(g.scopes.starts_with("openid"));
        }
    }
}
