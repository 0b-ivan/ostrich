//! Seite „Sicherung“ (Einstellungen): Export, Import mit Vorschau, Liste der Sicherungen.
use crate::admin::{Resp, esc, page};
use crate::backup::{Export, PARTS, Plan};
use crate::i18n::{tx, txh};
use crate::state::State;

fn label(p: &str) -> (&'static str, &'static str) {
    match p {
        "profiles" => (
            tx("Profile"),
            tx("mit Regeln, Listen, Kategorien, Diensten, Sicherer Suche, Zeitplänen"),
        ),
        "rules" => (
            tx("Nur Regeln"),
            tx("Allow und Deny; beim Import werden fehlende ergänzt"),
        ),
        "lists" => (
            tx("Nur eigene Listen"),
            tx("beim Import werden fehlende ergänzt"),
        ),
        "devices" => (
            tx("Geräte"),
            tx("mit Geräteschlüsseln (als Hash). Vertraulich"),
        ),
        "users" => (tx("Nutzer"), tx("mit Passwort-Hashes. Vertraulich")),
        "settings" => (
            tx("Einstellungen"),
            tx("Upstream, Block-Antwort, Log, Karte, Updates, SSO (ohne Secret), Zeitpläne"),
        ),
        "admin" => (
            tx("Admin-Passwort"),
            tx("als Hash. Vertraulich, nur wenn du den Server ersetzt"),
        ),
        _ => ("", ""),
    }
}

fn checks(sel: &[String], offer: &[&str]) -> String {
    let mut o = txh("<fieldset class=\"checks\"><legend>Was</legend>");
    for p in PARTS.iter().filter(|p| offer.contains(p)) {
        let (n, d) = label(p);
        o.push_str(&format!(
            "<label class=\"chk\"><input type=\"checkbox\" name=\"p_{p}\" value=\"1\"{}><span><b>{n}</b> <small class=\"mute\">{}</small></span></label>",
            if sel.iter().any(|s| s == p) { " checked" } else { "" },
            esc(d)
        ));
    }
    o.push_str("</fieldset>");
    o
}

pub fn backup_page(st: &State, backups: &[String], msg: Option<&str>) -> Resp {
    let mut o = txh(
        "<div class=\"row\"><h1>Sicherung</h1></div><p class=\"mute\">Konfiguration als Datei mitnehmen, um auf einem anderen Server neu zu starten, oder nur Teile davon übertragen. Log, Statistik und Cache gehören nicht dazu.</p>",
    );
    match msg {
        Some("ok") => o.push_str(&txh(
            "<p class=\"notice\">Import übernommen. Der alte Stand liegt unter „Sicherungen“.</p>",
        )),
        Some("leer") => o.push_str(&txh("<p class=\"notice\">Nichts ausgewählt.</p>")),
        Some("fehler") => o.push_str(&txh("<p class=\"notice\">Das hat nicht geklappt.</p>")),
        _ => {}
    }
    o.push_str(&txh("<p class=\"notice\"><strong>Vertraulich:</strong> Der Export enthält die Geräteschlüssel (als Hash) und Passwort-Hashes. Behandle die Datei wie ein Passwort. Nie enthalten sind <code>.env</code>, das OIDC-Secret, API-Token und Cloudflare-Token. Die musst du auf dem neuen Server selbst setzen.</p>"));
    o.push_str(
        &txh("<h2>Exportieren</h2><form method=\"get\" action=\"/backup/export\" class=\"fields stack\">"),
    );
    o.push_str(&checks(&crate::backup::default_parts(), &PARTS));
    o.push_str(&txh(
        "<label>Profil<select name=\"profile\"><option value=\"\">Alle Profile</option>",
    ));
    for p in &st.profiles {
        o.push_str(&format!(
            "<option value=\"{}\">{}</option>",
            esc(&p.id),
            esc(&p.name)
        ));
    }
    o.push_str(&txh(
        "</select></label><button class=\"btn\">[ Exportieren ]</button></form>",
    ));
    o.push_str(&txh("<h2>Importieren</h2><p class=\"mute\">Du siehst zuerst eine Vorschau. Vor dem Übernehmen sichert Ostrich den alten Stand. Profile, Geräte und Nutzer mit gleicher Kennung werden ersetzt, alles andere bleibt.</p><form method=\"post\" action=\"/backup/preview\" class=\"fields stack\"><label hidden>Datei<input type=\"file\" id=\"bkfile\" accept=\".json,application/json\"></label><label>Inhalt der Exportdatei<textarea name=\"data\" id=\"bkdata\" rows=\"8\" required spellcheck=\"false\" placeholder=\"Datei wählen oder den Inhalt hier einfügen\"></textarea></label><button class=\"btn\">[ Vorschau ]</button></form><script src=\"/static/backup.js\" defer></script>"));
    o.push_str(&txh("<h2>Sicherungen</h2>"));
    if backups.is_empty() {
        o.push_str(&txh("<p class=\"mute\">Noch keine. Vor jedem Import entsteht eine in <code>data/backup/</code>.</p>"));
    } else {
        o.push_str("<ul class=\"bklist\">");
        for b in backups.iter().rev() {
            o.push_str(&format!("<li><code>{}</code></li>", esc(b)));
        }
        o.push_str(&txh("</ul><p class=\"mute\">Zurückspielen: Ostrich beenden, <code>ostrich state-import data/ data/backup/&lt;Datei&gt;</code> ausführen, Ostrich starten.</p>"));
    }
    page("backup", tx("Sicherung"), &o, true)
}

/// Vorschau: was sich ändert, was verworfen wird, und die Schalter zum Anpassen oder Übernehmen.
pub fn preview_page(ex: &Export, data: &str, sel: &[String], plan: &Result<Plan, String>) -> Resp {
    let mut o = txh("<div class=\"row\"><h1>Import: Vorschau</h1></div>");
    o.push_str(&format!(
        "<p class=\"mute\">{t1} {} {t2} {} {} {t3} {}.</p>",
        esc(&ex.ostrich_version),
        crate::querylog::date_string(ex.created),
        crate::querylog::time_string(ex.created),
        esc(&ex.parts.join(", ")),
        t1 = tx("Datei von Ostrich"),
        t2 = tx("vom"),
        t3 = tx("mit:")
    ));
    o.push_str("<form method=\"post\" action=\"/backup/preview\" class=\"fields stack\">");
    o.push_str(&format!(
        "<textarea name=\"data\" hidden>{}</textarea>",
        esc(data)
    ));
    let offer: Vec<&str> = PARTS
        .iter()
        .copied()
        .filter(|p| {
            ex.parts.iter().any(|x| x == p)
                || (matches!(*p, "rules" | "lists") && ex.parts.iter().any(|x| x == "profiles"))
        })
        .collect();
    o.push_str(&checks(sel, &offer));
    match plan {
        Err(e) => o.push_str(&format!(
            "<p class=\"notice\">{}</p><button class=\"btn\">{t1}</button>",
            esc(e),
            t1 = tx("[ Vorschau aktualisieren ]")
        )),
        Ok(p) => {
            o.push_str(&txh("<h2>Das ändert sich</h2><ul class=\"bklist\">"));
            for l in &p.lines {
                o.push_str(&format!("<li>{}</li>", esc(l)));
            }
            o.push_str("</ul>");
            if !p.warnings.is_empty() {
                o.push_str(&txh(
                    "<h2>Verworfen oder angepasst</h2><ul class=\"bklist\">",
                ));
                for w in p.warnings.iter().take(30) {
                    o.push_str(&format!("<li>{}</li>", esc(w)));
                }
                if p.warnings.len() > 30 {
                    o.push_str(&format!(
                        "<li>{t1} {} {t2}</li>",
                        p.warnings.len() - 30,
                        t1 = tx("… und"),
                        t2 = tx("weitere")
                    ));
                }
                o.push_str("</ul>");
            }
            o.push_str(&txh("<div class=\"actions\"><button class=\"btn\">[ Vorschau aktualisieren ]</button><button class=\"btn\" formaction=\"/backup/apply\">[ Übernehmen ]</button><a href=\"/backup\">Abbrechen</a></div>"));
        }
    }
    o.push_str("</form>");
    page("backup", tx("Import: Vorschau"), &o, true)
}
