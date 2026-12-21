//! Oberfläche für Profile: Umschalter auf den Seiten Regeln, Listen und Sicherheit sowie die Seite „Profile“.
use crate::admin::{Resp, esc, page, with_profile_forms, with_profile_url};
use crate::i18n::{tx, txf, txh};
use crate::state::{Profile, STANDARD, State};

/// Höchstzahl der Profile. Jedes kostet nur Einstellungen, die Listen werden geteilt, aber die Bedienung soll übersichtlich bleiben.
pub const MAX_PROFILES: usize = 12;

/// Kennung aus einem Namen: klein, nur a-z, 0-9 und „-“, eindeutig, nie „standard“.
pub fn new_id(st: &State, name: &str) -> String {
    let mut base: String = name
        .to_lowercase()
        .chars()
        .map(|c| match c {
            'ä' => 'a',
            'ö' => 'o',
            'ü' => 'u',
            'ß' => 's',
            c if c.is_ascii_alphanumeric() => c,
            _ => '-',
        })
        .collect();
    base = base.trim_matches('-').chars().take(20).collect();
    if base.is_empty() || base == STANDARD {
        base = "profil".into();
    }
    let mut id = base.clone();
    let mut n = 2;
    while st.profiles.iter().any(|p| p.id == id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

/// Geräte, die nach diesem Profil gefiltert werden.
pub fn devices_of<'a>(st: &'a State, id: &str) -> Vec<&'a str> {
    st.devices
        .iter()
        .filter(|d| {
            d.profile == id || (id == STANDARD && !st.profiles.iter().any(|p| p.id == d.profile))
        })
        .map(|d| {
            if d.label.is_empty() {
                d.name.as_str()
            } else {
                d.label.as_str()
            }
        })
        .collect()
}

/// Umschalter oben auf Regeln, Listen und Sicherheit.
pub fn bar(st: &State, pid: &str, base: &str) -> String {
    let mut o = txh(
        "<div class=\"pbar\"><span class=\"lbl\">Profil</span><nav class=\"tabs\" aria-label=\"Profil\">",
    );
    for p in &st.profiles {
        o.push_str(&format!(
            "<a href=\"{}\"{}>{}</a>",
            esc(&with_profile_url(base, &p.id)),
            if p.id == pid {
                " aria-current=\"page\""
            } else {
                ""
            },
            esc(&p.name)
        ));
    }
    o.push_str(&txh("<a href=\"/profiles\">+ Neu</a></nav>"));
    let devs = devices_of(st, pid);
    let who = if devs.is_empty() {
        tx("Noch kein Gerät zugeordnet.").to_string()
    } else {
        if devs.len() == 1 {
            txf(
                "Gilt für {0} Gerät: {1}.",
                &[&devs.len(), &esc(&devs.join(", "))],
            )
        } else {
            txf(
                "Gilt für {0} Geräte: {1}.",
                &[&devs.len(), &esc(&devs.join(", "))],
            )
        }
    };
    let extra = if pid == STANDARD {
        tx(" Dazu gehören der Altzugang und Anfragen ohne Schlüssel.")
    } else {
        ""
    };
    o.push_str(&format!(
        "<p class=\"mute\">{who}{extra} <a href=\"/profiles\">{t1}</a></p></div>",
        t1 = tx("Profile verwalten")
    ));
    o
}

/// Setzt Umschalter und Profilfeld in die fertige Seite.
pub fn wrap(st: &State, pid: &str, base: &str, body: &str) -> String {
    with_profile_forms(&format!("{}{body}", bar(st, pid, base)), pid)
}

fn summary(p: &Profile) -> String {
    let mut parts: Vec<String> = p
        .categories
        .iter()
        .filter_map(|id| crate::catalog::find(id))
        .map(|c| tx(c.name).to_string())
        .collect();
    if !p.services.is_empty() {
        let names: Vec<&str> = p
            .services
            .iter()
            .filter_map(|id| crate::catalog::service(id))
            .map(|s| tx(s.name))
            .collect();
        parts.push(txf("Dienste gesperrt: {0}", &[&names.join(", ")]));
    }
    if !p.rules.is_empty() {
        parts.push(txf("{0} Regeln", &[&p.rules.len()]));
    }
    if !p.lists.is_empty() {
        parts.push(txf("{0} eigene Listen", &[&p.lists.len()]));
    }
    let ss = p.safesearch;
    if ss.google || ss.bing || ss.duckduckgo || ss.youtube > 0 {
        parts.push(tx("Sichere Suche an").into());
    }
    if parts.is_empty() {
        tx("Nichts eingeschaltet.").into()
    } else {
        esc(&parts.join(" · "))
    }
}

pub fn profiles_page(st: &State, error: Option<&str>, server: &[String]) -> Resp {
    let mut body = txh(
        "<div class=\"row\"><h1>Profile</h1></div><p class=\"mute\">Ein Profil bündelt Regeln, Listen, Dienste, Sicherheit, Sichere Suche und Zeitpläne. Jedes Gerät gehört zu genau einem Profil. Geräte ordnest du unter „Geräte“ zu.</p>",
    );
    match error {
        Some("name") => {
            body.push_str(&txh(
                "<p class=\"notice\">Gib dem Profil einen Namen (bis 30 Zeichen).</p>",
            ));
        }
        Some("viele") => body.push_str(&format!(
            "<p class=\"notice\">{t1} {MAX_PROFILES} {t2}</p>",
            t1 = tx("Mehr als"),
            t2 = tx("Profile sind nicht möglich.")
        )),
        Some("fehler") => body.push_str(&txh(
            "<p class=\"notice\">Speichern hat nicht geklappt.</p>",
        )),
        Some("fallback") => {
            body.push_str(&txh(
                "<p class=\"notice\">Upstream und Fallback müssen verschieden sein.</p>",
            ));
        }
        _ => {}
    }
    body.push_str(&format!(
        "<table class=\"plist\"><tr><th>{t1}</th><th class=\"hide-s\">{t2}</th><th class=\"w\">{t3}</th><th class=\"hide-s\">{t4}</th><th class=\"hide-s\">{t5}</th></tr>",
        t1 = tx("Name"),
        t2 = tx("Besitzer"),
        t3 = tx("Geräte"),
        t4 = tx("Einstellungen"),
        t5 = tx("Upstream")
    ));
    for p in &st.profiles {
        let n = devices_of(st, &p.id).len();
        let std = p.id == STANDARD;
        let owner = match &p.owner {
            Some(o) => esc(o),
            None => tx("Admin").to_string(),
        };
        body.push_str(&format!(
            "<tr><td><a href=\"/profiles/edit?id={}\"><b>{}</b></a>{}<div class=\"mute show-s\">{}</div></td><td class=\"hide-s\">{owner}</td><td class=\"w\">{n}</td><td class=\"hide-s mute\">{}</td><td class=\"hide-s mute\">{}</td></tr>",
            esc(&p.id),
            esc(&p.name),
            if std { txh(" <span class=\"mute\">(Vorgabe)</span>") } else { String::new() },
            esc(&chain_of(p, server)),
            summary(p),
            esc(&chain_of(p, server)),
        ));
    }
    body.push_str("</table>");
    let mut opts = String::new();
    opts.push_str("<optgroup label=\"Vorlage\">");
    for t in &crate::templates::TEMPLATES {
        if t.needs_schedule && crate::admin::who().is_some() {
            continue;
        }
        opts.push_str(&format!(
            "<option value=\"vorlage:{}\">{}</option>",
            t.id,
            esc(tx(t.name))
        ));
    }
    opts.push_str("</optgroup><optgroup label=\"Kopie\">");
    for p in &st.profiles {
        opts.push_str(&format!(
            "<option value=\"copy:{}\">{t1} {}</option>",
            esc(&p.id),
            esc(&p.name),
            t1 = tx("Kopie von")
        ));
    }
    opts.push_str("</optgroup>");
    let mut tdesc = String::from("<ul class=\"tdesc\">");
    for t in &crate::templates::TEMPLATES {
        if t.needs_schedule && crate::admin::who().is_some() {
            continue;
        }
        tdesc.push_str(&format!(
            "<li><b>{}</b>: {}</li>",
            esc(tx(t.name)),
            esc(tx(t.desc))
        ));
    }
    tdesc.push_str("</ul>");
    body.push_str(&format!(
        "<h2>{t1}</h2><form method=\"post\" action=\"/profiles/new\" class=\"fields\"><label>Name<input name=\"name\" required maxlength=\"30\" placeholder=\"{t2}\"></label><label>{t3}<select name=\"from\">{opts}<option value=\"empty\">{t4}</option></select></label><button class=\"btn\">{t5}</button></form>{tdesc}", t1 = tx("Neues Profil"), t2 = tx("z. B. Kinder"), t3 = tx("Start"), t4 = tx("Leer (nichts eingeschaltet)"), t5 = tx("[ Anlegen ]")
    ));
    page("profiles", tx("Profile"), &body, true)
}

fn chain_of(p: &Profile, server: &[String]) -> String {
    // Die ganze Kette im Klartext: erst der eigene Upstream, dann der eigene Fallback, am Ende der Server.
    let label = |k: &Option<String>| {
        k.as_deref()
            .and_then(crate::views::preset_choice)
            .map(|(_, u)| crate::views::upstream_label(&u))
    };
    let srv = if server.is_empty() {
        tx("Server").to_string()
    } else {
        txf("Server ({0})", &[&server.join(", ")])
    };
    match (label(&p.upstream), label(&p.upstream_fallback)) {
        (Some(u), Some(f)) => format!("{u} → {f} → {srv}"),
        (Some(u), None) => format!("{u} → {srv}"),
        (None, Some(f)) => format!("{srv} → {f}"),
        (None, None) => srv,
    }
}

/// Detailseite eines Profils: Umbenennen, Upstream, Einstellungen, Löschen.
pub fn profile_edit(st: &State, id: &str, error: Option<&str>, server: &[String]) -> Resp {
    let Some(p) = st.profiles.iter().find(|p| p.id == id) else {
        return crate::admin::redirect("/profiles", None);
    };
    let std = p.id == STANDARD;
    let n = devices_of(st, &p.id).len();
    let mut body = format!(
        "<p><a href=\"/profiles\">{t0}</a></p><div class=\"row\"><h1>{}{}</h1><span class=\"meta\">{n} {}</span></div><p class=\"mute\">{}</p>",
        esc(&p.name),
        if std {
            txh(" <span class=\"mute\">(Vorgabe)</span>")
        } else {
            String::new()
        },
        if n == 1 { tx("Gerät") } else { tx("Geräte") },
        summary(p),
        t0 = tx("← Alle Profile")
    );
    match error {
        Some("name") => body.push_str(&txh(
            "<p class=\"notice\">Gib dem Profil einen Namen (bis 30 Zeichen).</p>",
        )),
        Some("fehler") => body.push_str(&txh(
            "<p class=\"notice\">Speichern hat nicht geklappt.</p>",
        )),
        Some("fallback") => body.push_str(&txh(
            "<p class=\"notice\">Upstream und Fallback müssen verschieden sein.</p>",
        )),
        _ => {}
    }
    body.push_str(&format!(
        "<div class=\"acts\"><a class=\"btn sm\" href=\"{}\">{t1}</a>{}</div>",
        esc(&with_profile_url("/lists", &p.id)),
        if std {
            String::new()
        } else {
            format!(
                "<a class=\"btn sm\" href=\"/profiles/confirm?id={}\">{}</a>",
                esc(&p.id),
                tx("[ Löschen ]")
            )
        },
        t1 = tx("[ Einstellungen ]")
    ));
    let select = |name: &str, cur: Option<&str>| {
        let mut o = format!(
            "<select name=\"{name}\"><option value=\"\"{}>{t1}</option>",
            if cur.is_none() { " selected" } else { "" },
            t1 = tx("Vorgabe des Servers")
        );
        for (k, l) in crate::views::UPSTREAM_LABELS {
            o.push_str(&format!(
                "<option value=\"{k}\"{}>{}</option>",
                if cur == Some(k) { " selected" } else { "" },
                esc(tx(l))
            ));
        }
        o.push_str("</select>");
        o
    };
    body.push_str(&format!(
        "<h2>{t0}</h2><form method=\"post\" action=\"/profiles/rename\" class=\"fields ren\"><input type=\"hidden\" name=\"id\" value=\"{}\"><label>Name<input name=\"name\" value=\"{}\" maxlength=\"30\" required></label><button class=\"btn sm\">{t1}</button></form>",
        esc(&p.id),
        esc(&p.name),
        t0 = tx("Name"),
        t1 = tx("[ Umbenennen ]")
    ));
    body.push_str(&format!(
        "<h2>Upstream</h2><form method=\"post\" action=\"/profiles/upstream\" class=\"fields ren\"><input type=\"hidden\" name=\"id\" value=\"{}\"><label>Upstream{}</label><label>{t1}{}</label><button class=\"btn sm\">{t2}</button><p class=\"mute\">{t3} {}</p></form>",
        esc(&p.id),
        select("upstream", p.upstream.as_deref()),
        select("fallback", p.upstream_fallback.as_deref()),
        esc(&chain_of(p, server)),
        t1 = tx("Fallback"),
        t2 = tx("[ Speichern ]"),
        t3 = tx("Reihenfolge bei Ausfall:")
    ));
    page("profiles", &p.name, &body, true)
}

pub fn delete_confirm(st: &State, id: &str) -> Resp {
    let Some(p) = st.profiles.iter().find(|p| p.id == id && p.id != STANDARD) else {
        return crate::admin::redirect("/profiles", None);
    };
    let n = devices_of(st, id).len();
    let body = format!(
        "<div class=\"row\"><h1>{t1}</h1></div><p class=\"notice\"><strong>{t2}</strong> {t3} <b>{}</b> {t4} {} {t5}</p><form method=\"post\" action=\"/profiles/delete\" class=\"actions\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"btn\">{t6}</button><a href=\"/profiles\">{t7}</a></form>",
        esc(&p.name),
        if n == 0 {
            tx("Es sind keine Geräte zugeordnet.").to_string()
        } else {
            txf(
                "Die {0} zugeordneten Geräte wechseln zum Profil „Standard“.",
                &[&n],
            )
        },
        esc(id),
        t1 = tx("Profil löschen"),
        t2 = tx("Achtung:"),
        t3 = tx("Das Profil"),
        t4 = tx("mit allen seinen Einstellungen wird gelöscht."),
        t5 = tx("Das lässt sich nicht rückgängig machen."),
        t6 = tx("[ Löschen ]"),
        t7 = tx("Abbrechen")
    );
    page("profiles", tx("Profil löschen"), &body, true)
}
