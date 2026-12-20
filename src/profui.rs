//! Oberfläche für Profile: Umschalter auf den Seiten Regeln, Listen und Sicherheit sowie die Seite „Profile“.
use crate::admin::{Resp, esc, page, with_profile_forms, with_profile_url};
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
    let mut o = String::from(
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
    o.push_str("<a href=\"/profiles\">+ Neu</a></nav>");
    let devs = devices_of(st, pid);
    let who = if devs.is_empty() {
        "Noch kein Gerät zugeordnet.".to_string()
    } else {
        format!(
            "Gilt für {} {}: {}.",
            devs.len(),
            if devs.len() == 1 { "Gerät" } else { "Geräte" },
            esc(&devs.join(", "))
        )
    };
    let extra = if pid == STANDARD {
        " Dazu gehören der Altzugang und Anfragen ohne Schlüssel."
    } else {
        ""
    };
    o.push_str(&format!(
        "<p class=\"mute\">{who}{extra} <a href=\"/profiles\">Profile verwalten</a></p></div>"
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
        .map(|c| c.name.to_string())
        .collect();
    if !p.services.is_empty() {
        let names: Vec<&str> = p
            .services
            .iter()
            .filter_map(|id| crate::catalog::service(id))
            .map(|s| s.name)
            .collect();
        parts.push(format!("Dienste gesperrt: {}", names.join(", ")));
    }
    if !p.rules.is_empty() {
        parts.push(format!("{} Regeln", p.rules.len()));
    }
    if !p.lists.is_empty() {
        parts.push(format!("{} eigene Listen", p.lists.len()));
    }
    let ss = p.safesearch;
    if ss.google || ss.bing || ss.duckduckgo || ss.youtube > 0 {
        parts.push("Sichere Suche an".into());
    }
    if parts.is_empty() {
        "Nichts eingeschaltet.".into()
    } else {
        esc(&parts.join(" · "))
    }
}

pub fn profiles_page(st: &State, error: Option<&str>, server: &[String]) -> Resp {
    let mut body = String::from(
        "<div class=\"row\"><h1>Profile</h1></div><p class=\"mute\">Ein Profil bündelt Regeln, Listen, Dienste, Sicherheit, Sichere Suche und Zeitpläne. Jedes Gerät gehört zu genau einem Profil. Geräte ordnest du unter „Geräte“ zu.</p>",
    );
    match error {
        Some("name") => {
            body.push_str("<p class=\"notice\">Gib dem Profil einen Namen (bis 30 Zeichen).</p>");
        }
        Some("viele") => body.push_str(&format!(
            "<p class=\"notice\">Mehr als {MAX_PROFILES} Profile sind nicht möglich.</p>"
        )),
        Some("fehler") => body.push_str("<p class=\"notice\">Speichern hat nicht geklappt.</p>"),
        Some("fallback") => {
            body.push_str("<p class=\"notice\">Upstream und Fallback müssen verschieden sein.</p>");
        }
        _ => {}
    }
    for p in &st.profiles {
        let n = devices_of(st, &p.id).len();
        let std = p.id == STANDARD;
        let q = esc(&p.id);
        body.push_str(&format!(
            "<section class=\"pr\"><div class=\"row\"><h2>{}{}</h2><span class=\"meta\">{} {}</span></div><p class=\"mute\">{}</p><div class=\"acts\"><a class=\"btn sm\" href=\"{}\">[ Einstellungen ]</a>{}</div>",
            esc(&p.name),
            if std { " <span class=\"mute\">(Vorgabe)</span>" } else { "" },
            n,
            if n == 1 { "Gerät" } else { "Geräte" },
            summary(p),
            esc(&with_profile_url("/lists", &p.id)),
            if std {
                String::new()
            } else {
                format!("<a class=\"btn sm\" href=\"/profiles/confirm?id={q}\">[ Löschen ]</a>")
            }
        ));
        let select = |name: &str, cur: Option<&str>| {
            let mut o = format!(
                "<select name=\"{name}\"><option value=\"\"{}>Vorgabe des Servers</option>",
                if cur.is_none() { " selected" } else { "" }
            );
            for (k, l) in crate::views::UPSTREAM_LABELS {
                o.push_str(&format!(
                    "<option value=\"{k}\"{}>{}</option>",
                    if cur == Some(k) { " selected" } else { "" },
                    esc(l)
                ));
            }
            o.push_str("</select>");
            o
        };
        // Die ganze Kette im Klartext: erst der eigene Upstream, dann der eigene Fallback, am Ende der Server.
        let label = |k: &Option<String>| {
            k.as_deref()
                .and_then(crate::views::preset_choice)
                .map(|(_, u)| crate::views::upstream_label(&u))
        };
        let srv = if server.is_empty() {
            "Server".to_string()
        } else {
            format!("Server ({})", server.join(", "))
        };
        let chain = match (label(&p.upstream), label(&p.upstream_fallback)) {
            (Some(u), Some(f)) => format!("{u} → {f} → {srv}"),
            (Some(u), None) => format!("{u} → {srv}"),
            (None, Some(f)) => format!("{srv} → {f}"),
            (None, None) => srv,
        };
        body.push_str(&format!(
            "<form method=\"post\" action=\"/profiles/upstream\" class=\"fields ren\"><input type=\"hidden\" name=\"id\" value=\"{}\"><label>Upstream{}</label><label>Fallback{}</label><button class=\"btn sm\">[ Speichern ]</button><p class=\"mute\">Reihenfolge bei Ausfall: {}</p></form>",
            esc(&p.id),
            select("upstream", p.upstream.as_deref()),
            select("fallback", p.upstream_fallback.as_deref()),
            esc(&chain)
        ));
        body.push_str(&format!(
            "<form method=\"post\" action=\"/profiles/rename\" class=\"fields ren\"><input type=\"hidden\" name=\"id\" value=\"{}\"><label>Name<input name=\"name\" value=\"{}\" maxlength=\"30\" required></label><button class=\"btn sm\">[ Umbenennen ]</button></form></section>",
            esc(&p.id),
            esc(&p.name)
        ));
    }
    let mut opts = String::new();
    opts.push_str("<optgroup label=\"Vorlage\">");
    for t in &crate::templates::TEMPLATES {
        if t.needs_schedule && crate::admin::who().is_some() {
            continue;
        }
        opts.push_str(&format!(
            "<option value=\"vorlage:{}\">{}</option>",
            t.id,
            esc(t.name)
        ));
    }
    opts.push_str("</optgroup><optgroup label=\"Kopie\">");
    for p in &st.profiles {
        opts.push_str(&format!(
            "<option value=\"copy:{}\">Kopie von {}</option>",
            esc(&p.id),
            esc(&p.name)
        ));
    }
    opts.push_str("</optgroup>");
    let mut tdesc = String::from("<ul class=\"tdesc\">");
    for t in &crate::templates::TEMPLATES {
        if t.needs_schedule && crate::admin::who().is_some() {
            continue;
        }
        tdesc.push_str(&format!("<li><b>{}</b>: {}</li>", esc(t.name), esc(t.desc)));
    }
    tdesc.push_str("</ul>");
    body.push_str(&format!(
        "<h2>Neues Profil</h2><form method=\"post\" action=\"/profiles/new\" class=\"fields\"><label>Name<input name=\"name\" required maxlength=\"30\" placeholder=\"z. B. Kinder\"></label><label>Start<select name=\"from\">{opts}<option value=\"empty\">Leer (nichts eingeschaltet)</option></select></label><button class=\"btn\">[ Anlegen ]</button></form>{tdesc}"
    ));
    page("profiles", "Profile", &body, true)
}

pub fn delete_confirm(st: &State, id: &str) -> Resp {
    let Some(p) = st.profiles.iter().find(|p| p.id == id && p.id != STANDARD) else {
        return crate::admin::redirect("/profiles", None);
    };
    let n = devices_of(st, id).len();
    let body = format!(
        "<div class=\"row\"><h1>Profil löschen</h1></div><p class=\"notice\"><strong>Achtung:</strong> Das Profil <b>{}</b> mit allen seinen Einstellungen wird gelöscht. {} Das lässt sich nicht rückgängig machen.</p><form method=\"post\" action=\"/profiles/delete\" class=\"actions\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"btn\">[ Löschen ]</button><a href=\"/profiles\">Abbrechen</a></form>",
        esc(&p.name),
        if n == 0 {
            "Es sind keine Geräte zugeordnet.".to_string()
        } else {
            format!("Die {n} zugeordneten Geräte wechseln zum Profil „Standard“.")
        },
        esc(id)
    );
    page("profiles", "Profil löschen", &body, true)
}
