//! Seite „KI“: Dienste im Log und KI-Einordnung, gegliedert in Schalter, Verbindung, Limits, Verbrauch und Budgets.
use crate::admin::{Resp, esc, page};
use crate::ai::{KeySrc, Settings, dollars};
use crate::app::App;
use crate::i18n::{tx, txf, txh};
use crate::views::num;
use std::collections::HashMap;

fn dollars_in(v: f64) -> String {
    if v > 0.0 {
        format!("{v}")
    } else {
        String::new()
    }
}

fn section(title: &str, intro: &str, body: &str) -> String {
    format!(
        "<section class=\"ai\"><h2>{}</h2>{}{body}</section>",
        title,
        if intro.is_empty() {
            String::new()
        } else {
            format!("<p class=\"mute\">{intro}</p>")
        }
    )
}

pub fn ai_page(app: &App, q: &HashMap<String, String>) -> Resp {
    let c = &app.cfg;
    let s = app.svc.ai.status(c);
    let set: Settings = app.svc.ai.settings();
    let msg = match q.get("m").map(String::as_str) {
        Some("gespeichert") => tx("Gespeichert."),
        Some("eingabe") => tx("Ungültige Eingabe."),
        Some("modelle") => tx("Modellliste geladen."),
        Some("fehler") => tx("Speichern fehlgeschlagen. Ist das Datenverzeichnis beschreibbar?"),
        _ => "",
    };
    let mut b = format!("<div class=\"row\"><h1>{}</h1></div>", tx("KI und Dienste"));
    match q.get("m").map(String::as_str) {
        Some("keyok") => b.push_str(&format!(
            "<p class=\"notice\">{} {}</p>",
            tx("Schlüssel gültig:"),
            esc(q.get("e").map_or("", String::as_str))
        )),
        Some("keyfehler") => b.push_str(&format!(
            "<p class=\"notice\"><strong>{}</strong> {}<br>{}</p>",
            tx("Schlüssel abgelehnt oder nicht prüfbar:"),
            esc(q.get("e").map_or("", String::as_str)),
            tx("Bei HTTP 401 oder 402 ist der Schlüssel ungültig oder das Guthaben bei OpenRouter aufgebraucht (es meldet das teils als „User not found“). Prüfe Credits und Keys bei OpenRouter.")
        )),
        _ => {}
    }
    if q.get("m").map(String::as_str) == Some("modellfehler") {
        b.push_str(&format!(
            "<p class=\"notice\">{} {}</p>",
            tx("Modellliste konnte nicht geladen werden:"),
            esc(q.get("e").map_or("", String::as_str))
        ));
    }
    if !msg.is_empty() {
        b.push_str(&format!("<p class=\"notice\">{msg}</p>"));
    }

    // 1. Quellen für „Dienste im Log“ (ohne KI).
    let (own, cat) = (app.svc.label_count(), app.svc.catalog_len());
    let src = format!(
        "<a href=\"{}\" rel=\"noopener\">AdGuard companiesdb</a>",
        crate::services::ADGUARD_HOME
    );
    let sources = if c.services_db {
        txf(
            "Das Log nennt zu vielen Domains Dienst, Firma und Zweck. Quellen: {0} eigene Beschriftungen und die Firmendaten der {1} (CC BY-SA 4.0) mit {2} Domains. Die Anzeige ändert keinen Filter.",
            &[&num(own as u64), &src, &num(cat as u64)],
        )
    } else {
        txf(
            "Das Log nennt zu {0} Domains Dienst, Firma und Zweck aus eigenen Beschriftungen. Die Firmendaten sind aus (`services_db = false`).",
            &[&num(own as u64)],
        )
    };
    b.push_str(&section(tx("Quellen"), &sources, ""));

    // 2. Schalter und Zustand.
    let state = if !s.enabled {
        tx("Aus")
    } else if !s.configured {
        tx("An, aber Modell fehlt")
    } else if !s.running {
        tx("Pausiert (Not-Aus)")
    } else if s.budget_stop {
        tx("Gestoppt: Monatsbudget erreicht")
    } else if s.paused_secs > 0 {
        tx("Pausiert nach Fehlern")
    } else {
        tx("Läuft")
    };
    let toggle = format!(
        "<form method=\"post\" action=\"/ai/toggle\" class=\"inline\"><input type=\"hidden\" name=\"enabled\" value=\"{}\"><button class=\"btn\">{}</button></form>",
        if s.enabled { "0" } else { "1" },
        if s.enabled {
            tx("[ Ausschalten ]")
        } else {
            tx("[ Einschalten ]")
        }
    );
    let pause = if s.enabled && s.configured {
        let now_btn = "<form method=\"post\" action=\"/ai/action\" class=\"inline\"><input type=\"hidden\" name=\"action\" value=\"now\"><button class=\"btn\">".to_string() + tx("[ Jetzt einordnen ]") + "</button></form>";
        let (a, l) = if s.running {
            ("stop", tx("[ Pausieren (Not-Aus) ]"))
        } else {
            ("start", tx("[ Fortsetzen ]"))
        };
        format!(
            "{}<form method=\"post\" action=\"/ai/action\" class=\"inline\"><input type=\"hidden\" name=\"action\" value=\"{a}\"><button class=\"btn\">{l}</button></form>",
            if s.running { now_btn } else { String::new() }
        )
    } else {
        String::new()
    };
    b.push_str(&section(
        tx("KI-Einordnung"),
        tx("Ordnet Domains ein, die keine Quelle kennt. Gesendet werden nur Domainnamen, die KI sperrt nie."),
        &format!(
            "<p class=\"state\"><b>{}</b></p><div class=\"actions\">{toggle}{pause}</div>",
            esc(state)
        ),
    ));

    // 3. Verbindung: Endpunkt, Modell, Schlüssel in einem Formular.
    let key_state = match s.key_src {
        KeySrc::Env => tx("aus der Umgebung (.env), hat Vorrang").to_string(),
        KeySrc::Ui => format!(
            "{} {}, {} {}",
            tx("gesetzt"),
            esc(&s.key_hint),
            s.key_len,
            tx("Zeichen")
        ),
        KeySrc::Toml => format!("{} {}", tx("aus ostrich.toml"), esc(&s.key_hint)),
        KeySrc::None => tx("nicht gesetzt").to_string(),
    };
    let del = if s.key_src == KeySrc::Ui {
        format!(
            "<button class=\"btn\" name=\"delkey\" value=\"1\" formnovalidate>{}</button>",
            tx("[ Schlüssel löschen ]")
        )
    } else {
        String::new()
    };
    // Modellauswahl: Liste vom Anbieter (Dropdown) oder, solange sie fehlt, ein Textfeld.
    let (loaded_at, models) = app.svc.ai.models();
    let price = |m: &crate::ai::Model| match (m.prompt, m.completion) {
        (Some(p), Some(c)) if p == 0.0 && c == 0.0 => tx("kostenlos").to_string(),
        (Some(p), Some(c)) => format!("${p:.2} / ${c:.2}"),
        _ => String::new(),
    };
    let opt = |m: &crate::ai::Model| {
        let pr = price(m);
        format!(
            "<option value=\"{}\"{}>{}{}</option>",
            esc(&m.id),
            if m.id == set.model { " selected" } else { "" },
            esc(&m.id),
            if pr.is_empty() {
                String::new()
            } else {
                format!(" · {pr}")
            }
        )
    };
    let model_ctl = if models.is_empty() {
        format!(
            "<input name=\"model_custom\" value=\"{}\" placeholder=\"{}\">",
            esc(&set.model),
            esc(tx("z. B. meta-llama/llama-3.3-70b-instruct:free"))
        )
    } else {
        let rec = crate::ai::recommended(&models);
        let rec_ids: Vec<&str> = rec.iter().map(|m| m.id.as_str()).collect();
        let mut o = format!(
            "<select name=\"model\"><option value=\"\">{}</option>",
            esc(tx("– Modell wählen –"))
        );
        if !set.model.is_empty() && !models.iter().any(|m| m.id == set.model) {
            o.push_str(&format!(
                "<option value=\"{0}\" selected>{0} ({1})</option>",
                esc(&set.model),
                esc(tx("nicht in der Liste"))
            ));
        }
        if !rec.is_empty() {
            o.push_str(&format!(
                "<optgroup label=\"{}\">",
                esc(tx("Empfohlen: günstig, reicht für Domains"))
            ));
            for m in &rec {
                o.push_str(&opt(m));
            }
            o.push_str("</optgroup>");
        }
        let free: Vec<&crate::ai::Model> = models
            .iter()
            .filter(|m| m.free() && !rec_ids.contains(&m.id.as_str()))
            .collect();
        if !free.is_empty() {
            o.push_str(&format!(
                "<optgroup label=\"{}\">",
                esc(tx("Kostenlos (mit strengem Tageslimit)"))
            ));
            for m in free {
                o.push_str(&opt(m));
            }
            o.push_str("</optgroup>");
        }
        let mut rest: Vec<&crate::ai::Model> = models
            .iter()
            .filter(|m| !m.free() && !rec_ids.contains(&m.id.as_str()))
            .collect();
        rest.sort_by(|a, b| {
            let k = |m: &crate::ai::Model| m.prompt.unwrap_or(0.0) + m.completion.unwrap_or(0.0);
            k(a).total_cmp(&k(b)).then_with(|| a.id.cmp(&b.id))
        });
        if !rest.is_empty() {
            o.push_str(&format!(
                "<optgroup label=\"{}\">",
                esc(tx("Alle, nach Preis"))
            ));
            for m in rest.iter().take(300) {
                o.push_str(&opt(m));
            }
            o.push_str("</optgroup>");
        }
        o.push_str("</select>");
        format!(
            "{o}<input name=\"model_custom\" value=\"\" placeholder=\"{}\">",
            esc(tx("oder Modell-ID von Hand"))
        )
    };
    let models_note = if models.is_empty() {
        tx("Noch keine Modellliste geladen.").to_string()
    } else {
        txf(
            "{0} Modelle, Preise in $ je 1 Mio. Token (Eingabe / Ausgabe), geladen {1}.",
            &[
                &num(models.len() as u64),
                &crate::querylog::date_string(loaded_at),
            ],
        )
    };
    let auto = if set.url.trim().is_empty() && s.url == crate::ai::OPENROUTER_URL {
        tx("OpenRouter (automatisch)").to_string()
    } else {
        esc(&s.url)
    };
    b.push_str(&section(
        tx("Verbindung"),
        tx("Mit einem OpenRouter-Schlüssel (sk-or-…) ist der Endpunkt automatisch OpenRouter. Ein eigenes Ollama trägst du unter „Eigener Endpunkt“ ein, es braucht keinen Schlüssel."),
        &format!(
            "<form method=\"post\" action=\"/ai/conn\" class=\"fields stack\">\
<label>{t_key} · {key_state}<input type=\"password\" name=\"key\" autocomplete=\"off\" placeholder=\"{ph_key}\"></label>\
<label>{t_model}{model_ctl}</label><p class=\"mute\">{models_note}</p>\
<details><summary>{t_adv}: {auto}</summary><label>{t_url}<input name=\"url\" value=\"{url}\" placeholder=\"{ph_url}\"></label></details>\
<div class=\"actions\"><button class=\"btn\">{t_save}</button>{del}</div></form>\
<div class=\"actions\"><form method=\"post\" action=\"/ai/keytest\" class=\"inline\"><button class=\"btn\">{t_test}</button></form><form method=\"post\" action=\"/ai/models\" class=\"inline\"><button class=\"btn\">{t_load}</button></form></div>\
<p class=\"mute\">{t_note}</p>",
            t_key = tx("Schlüssel"),
            ph_key = tx("Neuen Schlüssel einfügen (leer = behalten)"),
            t_model = tx("Modell"),
            t_adv = tx("Eigener Endpunkt"),
            t_url = tx("Endpunkt"),
            url = esc(&set.url),
            ph_url = esc(&c.ai_url),
            t_save = tx("[ Speichern ]"),
            t_load = tx("[ Modelle neu laden ]"),
            t_test = tx("[ Schlüssel testen ]"),
            t_note = tx("Der Schlüssel liegt in einer Datei mit Rechten 0600 im Datenverzeichnis (nicht verschlüsselt, wie das SSO-Secret) und wird nie wieder angezeigt. Ein Schlüssel aus .env (OSTRICH_AI_KEY) hat Vorrang. Die Empfehlung ist eine Faustregel nach Preis und Modellfamilie, keine Qualitätsmessung."),
        ),
    ));

    // 4. Limits und Gesamtbudget.
    let nin = |name: &str, v: String, ph: &str| {
        format!(
            "<input name=\"{name}\" value=\"{}\" placeholder=\"{}\" inputmode=\"decimal\">",
            esc(&v),
            esc(ph)
        )
    };
    b.push_str(&section(
        tx("Limits und Budgets"),
        tx("Das Tageslimit gilt pro Tag, das Monatsbudget pro Kalendermonat (jeweils UTC). Beträge in US-Dollar, leer = ohne Grenze."),
        &format!(
            "<form method=\"post\" action=\"/ai/limits\" class=\"fields grid\">\
<label>{t1}{i1}</label><label>{t2}{i2}</label><label>{t3}{i3}</label><label>{t4}{i4}</label>\
<div class=\"actions\"><button class=\"btn\">{t_save}</button></div></form>",
            t1 = tx("Token pro Tag"),
            i1 = nin(
                "daily_tokens",
                set.daily_tokens.map(|v| v.to_string()).unwrap_or_default(),
                &c.ai_daily_tokens.to_string()
            ),
            t2 = tx("Anfragen pro Tag"),
            i2 = nin(
                "daily_requests",
                set.daily_requests.map(|v| v.to_string()).unwrap_or_default(),
                &c.ai_daily_requests.to_string()
            ),
            t3 = tx("Monatsbudget gesamt ($)"),
            i3 = nin("budget_global", dollars_in(set.budget_global), ""),
            t4 = tx("Monatsbudget je Nutzer ($, Vorgabe)"),
            i4 = nin("budget_user", dollars_in(set.budget_user), ""),
            t_save = tx("[ Speichern ]"),
        ),
    ));

    // 6. Budget je Nutzer.
    let st = app.store.snapshot();
    let used = app.svc.ai.month_use();
    let mut rows = String::new();
    let mut ids: Vec<&str> = vec![""];
    ids.extend(st.users.iter().map(|u| u.id.as_str()));
    for id in ids {
        let u = used.get(id).cloned().unwrap_or_default();
        let name = if id.is_empty() {
            tx("Admin").to_string()
        } else {
            esc(id)
        };
        rows.push_str(&format!(
            "<tr><td>{name}</td><td class=\"w\">{}</td><td class=\"w\">{}</td><td class=\"w\"><input name=\"ub_{}\" value=\"{}\" placeholder=\"{}\" inputmode=\"decimal\" aria-label=\"{}\"></td></tr>",
            num(u.tokens),
            dollars(u.micro),
            esc(id),
            esc(&set.budgets.get(id).copied().map(dollars_in).unwrap_or_default()),
            esc(&if id.is_empty() { String::new() } else { dollars_in(set.budget_user) }),
            esc(tx("Eigenes Budget in $")),
        ));
    }
    b.push_str(&section(
        tx("Verbrauch und Budget je Nutzer"),
        tx("Die Kosten gehen an den Nutzer, dessen Geräte die Anfragen zur Domain stellen. Ist sein Monatsbudget aufgebraucht, werden seine neuen Domains nicht mehr eingeordnet, vorhandene Einordnungen sieht er weiter. Leeres Feld = Vorgabe von oben."),
        &format!(
            "<form method=\"post\" action=\"/ai/budgets\" class=\"fields stack\"><table class=\"plist\"><tr><th>{}</th><th class=\"w\">{}</th><th class=\"w\">{}</th><th class=\"w\">{}</th></tr>{rows}</table>\
<div class=\"actions\"><button class=\"btn\">{}</button></div></form>",
            tx("Nutzer"),
            tx("Token im Monat"),
            tx("Kosten im Monat"),
            tx("Eigenes Budget in $"),
            tx("[ Speichern ]"),
        ),
    ));
    // 5. Verbrauch heute/Monat.
    let row = |k: &str, v: String| format!("<tr><td>{k}</td><td>{v}</td></tr>");
    let mut t = String::new();
    if s.configured {
        t.push_str(&row(
            tx("Token heute"),
            txf("{0} von {1}", &[&num(s.tokens_today), &num(s.tokens_limit)]),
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
        t.push_str(&row(tx("Kosten heute"), esc(&dollars(s.cost_today))));
        let month = dollars(s.cost_month);
        t.push_str(&row(
            tx("Kosten im Monat"),
            if s.budget_global > 0.0 {
                txf("{0} von ${1}", &[&month, &format!("{}", s.budget_global)])
            } else {
                month
            },
        ));
        t.push_str(&row(tx("Token im Monat"), num(s.tokens_month)));
        t.push_str(&row(tx("Fehler heute"), num(u64::from(s.errors_today))));
        t.push_str(&row(
            tx("Domains in der Warteschlange"),
            num(s.waiting as u64),
        ));
        t.push_str(&row(tx("Gespeicherte Einordnungen"), num(s.labels as u64)));
        t.push_str(&row(
            tx("Modell"),
            format!("{} · {}", esc(&s.model), esc(&s.host)),
        ));
        if !s.last_error.is_empty() {
            t.push_str(&row(tx("Letzter Fehler"), esc(&s.last_error)));
        }
    } else {
        t.push_str(&row(tx("Gespeicherte Einordnungen"), num(s.labels as u64)));
    }
    let clear = format!(
        "<form method=\"post\" action=\"/ai/action\" class=\"inline\"><input type=\"hidden\" name=\"action\" value=\"clear\"><button class=\"btn\">{}</button></form>",
        tx("[ KI-Einordnungen löschen ]")
    );
    b.push_str(&section(
        tx("Verbrauch"),
        "",
        &format!("<table class=\"status\">{t}</table><div class=\"actions\">{clear}</div>"),
    ));

    b.push_str(&txh("<p class=\"mute\">Die KI bekommt nur registrierbare Domains (z. B. signal.org), nie Gerät, Zeit oder Nutzer, und nur von Geräten, deren Log du sehen darfst. Ihre Antworten sind Vermutungen und im Log mit „(KI)“ markiert.</p>"));
    page("ai", tx("KI und Dienste"), &b, true)
}
