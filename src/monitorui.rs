//! Seite „Überwachung“: Benachrichtigungen (ntfy, Webhook) einrichten und testen, dazu fertige Angaben für einen
//! Monitor in Uptime Kuma. Nur für den Admin.
use crate::admin::{Resp, esc, page};
use crate::app::App;
use crate::i18n::{Lang, tx, txf, txh};
use crate::notify::{self, KINDS};
use crate::querylog::now_secs;
use crate::state::NotifySettings;
use std::collections::HashMap;

/// Wert mit Beschriftung und Kopieren-Knopf (der Knopf erscheint nur mit JavaScript).
fn val(label: &str, value: &str) -> String {
    format!(
        "<div class=\"cp\"><span class=\"cpl\">{}</span><code>{}</code><button type=\"button\" class=\"mini cpb\" data-copy=\"{}\" hidden>{t1}</button></div>",
        esc(label),
        esc(value),
        esc(value),
        t1 = tx("Kopieren")
    )
}

fn message(code: &str) -> &'static str {
    match code {
        "gespeichert" => tx("Gespeichert."),
        "test" => tx("Testmeldung ist raus. Das Ergebnis steht unter „Zuletzt zugestellt“."),
        "leer" => tx("Nichts eingerichtet: Trage ein Topic oder eine Webhook-Adresse ein."),
        "ntfy_server" => tx(
            "Nichts gespeichert: Der ntfy-Server braucht eine Adresse mit http:// oder https://, ohne Benutzername.",
        ),
        "topic" => tx(
            "Nichts gespeichert: Das Topic darf nur Buchstaben, Ziffern, „-“ und „_“ enthalten (höchstens 64 Zeichen).",
        ),
        "token" => tx(
            "Nichts gespeichert: Das Token darf nur sichtbare Zeichen ohne Leerzeichen enthalten.",
        ),
        "webhook" => tx(
            "Nichts gespeichert: Die Webhook-Adresse braucht http:// oder https://, ohne Benutzername.",
        ),
        "fehler" => tx("Speichern fehlgeschlagen. Ist das Datenverzeichnis beschreibbar?"),
        _ => "",
    }
}

/// Der Host einer Adresse, damit die Oberfläche nie den ganzen (geheimen) Pfad zeigt.
fn host_only(url: &str) -> String {
    url.split('/').nth(2).unwrap_or("").to_string()
}

pub fn page_html(app: &App, q: &HashMap<String, String>) -> Resp {
    let cfg = app.store.snapshot().notify.unwrap_or_default();
    let mut b = txh("<div class=\"row\"><h1>Überwachung</h1></div>");
    if let Some(m) = q.get("m").map(|m| message(m)).filter(|m| !m.is_empty()) {
        b.push_str(&format!("<p class=\"notice\">{m}</p>"));
    }

    // ---- Benachrichtigungen ----
    b.push_str(&txh("<h2>Benachrichtigungen</h2><p class=\"mute\">Ostrich meldet sich auf dem Handy, wenn etwas schiefgeht: Upstream fällt aus, Zertifikat läuft ab, Blockliste lässt sich nicht laden. Per ntfy (kostenlos, ohne Konto, auch selbst zu hosten) und per Webhook für alles andere.</p>"));
    b.push_str("<form method=\"post\" action=\"/monitor/save\" class=\"fields stack\">");
    b.push_str(&format!(
        "<label>{t1}<input name=\"ntfy_server\" value=\"{}\" placeholder=\"{}\" maxlength=\"200\" autocomplete=\"off\"></label>",
        esc(&cfg.ntfy_server),
        notify::NTFY_DEFAULT,
        t1 = tx("ntfy-Server (leer = ntfy.sh)")
    ));
    b.push_str(&format!(
        "<label>{t1}<input name=\"ntfy_topic\" value=\"{}\" placeholder=\"{t2}\" maxlength=\"64\" autocomplete=\"off\" spellcheck=\"false\"></label>",
        esc(&cfg.ntfy_topic),
        t1 = tx("ntfy-Topic"),
        t2 = tx("leer = ntfy aus")
    ));
    if cfg.ntfy_topic.is_empty() {
        b.push_str(&format!(
            "<p class=\"mute\">{t1}</p>{}",
            val(tx("Vorschlag"), &notify::suggest_topic()),
            t1 = tx("Auf ntfy.sh ist das Topic das einzige Passwort: Wer es kennt, liest und schreibt mit. Nimm ein langes, zufälliges. In der ntfy-App dasselbe Topic abonnieren.")
        ));
    }
    let token_set = !cfg.ntfy_token.is_empty();
    b.push_str(&format!(
        "<label>{t1}<input name=\"ntfy_token\" type=\"password\" autocomplete=\"off\" maxlength=\"200\" placeholder=\"{}\"></label>",
        if token_set { tx("gesetzt, leer lassen = behalten") } else { tx("nur für geschützte Server") },
        t1 = tx("ntfy-Zugriffstoken (optional)")
    ));
    if token_set {
        b.push_str(&format!(
            "<label class=\"chk\"><input type=\"checkbox\" name=\"token_clear\" value=\"1\"><span>{}</span></label>",
            tx("Token entfernen")
        ));
    }
    let hook_set = !cfg.webhook_url.is_empty();
    b.push_str(&format!(
        "<label>{t1}<input name=\"webhook_url\" autocomplete=\"off\" maxlength=\"500\" placeholder=\"{}\"></label>",
        if hook_set {
            txf("gesetzt ({0}), leer lassen = behalten", &[&host_only(&cfg.webhook_url)])
        } else {
            tx("https://… (JSON per POST)").to_string()
        },
        t1 = tx("Webhook-Adresse (optional)")
    ));
    if hook_set {
        b.push_str(&format!(
            "<label class=\"chk\"><input type=\"checkbox\" name=\"webhook_clear\" value=\"1\"><span>{}</span></label>",
            tx("Webhook entfernen")
        ));
    }
    b.push_str(&format!(
        "<fieldset class=\"checks\"><legend>{}</legend>",
        tx("Was gemeldet wird")
    ));
    for (id, label, hint) in KINDS {
        let on = !cfg.off.iter().any(|k| k == id);
        b.push_str(&format!(
            "<label class=\"chk\"><input type=\"checkbox\" name=\"ev_{id}\" value=\"1\"{}><span><b>{}</b> <small class=\"mute\">{}</small></span></label>",
            if on { " checked" } else { "" },
            tx(label),
            tx(hint)
        ));
    }
    b.push_str("</fieldset>");
    let cur = if cfg.lang.is_empty() {
        crate::i18n::lang().code()
    } else {
        notify::lang_of(&cfg).code()
    };
    let langs: Vec<(&str, &str)> = Lang::ALL.iter().map(|l| (l.code(), l.name())).collect();
    b.push_str(&format!(
        "<fieldset><legend>{}</legend>{}</fieldset>",
        tx("Sprache der Meldungen"),
        crate::views::radios("lang", cur, &langs)
    ));
    b.push_str(&txh("<button class=\"btn\">[ Speichern ]</button></form>"));
    b.push_str(&txh("<p class=\"mute\">Die Meldungen nennen nie Domains aus deinem Log, nur Upstream-Hosts, Listennamen und Versionen. Topic, Token und Webhook-Adresse stehen nicht in der Sicherungsdatei und werden hier nie wieder angezeigt.</p>"));

    b.push_str(&format!(
        "<form method=\"post\" action=\"/monitor/test\" class=\"fields\"><button class=\"btn\">{}</button></form>",
        tx("[ Testmeldung senden ]")
    ));

    // ---- Zustellungen ----
    let hist = app.notify.history();
    if !hist.is_empty() {
        let now = now_secs();
        b.push_str(&format!("<h2>{}</h2><table>", tx("Zuletzt zugestellt")));
        for d in hist {
            b.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td class=\"{}\">{}</td></tr>",
                esc(&crate::views::ago(now.saturating_sub(d.at))),
                esc(d.event),
                d.channel,
                if d.error.is_some() { "down" } else { "ok" },
                match &d.error {
                    None => tx("angekommen").to_string(),
                    Some(e) => esc(e),
                }
            ));
        }
        b.push_str("</table>");
    }

    // ---- Uptime Kuma ----
    let base = crate::views::public_base(app);
    b.push_str(&txh("<h2>Überwachung mit Uptime Kuma</h2><p class=\"mute\">Lege in Uptime Kuma einen Monitor vom Typ „HTTP(s) - Keyword“ an. Der Aufruf schickt eine echte DNS-Anfrage (example.com) durch die Upstream-Kette, am Cache vorbei, ohne Log und Statistik. So fällt auch ein Fehler im Reverse-Proxy, im Zertifikat oder beim Upstream auf, nicht nur ein toter Prozess.</p>"));
    b.push_str(&val(tx("Typ"), "HTTP(s) - Keyword"));
    b.push_str(&val("URL", &format!("{base}/dns-query/_check")));
    b.push_str(&val(tx("Schlüsselwort"), "dns ok"));
    b.push_str(&val(tx("Intervall"), "60"));
    b.push_str(&txh("<p class=\"mute\">Antwort „200 dns ok 23 ms“ heißt: alles in Ordnung. Bei einem Fehler kommt 503 mit dem Grund. Ein Ergebnis gilt 10 Sekunden, häufigeres Abfragen belastet den Upstream nicht. Kuma prüft dabei auch, wann das Zertifikat abläuft („Zertifikatsablauf-Benachrichtigung“ im Monitor).</p>"));
    // Live-Zahlen als zweiter Monitor: Alarm bei „keine aktiven Geräte“ oder zu hoher Blockquote.
    b.push_str(&txh("<h2>Live-Zahlen für Uptime Kuma</h2><p class=\"mute\">Ein zweiter Monitor vom Typ „HTTP(s) - Json Query“ liefert Alarme aus den Live-Zahlen: Anfragen pro Minute, aktive Geräte und Nutzer, Blockquote. Kuma zeigt dazu nur grün oder rot, den Verlauf siehst du in der Statistik von Ostrich.</p>"));
    if app.cfg.metrics_token.is_empty() {
        b.push_str(&format!(
            "<p class=\"notice\">{}</p>",
            tx("Aus: Setze metrics_token in der Konfiguration (mindestens 32 zufällige Zeichen), dann steht der Endpunkt bereit. Es ist dasselbe Token wie für /metrics.")
        ));
    } else {
        b.push_str(&val(tx("Typ"), "HTTP(s) - Json Query"));
        b.push_str(&val("URL", &format!("{base}/live.json")));
        b.push_str(&val(
            "Header",
            r#"{"Authorization": "Bearer <metrics_token>"}"#,
        ));
        b.push_str(&val("Json Query", "active_devices > 0"));
        b.push_str(&val(tx("Erwarteter Wert"), "true"));
        b.push_str(&format!(
            "<p class=\"mute\">{}</p>",
            tx("Für &lt;metrics_token&gt; setzt du das Token aus deiner Konfiguration ein. Es steht aus Sicherheitsgründen nicht auf dieser Seite. Weitere Abfragen: block_rate_pct &lt; 60 (Blockquote der letzten 24 Stunden) oder queries_per_min &gt; 0. Die Antwort enthält nur Zahlen (queries_per_min, active_devices, devices_total, active_users, users_total, queries_24h, blocked_24h, block_rate_pct), keine Domains und keine Namen.")
        ));
    }
    let c = &app.cfg;
    if !c.dot_listen.is_empty() && !c.dot_domain.is_empty() {
        let port = c.dot_listen.rsplit_once(':').map_or("853", |(_, p)| p);
        b.push_str(&format!(
            "<p class=\"mute\">{}</p>",
            tx("Für DoT zusätzlich ein Monitor vom Typ „TCP-Port“:")
        ));
        b.push_str(&val(tx("Hostname"), &c.dot_domain));
        b.push_str(&val("Port", port));
    }
    b.push_str(&txh("<p class=\"mute\"><strong>Wichtig:</strong> Läuft Uptime Kuma auf demselben Server wie Ostrich, merkt es einen Serverausfall nicht, denn dann fällt es mit aus. Betreibe den Monitor dann zusätzlich von einem anderen Ort aus. Uptime Kuma kann seine Meldungen selbst an ntfy schicken, das Topic dafür richtest du in Kuma unter „Benachrichtigungen“ ein.</p>"));
    b.push_str("<script src=\"/static/copy.js\" defer></script>");
    page("monitor", tx("Überwachung"), &b, true)
}

/// Einstellungen speichern. Gibt den Code der Meldung zurück (`?m=`).
pub fn save(app: &App, f: &HashMap<String, String>) -> &'static str {
    let get = |k: &str| f.get(k).map_or("", |v| v.trim());
    let mut n: NotifySettings = app.store.snapshot().notify.unwrap_or_default();
    n.ntfy_server = match get("ntfy_server") {
        "" => String::new(),
        s => match notify::clean_url(s, 200) {
            Some(u) if u == notify::NTFY_DEFAULT => String::new(),
            Some(u) => u,
            None => return "ntfy_server",
        },
    };
    let topic = get("ntfy_topic");
    if !topic.is_empty() && !notify::valid_topic(topic) {
        return "topic";
    }
    n.ntfy_topic = topic.to_string();
    if f.contains_key("token_clear") {
        n.ntfy_token.clear();
    } else if !get("ntfy_token").is_empty() {
        if !notify::valid_token(get("ntfy_token")) {
            return "token";
        }
        n.ntfy_token = get("ntfy_token").to_string();
    }
    if f.contains_key("webhook_clear") {
        n.webhook_url.clear();
    } else if !get("webhook_url").is_empty() {
        let Some(u) = notify::clean_url(get("webhook_url"), 500) else {
            return "webhook";
        };
        n.webhook_url = u;
    }
    n.lang = Lang::parse(get("lang")).map_or(String::new(), |l| l.code().to_string());
    n.off = KINDS
        .iter()
        .filter(|(id, ..)| !f.contains_key(&format!("ev_{id}")))
        .map(|(id, ..)| (*id).to_string())
        .collect();
    let saved = app.store.update(|s| {
        let cur = s.notify.get_or_insert_with(Default::default);
        n.sent = std::mem::take(&mut cur.sent);
        *cur = n;
    });
    if saved.is_ok() {
        "gespeichert"
    } else {
        "fehler"
    }
}

/// Testmeldung. Gibt den Code der Meldung zurück.
pub async fn test(app: &App) -> &'static str {
    if notify::send_test(app).await {
        "test"
    } else {
        "leer"
    }
}
