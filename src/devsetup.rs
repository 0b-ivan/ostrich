//! Seite „Gerät einrichten“: Plattform wählen, Anleitung mit den echten Werten (DoH-Adresse, DoT-Hostname,
//! Server-IP) und Kopieren-Knopf je Wert. Die Plattform wird aus dem User-Agent vorgewählt.
use crate::admin::esc;
use crate::app::App;
use crate::i18n::{tx, txf, txh};
use crate::views::{doh_address, doq_address, dot_hostname};
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Os {
    Apple,
    Android,
    Windows,
    Linux,
    Browser,
}

const ALL: [(Os, &str, &str); 5] = [
    (Os::Apple, "apple", "iOS · macOS"),
    (Os::Android, "android", "Android"),
    (Os::Windows, "windows", "Windows"),
    (Os::Linux, "linux", "Linux"),
    (Os::Browser, "browser", "Browser"),
];

impl Os {
    pub fn parse(s: &str) -> Option<Os> {
        ALL.iter().find(|(_, k, _)| *k == s).map(|(o, ..)| *o)
    }

    /// Vorwahl aus dem User-Agent. Android vor Linux prüfen, iPadOS meldet sich als Macintosh.
    pub fn from_user_agent(ua: &str) -> Os {
        if ua.contains("Android") {
            Os::Android
        } else if ua.contains("iPhone")
            || ua.contains("iPad")
            || ua.contains("Macintosh")
            || ua.contains("Mac OS X")
        {
            Os::Apple
        } else if ua.contains("Windows") {
            Os::Windows
        } else if ua.contains("Linux") || ua.contains("X11") {
            Os::Linux
        } else {
            Os::Apple
        }
    }

    pub fn key(self) -> &'static str {
        ALL.iter()
            .find(|(o, ..)| *o == self)
            .map(|t| t.1)
            .unwrap_or("apple")
    }
}

/// Ein Wert mit Beschriftung und Kopieren-Knopf (der Knopf erscheint nur mit JavaScript).
fn val(label: &str, value: &str) -> String {
    format!(
        "<div class=\"cp\"><span class=\"cpl\">{}</span><code>{}</code><button type=\"button\" class=\"mini cpb\" data-copy=\"{}\" hidden>{t1}</button></div>",
        esc(label),
        esc(value),
        esc(value),
        t1 = tx("Kopieren")
    )
}

/// Mehrzeiliger Block zum Kopieren.
fn snippet(label: &str, text: &str) -> String {
    format!(
        "<div class=\"cp block\"><span class=\"cpl\">{}</span><button type=\"button\" class=\"mini cpb\" data-copy=\"{}\" hidden>{t1}</button><pre>{}</pre></div>",
        esc(label),
        esc(text),
        esc(text),
        t1 = tx("Kopieren")
    )
}

fn steps(items: &[&str]) -> String {
    let mut s = String::from("<ol class=\"steps\">");
    for i in items {
        s.push_str(&format!("<li>{i}</li>"));
    }
    s.push_str("</ol>");
    s
}

/// Frisch erzeugter Schlüssel für ein Gerät: Abruf-Token, Name und der Schlüssel selbst.
pub struct Reveal {
    pub tok: String,
    pub name: String,
    pub key: String,
}

/// Tabelle der Geräte: angemeldete (mit eigenem Schlüssel) und, solange der Altzugang gilt, Namen aus dem Altzugang.
fn table(app: &App) -> String {
    use crate::views::{ago, ms_text, pct};
    let now = crate::querylog::now_secs();
    let st = crate::admin::view_state(app);
    let agg = app.stats.devices(now, 7);
    let mut o = txh("<div class=\"row\"><h1>Geräte</h1></div>");
    let mut rows: Vec<(String, bool)> =
        st.devices.iter().map(|d| (d.name.clone(), false)).collect();
    let mut legacy_seen = false;
    if app.live.legacy_on() && crate::admin::who().is_none() {
        let mut l: Vec<_> = agg
            .iter()
            .filter(|(n, _)| !rows.iter().any(|(r, _)| r == *n))
            .map(|(n, a)| (n.clone(), a.last))
            .collect();
        l.sort_by_key(|(_, last)| std::cmp::Reverse(*last));
        legacy_seen = !l.is_empty();
        rows.extend(l.into_iter().map(|(n, _)| (n, true)));
    }
    if rows.is_empty() {
        o.push_str(&txh("<p class=\"notice\">Noch kein Gerät. Lege unten eines an: Name eingeben, danach zeigt Ostrich die Adresse für das Gerät.</p><p><a class=\"btn\" href=\"#neu\">[ Erstes Gerät anlegen ]</a></p>"));
    } else {
        o.push_str(&txh("<table class=\"devtab\"><tr><th>Gerät</th><th>Profil</th><th>Zuletzt</th><th>Heute</th><th class=\"w\">Geblockt</th><th class=\"w\">Gespart ≈</th><th></th></tr>"));
        for (name, legacy) in rows {
            let a = agg.get(&name).cloned().unwrap_or_default();
            let proto = {
                let mut p = Vec::new();
                if a.doh > 0 {
                    p.push("DoH");
                }
                if a.dot > 0 {
                    p.push("DoT");
                }
                if a.doq > 0 {
                    p.push("DoQ");
                }
                if a.dns > 0 {
                    p.push("DNS");
                }
                if p.is_empty() {
                    "–".to_string()
                } else {
                    p.join(" · ")
                }
            };
            let med = crate::stats::quantile_us(&a.hist, 0.5);
            let last = if a.last == 0 {
                tx("noch nie").to_string()
            } else {
                ago(now.saturating_sub(a.last))
            };
            let owner_tag = if crate::admin::who().is_none() {
                st.device_owner(&name)
                    .map(|u| format!(" <span class=\"mute\">· {}</span>", esc(u)))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let n = esc(&st.device_label(&name));
            let enc_n: String = name.clone();
            let actions = if legacy {
                txh("<span class=\"mute\">über Altzugang</span>").clone()
            } else {
                format!(
                    "<a class=\"btn small\" href=\"/setup/confirm?action=rotate&amp;name={e}\">{t1}</a> <a class=\"btn small\" href=\"/setup/confirm?action=delete&amp;name={e}\">{t2}</a>",
                    e = esc(&enc_n),
                    t1 = tx("[ Neu anmelden ]"),
                    t2 = tx("[ Löschen ]")
                )
            };
            let profile_cell = if legacy {
                tx("Standard").to_string()
            } else {
                let cur = st
                    .devices
                    .iter()
                    .find(|d| d.name == name)
                    .map_or(crate::state::STANDARD, |d| d.profile.as_str());
                let mut sel = format!(
                    "<form method=\"post\" action=\"/setup/profile\" class=\"pf\"><input type=\"hidden\" name=\"name\" value=\"{id}\"><select name=\"profile\" data-auto aria-label=\"{t1} {n}\">",
                    id = esc(&name),
                    t1 = tx("Profil von"),
                );
                for p in &st.profiles {
                    sel.push_str(&format!(
                        "<option value=\"{}\"{}>{}</option>",
                        esc(&p.id),
                        if p.id == cur { " selected" } else { "" },
                        esc(&p.name)
                    ));
                }
                sel.push_str(
                    "</select><noscript><button class=\"mini\">OK</button></noscript></form>",
                );
                sel
            };
            // Nebenwerte (Protokoll, Antwortzeit, 7 Tage) stehen klein unter dem Namen, nicht in eigenen Spalten.
            let mut side = Vec::new();
            if proto != "–" {
                side.push(proto.clone());
            }
            if med.is_some() {
                side.push(ms_text(med));
            }
            if a.q > a.today {
                side.push(txf("{0} in 7 Tagen", &[&a.q]));
            }
            let side = if side.is_empty() {
                String::new()
            } else {
                format!("<span class=\"sub\">{}</span>", esc(&side.join(" · ")))
            };
            let (saved_val, saved_span) = crate::savings::short(a.ads);
            o.push_str(&format!(
                "<tr><td class=\"nm\"><a href=\"/log?geraet={e}\">{n}</a>{owner_tag}{tag}{side}</td><td class=\"pc\">{profile_cell}</td><td class=\"la\">{last}</td><td class=\"to\">{}</td><td class=\"w\">{}</td><td class=\"w\" title=\"{span}\">{saved_val}</td><td class=\"ac\">{actions}</td></tr>",
                a.today,
                if a.q == 0 { "–".to_string() } else { pct(a.blocked, a.q) },
                span = esc(&saved_span),
                e = esc(&enc_n),
                tag = if legacy { txh(" <span class=\"tag ok\">Altzugang</span>") } else { String::new() },
            ));
        }
        o.push_str("</table>");
    }
    if app.live.legacy_on() && crate::admin::who().is_none() {
        o.push_str(&format!(
            "<p class=\"notice\">{t1}{} {t2} <a class=\"mini\" href=\"/setup/confirm?action=legacy&amp;name=-\">{t3}</a></p>",
            if legacy_seen { tx(" Geräte darüber stehen oben.") } else { "" }, t1 = tx("Der alte gemeinsame Schlüssel gilt noch."), t2 = tx("Sobald alle Geräte einen eigenen Schlüssel haben, schalte ihn ab."), t3 = tx("Altzugang abschalten")
        ));
    }
    o.push_str(&txh("<form method=\"post\" action=\"/setup/new\" class=\"fields\" id=\"neu\"><label>Neues Gerät<input name=\"name\" maxlength=\"32\" pattern=\"[A-Za-z0-9_\\-]+\" placeholder=\"z. B. pixel\" required></label>"));
    let member = crate::admin::who().is_some();
    // Kinderprofile ändert nur der Admin, also bekommt ein Mitglied dort keine neuen Geräte.
    let mut opts: Vec<&crate::state::Profile> =
        st.profiles.iter().filter(|p| !(member && p.kid)).collect();
    // Eigene Profile zuerst: Ein SSO-Admin legt Geräte vorzugsweise unter seinem Konto an.
    if let Some(me) = crate::admin::me() {
        opts.sort_by_key(|p| p.owner.as_deref() != Some(me.as_str()));
    }
    if opts.len() > 1 {
        o.push_str(&txh("<label>Profil<select name=\"profile\">"));
        for p in &opts {
            o.push_str(&format!(
                "<option value=\"{}\">{}</option>",
                esc(&p.id),
                esc(&p.name)
            ));
        }
        o.push_str("</select></label>");
    } else if let (true, Some(p)) = (member, opts.first()) {
        o.push_str(&format!(
            "<input type=\"hidden\" name=\"profile\" value=\"{}\">",
            esc(&p.id)
        ));
    }
    o.push_str(&txh(
        "<button class=\"btn small\">[ Anlegen ]</button></form>",
    ));
    o.push_str("<script src=\"/static/auto.js\" defer></script>");
    o
}

/// Rumpf der Seite. `ip` ist die öffentliche Adresse des Servers (aus `public_host`), falls bekannt.
/// Ohne `reveal` gibt es keinen Schlüssel zum Anzeigen: Dann steht nur die Tabelle mit einem Hinweis da.
pub fn body(app: &App, os: Os, ip: Option<IpAddr>, reveal: Option<&Reveal>) -> String {
    let mut o = table(app);
    o.push_str(&txh("<h2>Gerät einrichten</h2>"));
    let Some(rv) = reveal else {
        o.push_str(&txh("<p class=\"mute\">Lege oben ein Gerät an oder melde eines neu an. Die Anleitung mit dem Schlüssel erscheint dann hier. Der Schlüssel wird nur einmal gezeigt (15 Minuten), danach ist nur sein Fingerabdruck gespeichert.</p>"));
        return o;
    };
    let (slug, name) = (rv.key.as_str(), rv.name.as_str());
    o.push_str(&format!("<p class=\"notice\">{t1} <b>{}</b>{t2}</p>", esc(&crate::admin::view_state(app).device_label(name)), t1 = tx("Neuer Schlüssel für"), t2 = tx(". Er gilt sofort, der alte (falls vorhanden) nicht mehr. Die Werte unten enthalten ihn.")));
    if let Some(link) =
        crate::setuplink::make(&app.cfg.data_dir, name, slug, crate::querylog::now_secs())
    {
        let base = doh_address(app, "x", "y");
        let origin = base.split("/dns-query").next().unwrap_or("");
        o.push_str(&txh("<p class=\"mute\">Link zum Weitergeben an das Gerät. Er braucht keinen Login und gilt 7 Tage. Er enthält den Schlüssel, behandle ihn wie ein Passwort. Neu anmelden oder Löschen des Geräts entwertet ihn.</p>"));
        o.push_str(&val(tx("Einrichtungslink"), &format!("{origin}/e/{link}")));
    }
    o.push_str(&guide(
        app,
        os,
        ip,
        slug,
        name,
        &Links {
            nav: format!("/setup?rev={}", rv.tok),
            profile: format!("/setup/iphone?rev={}", rv.tok),
            qr_tok: Some(rv.tok.clone()),
        },
    ));
    o
}

/// Adressen der Seite, in der die Anleitung steht: mit Login (Geräteseite) oder öffentlich (`/e/…`).
pub struct Links {
    /// Grundadresse für die Plattform-Reiter (`?os=` wird angehängt, mit `&` oder `?`).
    pub nav: String,
    pub profile: String,
    /// Abruf-Token für den QR-Code. Öffentlich gibt es keinen QR-Code: Man ist schon auf dem Gerät.
    pub qr_tok: Option<String>,
}

/// Anleitung für eine Plattform mit den echten Werten.
pub fn guide(
    app: &App,
    os: Os,
    ip: Option<IpAddr>,
    slug: &str,
    name: &str,
    links: &Links,
) -> String {
    let mut o = String::new();
    let doh = doh_address(app, slug, name);
    let dot = dot_hostname(app, slug, name);
    let tls = app.cfg.tls_cert.is_some() || !app.cfg.acme_domain.is_empty();
    let ip_s = ip.map(|i| i.to_string());
    let ip_or = ip_s.clone().unwrap_or_else(|| "<server-ip>".into());
    let ip_note = if ip_s.is_none() {
        txh(
            "<p class=\"notice\">Die Server-Adresse ist unbekannt. Setze <code>public_host</code> in der Konfiguration und ersetze <code>&lt;server-ip&gt;</code> von Hand.</p>",
        )
    } else {
        String::new()
    };

    // Plattformen
    o.push_str(&txh("<nav class=\"tabs\" aria-label=\"Plattform\">"));
    for (p, k, label) in ALL {
        o.push_str(&format!(
            "<a href=\"{}{}os={k}\"{}>{label}</a>",
            esc(&links.nav),
            if links.nav.contains('?') {
                "&amp;"
            } else {
                "?"
            },
            if p == os {
                " aria-current=\"page\""
            } else {
                ""
            }
        ));
    }
    o.push_str("</nav>");

    match os {
        Os::Apple => {
            o.push_str(&txh("<h2>iPhone, iPad, Mac</h2>"));
            if tls {
                let qr = links.qr_tok.as_ref().map_or(String::new(), |t| {
                    format!(
                        "<form method=\"post\" action=\"/setup/iphone/qr\"><input type=\"hidden\" name=\"rev\" value=\"{}\"><button class=\"btn\">{t1}</button></form>",
                        esc(t), t1 = tx("[ QR-Code zeigen ]")
                    )
                });
                o.push_str(&format!(
                    "<div class=\"actions\"><a class=\"btn\" href=\"{}\">{t1}</a>{qr}</div>",
                    esc(&links.profile),
                    t1 = tx("[ Profil laden ]")
                ));
                o.push_str(&steps(&[
                    &txh("<b>iPhone/iPad:</b> In Safari „Profil laden“ tippen (oder den QR-Code mit der Kamera eines anderen Geräts scannen), Profil zulassen, dann <i>Einstellungen → Profil geladen → Installieren</i>."),
                    &txh("<b>Mac:</b> Profil laden, öffnen, dann <i>Systemeinstellungen → Datenschutz &amp; Sicherheit → Profile</i> und installieren."),
                ]));
                o.push_str(&txh("<p class=\"mute\">Das Profil nutzt DoH. Der Gerätename steckt im Profil und erscheint im Log. Es gibt keinen Rückfall auf einen anderen DNS-Server: Fällt Ostrich aus, ist das Internet des Geräts weg.</p>"));
            } else {
                o.push_str(&txh("<p class=\"notice\">Das Profil braucht HTTPS (<code>acme_domain</code> oder <code>tls_cert</code> in der Konfiguration).</p>"));
            }
            o.push_str(&val(tx("DoH-Adresse"), &doh));
        }
        Os::Android => {
            o.push_str(&txh("<h2>Android</h2>"));
            match &dot {
                Some(h) => {
                    o.push_str(&val(tx("Hostname (Privates DNS)"), h));
                    if let Some(qr) = crate::setup::qr_svg(h) {
                        o.push_str(&format!("<div class=\"qr small\">{qr}</div><p class=\"mute\">{t1}</p>", t1 = tx("Der QR-Code enthält nur den Hostnamen, zum Abtippen am anderen Gerät.")));
                    }
                    o.push_str(&steps(&[
                        &txh("<i>Einstellungen → Netzwerk &amp; Internet → Privates DNS</i> (je nach Hersteller unter „Verbindungen“ oder „Erweitert“)."),
                        tx("„Hostname des privaten DNS-Anbieters“ wählen, den Hostnamen einfügen, speichern."),
                        tx("Gilt für WLAN und Mobilfunk. Fällt Ostrich aus, geht auf dem Handy kein DNS mehr."),
                    ]));
                }
                None => o.push_str(&txh("<p class=\"notice\">DoT ist nicht eingerichtet. Setze <code>dot_listen</code> und <code>dot_domain</code> in der Konfiguration (Wildcard-Zertifikat nötig).</p>")),
            }
        }
        Os::Windows => {
            o.push_str(&txh("<h2>Windows 11</h2>"));
            o.push_str(&ip_note);
            o.push_str(&val(tx("DoH-Vorlage"), &doh));
            o.push_str(&val(tx("Server-Adresse"), &ip_or));
            o.push_str(&snippet(
                tx("Eingabeaufforderung als Administrator"),
                &format!("netsh dns add encryption server={ip_or} dohtemplate={doh} autoupgrade=yes udpfallback=no"),
            ));
            o.push_str(&snippet(
                tx("PowerShell als Administrator (setzt auch den DNS-Server der aktiven Adapter)"),
                &format!(
                    "Add-DnsClientDohServerAddress -ServerAddress {ip_or} -DohTemplate '{doh}' -AutoUpgrade $true -AllowFallbackToUdp $false\nGet-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {{ Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses {ip_or} }}\nClear-DnsClientCache"
                ),
            ));
            o.push_str(&steps(&[
                tx("Den Befehl als Administrator ausführen. Er trägt die DoH-Vorlage für die Server-Adresse ein."),
                &format!("<i>{t1}</i>{t2} <code>{}</code> {t3}", esc(&ip_or), t1 = tx("Einstellungen → Netzwerk &amp; Internet → (WLAN oder Ethernet) → Hardwareeigenschaften → DNS-Serverzuweisung → Bearbeiten → Manuell"), t2 = tx(", IPv4 an, als bevorzugten DNS-Server"), t3 = tx("eintragen. Bei „DNS-Verschlüsselung“ sollte jetzt „Nur verschlüsselt (DNS über HTTPS)“ stehen.")),
                &txh("Prüfen mit <code>nslookup example.com</code> und im Log von Ostrich."),
            ]));
            o.push_str(&txh("<p class=\"mute\">Nicht von uns auf Windows getestet. Die Vorlage mit Schlüssel im Pfad wird von Windows wie jede andere DoH-Vorlage gespeichert. Mit <code>udpfallback=no</code> gibt es keinen Rückfall auf unverschlüsseltes DNS. Wenn es nicht klappt, nimm den Reiter „Browser“.</p>"));
        }
        Os::Linux => {
            o.push_str(&txh("<h2>Linux (systemd-resolved)</h2>"));
            match &dot {
                Some(h) => {
                    o.push_str(&ip_note);
                    o.push_str(&snippet(
                        tx("Terminal"),
                        &format!(
                            "sudo mkdir -p /etc/systemd/resolved.conf.d\nsudo tee /etc/systemd/resolved.conf.d/ostrich.conf <<'EOF'\n[Resolve]\nDNS={ip_or}#{h}\nDNSOverTLS=yes\nDomains=~.\nEOF\nsudo systemctl restart systemd-resolved\nresolvectl status"
                        ),
                    ));
                    o.push_str(&txh("<p class=\"mute\">Der Teil hinter <code>#</code> ist der Hostname, gegen den das Zertifikat geprüft wird. Er enthält den Gerätenamen. Mit <code>DNSOverTLS=yes</code> gibt es keinen Rückfall auf unverschlüsseltes DNS. Fällt Ostrich aus, geht auf dem Rechner kein DNS mehr.</p>"));
                }
                None => o.push_str(&txh("<p class=\"notice\">DoT ist nicht eingerichtet. Setze <code>dot_listen</code> und <code>dot_domain</code> in der Konfiguration.</p>")),
            }
        }
        Os::Browser => {
            o.push_str(&txh("<h2>Browser</h2>"));
            o.push_str(&val(tx("DoH-Adresse"), &doh));
            o.push_str(&steps(&[
                &txh("<b>Firefox:</b> <i>Einstellungen → Datenschutz &amp; Sicherheit → DNS über HTTPS</i>, „Maximaler Schutz“ oder „Erhöhter Schutz“, Anbieter „Eigener“, Adresse einfügen."),
                &txh("<b>Chrome, Edge, Brave:</b> <i>Einstellungen → Datenschutz und Sicherheit → Sicherheit → Sicheres DNS verwenden</i>, „Mit: Benutzerdefiniert“, Adresse einfügen."),
                &txh("<b>Safari:</b> nutzt das System, siehe „iOS · macOS“."),
            ]));
            o.push_str(&txh(
                "<p class=\"mute\">Gilt nur für diesen Browser, nicht für andere Programme.</p>",
            ));
        }
    }
    if os != Os::Browser
        && let Some(q) = doq_address(app, slug, name)
    {
        o.push_str(&txh("<h2>DoQ (DNS über QUIC)</h2>"));
        o.push_str(&val(tx("DoQ-Adresse"), &q));
        o.push_str(&txh("<p class=\"mute\">DoQ läuft auf UDP-Port 853 und ist schneller beim Verbindungsaufbau, aber <b>kein Betriebssystem unterstützt es von Haus aus</b>: weder iOS, Android noch Windows oder systemd-resolved. Es braucht einen Client, der DoQ kann, zum Beispiel die AdGuard-Apps (als „Eigener DNS-Server“), <code>dnsproxy</code> oder zum Testen <code>kdig +quic</code>. Für das Handy ohne Zusatz-App bleiben DoH (iOS) und DoT (Android). Fällt UDP 853 in einem Netz weg, geht DoQ dort nicht.</p>"));
    }
    o.push_str("<script src=\"/static/copy.js\" defer></script>");
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plattform_aus_user_agent() {
        let ua = |s| Os::from_user_agent(s);
        assert_eq!(
            ua("Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/120"),
            Os::Android
        );
        assert_eq!(
            ua("Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) Safari"),
            Os::Apple
        );
        assert_eq!(
            ua("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari"),
            Os::Apple
        );
        assert_eq!(
            ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome"),
            Os::Windows
        );
        assert_eq!(ua("Mozilla/5.0 (X11; Linux x86_64) Firefox/121"), Os::Linux);
        assert_eq!(ua(""), Os::Apple);
        assert_eq!(Os::parse("android"), Some(Os::Android));
        assert_eq!(Os::parse("x"), None);
    }

    #[test]
    fn werte_sind_maskiert() {
        let h = val("A", "a\"<b>&");
        assert!(!h.contains("a\"<b>"));
        assert!(h.contains("&quot;"));
    }
}
