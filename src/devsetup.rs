//! Seite „Gerät einrichten“: Plattform wählen, Anleitung mit den echten Werten (DoH-Adresse, DoT-Hostname,
//! Server-IP) und Kopieren-Knopf je Wert. Die Plattform wird aus dem User-Agent vorgewählt.
use crate::admin::esc;
use crate::app::App;
use crate::views::{doh_address, dot_hostname};
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Os {
    Apple,
    Android,
    Windows,
    Linux,
    Browser,
}

const ALL: [(Os, &str, &str, &str); 5] = [
    (Os::Apple, "apple", "iOS · macOS", "iphone"),
    (Os::Android, "android", "Android", "android"),
    (Os::Windows, "windows", "Windows", "windows"),
    (Os::Linux, "linux", "Linux", "linux"),
    (Os::Browser, "browser", "Browser", "browser"),
];

impl Os {
    pub fn parse(s: &str) -> Option<Os> {
        ALL.iter().find(|(_, k, _, _)| *k == s).map(|(o, ..)| *o)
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

    fn key(self) -> &'static str {
        ALL.iter()
            .find(|(o, ..)| *o == self)
            .map(|t| t.1)
            .unwrap_or("apple")
    }

    fn default_name(self) -> &'static str {
        ALL.iter()
            .find(|(o, ..)| *o == self)
            .map(|t| t.3)
            .unwrap_or("geraet")
    }
}

/// Ein Wert mit Beschriftung und Kopieren-Knopf (der Knopf erscheint nur mit JavaScript).
fn val(label: &str, value: &str) -> String {
    format!(
        "<div class=\"cp\"><span class=\"cpl\">{}</span><code>{}</code><button type=\"button\" class=\"mini cpb\" data-copy=\"{}\" hidden>Kopieren</button></div>",
        esc(label),
        esc(value),
        esc(value)
    )
}

/// Mehrzeiliger Block zum Kopieren.
fn snippet(label: &str, text: &str) -> String {
    format!(
        "<div class=\"cp block\"><span class=\"cpl\">{}</span><button type=\"button\" class=\"mini cpb\" data-copy=\"{}\" hidden>Kopieren</button><pre>{}</pre></div>",
        esc(label),
        esc(text),
        esc(text)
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

/// Rumpf der Seite. `ip` ist die öffentliche Adresse des Servers (aus `public_host`), falls bekannt.
pub fn body(app: &App, name: Option<&str>, os: Os, ip: Option<IpAddr>) -> String {
    let slug = app.live.slugs().current.clone();
    let name = name
        .filter(|n| crate::ident::valid_label(n, 32))
        .unwrap_or(os.default_name());
    let doh = doh_address(app, &slug, name);
    let dot = dot_hostname(app, &slug, name);
    let tls = app.cfg.tls_cert.is_some() || !app.cfg.acme_domain.is_empty();
    let ip_s = ip.map(|i| i.to_string());
    let ip_or = ip_s.clone().unwrap_or_else(|| "<server-ip>".into());
    let ip_note = if ip_s.is_none() {
        "<p class=\"notice\">Die Server-Adresse ist unbekannt. Setze <code>public_host</code> in der Konfiguration und ersetze <code>&lt;server-ip&gt;</code> von Hand.</p>"
    } else {
        ""
    };

    let mut o = String::from("<div class=\"row\"><h1>Gerät einrichten</h1></div>");
    // Gerätename
    o.push_str(&format!(
        "<form method=\"get\" action=\"/setup\" class=\"fields\"><input type=\"hidden\" name=\"os\" value=\"{}\"><label>Gerätename<input name=\"name\" value=\"{}\" maxlength=\"32\" pattern=\"[A-Za-z0-9_\\-]+\" required></label><button class=\"btn small\">[ Übernehmen ]</button></form>",
        os.key(),
        esc(name)
    ));
    // Plattformen
    o.push_str("<nav class=\"tabs\" aria-label=\"Plattform\">");
    for (p, k, label, _) in ALL {
        o.push_str(&format!(
            "<a href=\"/setup?os={k}&amp;name={}\"{}>{label}</a>",
            esc(name),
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
            o.push_str("<h2>iPhone, iPad, Mac</h2>");
            if tls {
                o.push_str(&format!(
                    "<div class=\"actions\"><a class=\"btn\" href=\"/setup/iphone?name={n}\">[ Profil laden ]</a><form method=\"post\" action=\"/setup/iphone/qr\"><input type=\"hidden\" name=\"name\" value=\"{n}\"><button class=\"btn\">[ QR-Code zeigen ]</button></form></div>",
                    n = esc(name)
                ));
                o.push_str(&steps(&[
                    "<b>iPhone/iPad:</b> QR-Code mit der Kamera scannen (oder die Seite in Safari öffnen und „Profil laden“ tippen), Profil zulassen, dann <i>Einstellungen → Profil geladen → Installieren</i>.",
                    "<b>Mac:</b> Profil laden, öffnen, dann <i>Systemeinstellungen → Datenschutz &amp; Sicherheit → Profile</i> und installieren.",
                ]));
                o.push_str("<p class=\"mute\">Das Profil nutzt DoH. Der Gerätename steckt im Profil und erscheint im Log. Es gibt keinen Rückfall auf einen anderen DNS-Server: Fällt Ostrich aus, ist das Internet des Geräts weg.</p>");
            } else {
                o.push_str("<p class=\"notice\">Das Profil braucht HTTPS (<code>acme_domain</code> oder <code>tls_cert</code> in der Konfiguration).</p>");
            }
            o.push_str(&val("DoH-Adresse", &doh));
        }
        Os::Android => {
            o.push_str("<h2>Android</h2>");
            match &dot {
                Some(h) => {
                    o.push_str(&val("Hostname (Privates DNS)", h));
                    if let Some(qr) = crate::setup::qr_svg(h) {
                        o.push_str(&format!("<div class=\"qr small\">{qr}</div><p class=\"mute\">Der QR-Code enthält nur den Hostnamen, zum Abtippen am anderen Gerät.</p>"));
                    }
                    o.push_str(&steps(&[
                        "<i>Einstellungen → Netzwerk &amp; Internet → Privates DNS</i> (je nach Hersteller unter „Verbindungen“ oder „Erweitert“).",
                        "„Hostname des privaten DNS-Anbieters“ wählen, den Hostnamen einfügen, speichern.",
                        "Gilt für WLAN und Mobilfunk. Fällt Ostrich aus, geht auf dem Handy kein DNS mehr.",
                    ]));
                }
                None => o.push_str("<p class=\"notice\">DoT ist nicht eingerichtet. Setze <code>dot_listen</code> und <code>dot_domain</code> in der Konfiguration (Wildcard-Zertifikat nötig).</p>"),
            }
        }
        Os::Windows => {
            o.push_str("<h2>Windows 11</h2>");
            o.push_str(ip_note);
            o.push_str(&val("DoH-Vorlage", &doh));
            o.push_str(&val("Server-Adresse", &ip_or));
            o.push_str(&snippet(
                "Eingabeaufforderung als Administrator",
                &format!("netsh dns add encryption server={ip_or} dohtemplate={doh} autoupgrade=yes udpfallback=no"),
            ));
            o.push_str(&steps(&[
                "Den Befehl als Administrator ausführen. Er trägt die DoH-Vorlage für die Server-Adresse ein.",
                &format!("<i>Einstellungen → Netzwerk &amp; Internet → (WLAN oder Ethernet) → Hardwareeigenschaften → DNS-Serverzuweisung → Bearbeiten → Manuell</i>, IPv4 an, als bevorzugten DNS-Server <code>{}</code> eintragen. Bei „DNS-Verschlüsselung“ sollte jetzt „Nur verschlüsselt (DNS über HTTPS)“ stehen.", esc(&ip_or)),
                "Prüfen mit <code>nslookup example.com</code> und im Log von Ostrich.",
            ]));
            o.push_str("<p class=\"mute\">Nicht von uns auf Windows getestet. Die Vorlage mit Schlüssel im Pfad wird von Windows wie jede andere DoH-Vorlage gespeichert. Mit <code>udpfallback=no</code> gibt es keinen Rückfall auf unverschlüsseltes DNS. Wenn es nicht klappt, nimm den Reiter „Browser“.</p>");
        }
        Os::Linux => {
            o.push_str("<h2>Linux (systemd-resolved)</h2>");
            match &dot {
                Some(h) => {
                    o.push_str(ip_note);
                    o.push_str(&snippet(
                        "Terminal",
                        &format!(
                            "sudo mkdir -p /etc/systemd/resolved.conf.d\nsudo tee /etc/systemd/resolved.conf.d/ostrich.conf <<'EOF'\n[Resolve]\nDNS={ip_or}#{h}\nDNSOverTLS=yes\nDomains=~.\nEOF\nsudo systemctl restart systemd-resolved\nresolvectl status"
                        ),
                    ));
                    o.push_str("<p class=\"mute\">Der Teil hinter <code>#</code> ist der Hostname, gegen den das Zertifikat geprüft wird. Er enthält den Gerätenamen. Mit <code>DNSOverTLS=yes</code> gibt es keinen Rückfall auf unverschlüsseltes DNS. Fällt Ostrich aus, geht auf dem Rechner kein DNS mehr.</p>");
                }
                None => o.push_str("<p class=\"notice\">DoT ist nicht eingerichtet. Setze <code>dot_listen</code> und <code>dot_domain</code> in der Konfiguration.</p>"),
            }
        }
        Os::Browser => {
            o.push_str("<h2>Browser</h2>");
            o.push_str(&val("DoH-Adresse", &doh));
            o.push_str(&steps(&[
                "<b>Firefox:</b> <i>Einstellungen → Datenschutz &amp; Sicherheit → DNS über HTTPS</i>, „Maximaler Schutz“ oder „Erhöhter Schutz“, Anbieter „Eigener“, Adresse einfügen.",
                "<b>Chrome, Edge, Brave:</b> <i>Einstellungen → Datenschutz und Sicherheit → Sicherheit → Sicheres DNS verwenden</i>, „Mit: Benutzerdefiniert“, Adresse einfügen.",
                "<b>Safari:</b> nutzt das System, siehe „iOS · macOS“.",
            ]));
            o.push_str(
                "<p class=\"mute\">Gilt nur für diesen Browser, nicht für andere Programme.</p>",
            );
        }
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
