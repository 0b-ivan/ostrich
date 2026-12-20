//! Prüft, dass erzeugte Teile der Doku zum Code passen. `UPDATE_DOCS=1 cargo test --test docs` schreibt sie neu.
//! Fließtext bleibt Handarbeit: Jeder Commit mit einer Funktion pflegt README, Doku und Changelog mit.

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn api_table() -> String {
    let mut t = String::from("| Aufruf | Zweck |\n|---|---|\n");
    for (m, call, what) in ostrich::api::ROUTES {
        t += &format!(
            "| `{m} {}` | {} |\n",
            call.replace('|', "\\|"),
            what.replace('|', "\\|")
        );
    }
    t
}

fn ctl_help() -> String {
    format!("```text\n{}\n```\n", ostrich::ctl::HELP)
}

/// Ersetzt den Teil zwischen `<!-- name:start -->` und `<!-- name:end -->`. Gibt (neu, geändert) zurück.
fn replace_block(text: &str, name: &str, body: &str) -> (String, bool) {
    let (s, e) = (
        format!("<!-- {name}:start -->\n"),
        format!("<!-- {name}:end -->"),
    );
    let a = text
        .find(&s)
        .unwrap_or_else(|| panic!("Marke {name}:start fehlt"))
        + s.len();
    let b = text
        .find(&e)
        .unwrap_or_else(|| panic!("Marke {name}:end fehlt"));
    let new = format!("{}{}{}", &text[..a], body, &text[b..]);
    let changed = new != text;
    (new, changed)
}

#[test]
fn erzeugte_doku_ist_aktuell() {
    let path = root().join("docs/api.md");
    let text = std::fs::read_to_string(&path).unwrap();
    let (text, c1) = replace_block(&text, "api", &api_table());
    let (text, c2) = replace_block(&text, "ctl", &ctl_help());
    if std::env::var_os("UPDATE_DOCS").is_some() {
        std::fs::write(&path, text).unwrap();
        return;
    }
    assert!(
        !(c1 || c2),
        "docs/api.md ist nicht aktuell: UPDATE_DOCS=1 cargo test --test docs"
    );
}

#[test]
fn jeder_api_pfad_steht_in_der_tabelle() {
    let src = std::fs::read_to_string(root().join("src/api.rs")).unwrap();
    let mut n = 0;
    for part in src.split('"').skip(1).step_by(2) {
        if let Some(rest) = part.strip_prefix("/api/v1/") {
            let rest = rest.split(['?', ' ']).next().unwrap();
            n += 1;
            assert!(
                ostrich::api::ROUTES.iter().any(|(_, c, _)| {
                    c.strip_prefix("/api/v1/")
                        .is_some_and(|c| c.split(['?', ' ']).next() == Some(rest))
                }),
                "{part} fehlt in api::ROUTES"
            );
        }
    }
    assert!(n > 10);
}

#[test]
fn jeder_config_schluessel_ist_dokumentiert() {
    let src = std::fs::read_to_string(root().join("src/config.rs")).unwrap();
    let body = src
        .split("pub struct Config {")
        .nth(1)
        .unwrap()
        .split("\n}\n")
        .next()
        .unwrap();
    let doc = std::fs::read_to_string(root().join("docs/konfiguration.md")).unwrap();
    let mut n = 0;
    for line in body.lines() {
        if let Some(k) = line
            .trim()
            .strip_prefix("pub ")
            .and_then(|l| l.split(':').next())
        {
            n += 1;
            assert!(
                doc.contains(k),
                "Config-Schlüssel `{k}` fehlt in docs/konfiguration.md"
            );
        }
    }
    assert!(n > 30);
}

#[test]
fn cargo_version_hat_changelog_abschnitt() {
    let v = env!("CARGO_PKG_VERSION");
    let log = std::fs::read_to_string(root().join("CHANGELOG.md")).unwrap();
    assert!(
        log.contains(&format!("## [{v}]")),
        "CHANGELOG.md hat keinen Abschnitt für {v}"
    );
}
