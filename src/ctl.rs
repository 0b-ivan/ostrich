//! Kommandozeile für die REST-API: `ostrich ctl <befehl>`. Adresse aus `OSTRICH_URL`
//! (Standard `http://127.0.0.1:8080`), Token aus `OSTRICH_TOKEN`.
use serde_json::{json, Value};

pub const HELP: &str = "ostrich ctl <befehl>

  status                      Zähler von heute
  stats [tage]                Zähler und Top-Domains (1 bis 30 Tage)
  log [anzahl]                letzte Anfragen
  rules                       Regeln anzeigen
  allow <domain>              Domain immer erlauben
  deny <domain>               Domain immer blocken
  unrule <domain>             Regel löschen
  lists                       Listen anzeigen
  list-add <name> <url>       Liste hinzufügen
  list-del <url>              Liste entfernen
  list-toggle <url>           Liste an/aus
  list-reload                 Listen jetzt neu laden

Umgebung: OSTRICH_TOKEN (api_token der Config), OSTRICH_URL (Standard http://127.0.0.1:8080)
Zusatz: --json gibt die rohe Antwort aus.";

/// Befehl -> (Methode, Pfad mit Query, Body).
pub fn request(args: &[String]) -> Result<(&'static str, String, Option<String>), String> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    let num = |s: Option<&&str>, default: u64| -> Result<u64, String> {
        s.map_or(Ok(default), |v| {
            v.parse().map_err(|_| format!("keine Zahl: {v}"))
        })
    };
    Ok(match a.as_slice() {
        ["status"] => ("GET", "/api/v1/status".into(), None),
        ["stats", rest @ ..] => (
            "GET",
            format!("/api/v1/stats?days={}", num(rest.first(), 1)?),
            None,
        ),
        ["log", rest @ ..] => (
            "GET",
            format!("/api/v1/log?limit={}", num(rest.first(), 20)?),
            None,
        ),
        ["rules"] => ("GET", "/api/v1/rules".into(), None),
        [k @ ("allow" | "deny"), d] => (
            "POST",
            "/api/v1/rules".into(),
            Some(json!({ "kind": k, "pattern": d }).to_string()),
        ),
        ["unrule", d] => ("DELETE", format!("/api/v1/rules?pattern={}", enc(d)), None),
        ["lists"] => ("GET", "/api/v1/lists".into(), None),
        ["list-add", name, url] => (
            "POST",
            "/api/v1/lists".into(),
            Some(json!({ "name": name, "url": url }).to_string()),
        ),
        ["list-del", url] => ("DELETE", format!("/api/v1/lists?url={}", enc(url)), None),
        ["list-toggle", url] => (
            "POST",
            "/api/v1/lists/toggle".into(),
            Some(json!({ "url": url }).to_string()),
        ),
        ["list-reload"] => ("POST", "/api/v1/lists/reload".into(), None),
        _ => return Err("unbekannter Befehl".into()),
    })
}

fn s(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        Value::Null => "-".into(),
        o => o.to_string(),
    }
}

/// Antwort lesbar ausgeben.
pub fn render(cmd: &str, v: &Value) -> String {
    let mut o = String::new();
    match cmd {
        "rules" | "allow" | "deny" | "unrule" => {
            for r in v["rules"].as_array().into_iter().flatten() {
                o += &format!("{:<6} {}\n", s(&r["kind"]), s(&r["pattern"]));
            }
        }
        "lists" | "list-add" | "list-del" | "list-toggle" | "list-reload" => {
            for l in v["lists"].as_array().into_iter().flatten() {
                let state = if l["enabled"] == true { "an " } else { "aus" };
                let err = l["error"].as_str().map(|e| format!("  FEHLER: {e}"));
                o += &format!(
                    "{state} {:>8}  {}  {}{}\n",
                    s(&l["entries"]),
                    s(&l["name"]),
                    s(&l["url"]),
                    err.unwrap_or_default()
                );
            }
        }
        "log" => {
            for e in v["events"].as_array().into_iter().flatten() {
                o += &format!(
                    "{:<5} {:<6} {:>5} ms  {}  {}\n",
                    s(&e["action"]),
                    s(&e["qtype"]),
                    s(&e["ms"]),
                    s(&e["qname"]),
                    s(&e["device"])
                );
            }
        }
        "stats" => {
            for k in ["queries", "blocked", "cache_hits", "upstream_errors"] {
                o += &format!("{k:<16} {}\n", s(&v[k]));
            }
            for (title, key) in [("Geblockt", "top_blocked"), ("Erlaubt", "top_allowed")] {
                o += &format!("\n{title}:\n");
                for r in v[key].as_array().into_iter().flatten() {
                    o += &format!("{:>8}  {}\n", s(&r["count"]), s(&r["name"]));
                }
            }
        }
        _ => {
            o = serde_json::to_string_pretty(v).unwrap_or_default() + "\n";
        }
    }
    o
}

pub async fn run(mut args: Vec<String>) -> Result<(), String> {
    let raw = args.iter().any(|a| a == "--json");
    args.retain(|a| a != "--json");
    if args.is_empty() || matches!(args[0].as_str(), "help" | "-h" | "--help") {
        println!("{HELP}");
        return Ok(());
    }
    let (method, path, body) = request(&args).map_err(|e| format!("{e}\n\n{HELP}"))?;
    let token = std::env::var("OSTRICH_TOKEN").map_err(|_| "OSTRICH_TOKEN fehlt".to_string())?;
    let base = std::env::var("OSTRICH_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let url = format!("{}{path}", base.trim_end_matches('/'));
    let client = crate::upstream::https_client();
    let auth = format!("Bearer {token}");
    let (code, text) = crate::upstream::request(
        &client,
        method,
        &url,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
        ],
        body,
    )
    .await?;
    if code == 404 && !text.starts_with('{') {
        return Err(
            "404: Token falsch oder api_token nicht gesetzt (mindestens 32 Zeichen)".into(),
        );
    }
    let v: Value = serde_json::from_str(&text).map_err(|_| format!("Antwort {code}: {text}"))?;
    if code >= 400 {
        return Err(format!("{code}: {}", s(&v["error"])));
    }
    if raw {
        println!("{text}");
    } else {
        print!("{}", render(&args[0], &v));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn befehle() {
        assert_eq!(request(&a(&["rules"])).unwrap().1, "/api/v1/rules");
        let (m, p, b) = request(&a(&["deny", "ads.example.com"])).unwrap();
        assert_eq!((m, p.as_str()), ("POST", "/api/v1/rules"));
        assert!(b.unwrap().contains("\"kind\":\"deny\""));
        let (m, p, _) = request(&a(&["list-del", "https://x.org/a?b=1"])).unwrap();
        assert_eq!(m, "DELETE");
        assert_eq!(p, "/api/v1/lists?url=https%3A%2F%2Fx.org%2Fa%3Fb%3D1");
        assert_eq!(request(&a(&["log", "5"])).unwrap().1, "/api/v1/log?limit=5");
        assert!(request(&a(&["quatsch"])).is_err());
        assert!(request(&a(&["log", "x"])).is_err());
    }
}
