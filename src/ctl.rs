//! Kommandozeile für die REST-API: `ostrich ctl <befehl>`. Adresse aus `OSTRICH_URL`
//! (Standard `http://127.0.0.1:8080`), Token aus `OSTRICH_TOKEN`.
use serde_json::{Value, json};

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
  profiles                    Profile mit Geräten
  templates                   Profilvorlagen anzeigen
  profile-add <name> [von]    Profil anlegen, <von> = Profil-Kennung (Kopie) oder vorlage:<id>
  export [--parts a,b]        Konfiguration als JSON auf die Standardausgabe (vertraulich: enthält Hashes)
  import <datei> [--parts a,b] [--apply]
                              Exportdatei prüfen (Vorschau); mit --apply sichern und übernehmen
  profile-rename <id> <name>  Profil umbenennen
  profile-del <id>            Profil löschen
  devices                     Geräte mit Profil
  device-profile <gerät> <id> Gerät einem Profil zuordnen
  category <id> an|aus        Kategorie schalten
  service <id> an|aus         Dienst sperren oder freigeben
  users                       Nutzer anzeigen
  user-add <name> [--kind]    Nutzer anlegen (Passwort aus OSTRICH_NEW_PASSWORD)
  user-password <name>        Passwort setzen (aus OSTRICH_NEW_PASSWORD)
  user-del <name>             Nutzer löschen
  password-login on           Passwort-Login der Weboberfläche wieder einschalten

Umgebung: OSTRICH_TOKEN (api_token der Config), OSTRICH_URL (Standard http://127.0.0.1:8080)
Zusatz: --json gibt die rohe Antwort aus, --profile <id> wählt das Profil für
rules, allow, deny, unrule, lists, list-*, category, service (Standard: standard) und
schränkt export auf ein Profil ein.
Teile für export und import: profiles, rules, lists, devices, users, settings, admin.";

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
    // --profile <id> gilt für Befehle, die sich auf ein Profil beziehen.
    let mut a = a;
    let mut profile = None;
    if let Some(i) = a.iter().position(|x| *x == "--profile") {
        profile = Some(
            a.get(i + 1)
                .copied()
                .ok_or("--profile braucht eine Kennung")?
                .to_string(),
        );
        a.drain(i..=i + 1);
    }
    let mut parts = None;
    if let Some(i) = a.iter().position(|x| *x == "--parts") {
        parts = Some(
            a.get(i + 1)
                .copied()
                .ok_or("--parts braucht eine Liste, z. B. profiles,devices")?
                .to_string(),
        );
        a.drain(i..=i + 1);
    }
    let apply = a.contains(&"--apply");
    a.retain(|x| *x != "--apply");
    let kid = a.contains(&"--kind");
    a.retain(|x| *x != "--kind");
    let q = |path: &str| match &profile {
        Some(p) => format!("{path}?profile={}", enc(p)),
        None => path.to_string(),
    };
    let qa = |path: &str, extra: &str| match &profile {
        Some(p) => format!("{path}?{extra}&profile={}", enc(p)),
        None => format!("{path}?{extra}"),
    };
    let onoff = |v: &str| -> Result<bool, String> {
        match v {
            "an" | "on" => Ok(true),
            "aus" | "off" => Ok(false),
            _ => Err("an oder aus erwartet".into()),
        }
    };
    let password = || {
        std::env::var("OSTRICH_NEW_PASSWORD").map_err(|_| {
            "OSTRICH_NEW_PASSWORD fehlt (nicht als Argument, sonst steht es im Verlauf)".to_string()
        })
    };
    Ok(match a.as_slice() {
        ["profiles"] => ("GET", "/api/v1/profiles".into(), None),
        ["templates"] => ("GET", "/api/v1/templates".into(), None),
        ["export"] => {
            let mut x: Vec<String> = Vec::new();
            if let Some(p) = &parts {
                x.push(format!("parts={}", enc(p)));
            }
            if let Some(p) = &profile {
                x.push(format!("profile={}", enc(p)));
            }
            ("GET", format!("/api/v1/export?{}", x.join("&")), None)
        }
        ["import", file] => {
            let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            let mut x: Vec<String> = Vec::new();
            if let Some(p) = &parts {
                x.push(format!("parts={}", enc(p)));
            }
            if apply {
                x.push("apply=1".into());
            }
            (
                "POST",
                format!("/api/v1/import?{}", x.join("&")),
                Some(text),
            )
        }
        ["profile-add", name, rest @ ..] => (
            "POST",
            "/api/v1/profiles".into(),
            Some(json!({ "name": name, "from": rest.first() }).to_string()),
        ),
        ["profile-rename", id, name] => (
            "POST",
            "/api/v1/profiles/rename".into(),
            Some(json!({ "id": id, "name": name }).to_string()),
        ),
        ["profile-del", id] => ("DELETE", format!("/api/v1/profiles?id={}", enc(id)), None),
        ["devices"] => ("GET", "/api/v1/devices".into(), None),
        ["device-profile", name, id] => (
            "POST",
            "/api/v1/devices/profile".into(),
            Some(json!({ "name": name, "profile": id }).to_string()),
        ),
        ["category", id, v] => (
            "POST",
            q("/api/v1/categories"),
            Some(json!({ "id": id, "enabled": onoff(v)? }).to_string()),
        ),
        ["service", id, v] => (
            "POST",
            q("/api/v1/services"),
            Some(json!({ "id": id, "enabled": onoff(v)? }).to_string()),
        ),
        ["users"] => ("GET", "/api/v1/users".into(), None),
        ["user-add", name] => (
            "POST",
            "/api/v1/users".into(),
            Some(json!({ "id": name, "password": password()?, "kid": kid }).to_string()),
        ),
        ["user-password", name] => (
            "POST",
            "/api/v1/users/password".into(),
            Some(json!({ "id": name, "password": password()? }).to_string()),
        ),
        ["user-del", name] => ("DELETE", format!("/api/v1/users?id={}", enc(name)), None),
        ["password-login", v] if onoff(v)? => (
            "POST",
            "/api/v1/password-login".into(),
            Some(json!({ "enabled": true }).to_string()),
        ),
        ["password-login", _] => {
            return Err("Abschalten nur in der Oberfläche (Einstellungen → SSO)".into());
        }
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
        ["rules"] => ("GET", q("/api/v1/rules"), None),
        [k @ ("allow" | "deny"), d] => (
            "POST",
            q("/api/v1/rules"),
            Some(json!({ "kind": k, "pattern": d }).to_string()),
        ),
        ["unrule", d] => (
            "DELETE",
            qa("/api/v1/rules", &format!("pattern={}", enc(d))),
            None,
        ),
        ["lists"] => ("GET", q("/api/v1/lists"), None),
        ["list-add", name, url] => (
            "POST",
            q("/api/v1/lists"),
            Some(json!({ "name": name, "url": url }).to_string()),
        ),
        ["list-del", url] => (
            "DELETE",
            qa("/api/v1/lists", &format!("url={}", enc(url))),
            None,
        ),
        ["list-toggle", url] => (
            "POST",
            q("/api/v1/lists/toggle"),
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
        "templates" => {
            for t in v["templates"].as_array().into_iter().flatten() {
                o += &format!(
                    "{:<9} {}\n          {}\n",
                    s(&t["id"]),
                    s(&t["name"]),
                    s(&t["description"])
                );
            }
        }
        "import" => {
            o += if v["applied"] == true {
                "übernommen\n"
            } else {
                "Vorschau (nichts geändert, mit --apply übernehmen)\n"
            };
            for l in v["changes"].as_array().into_iter().flatten() {
                o += &format!("  {}\n", s(l));
            }
            for w in v["warnings"].as_array().into_iter().flatten() {
                o += &format!("  ! {}\n", s(w));
            }
            if let Some(b) = v["backup"].as_str() {
                o += &format!("alter Stand gesichert: data/backup/{b}\n");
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
        "profiles" | "profile-add" | "profile-rename" | "profile-del" => {
            for p in v["profiles"].as_array().into_iter().flatten() {
                let devs: Vec<String> = p["devices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(s)
                    .collect();
                o += &format!(
                    "{:<12} {:<16} {} Regeln, {} Geräte{}\n",
                    s(&p["id"]),
                    s(&p["name"]),
                    s(&p["rules"]),
                    devs.len(),
                    if devs.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", devs.join(", "))
                    }
                );
            }
        }
        "devices" | "device-profile" => {
            for d in v["devices"].as_array().into_iter().flatten() {
                o += &format!("{:<20} {}\n", s(&d["name"]), s(&d["profile"]));
            }
        }
        "users" | "user-add" | "user-password" | "user-del" => {
            for u in v["users"].as_array().into_iter().flatten() {
                let ps: Vec<String> = u["profiles"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| {
                        format!(
                            "{}{}",
                            s(&p["id"]),
                            if p["kid"] == true { " (Kind)" } else { "" }
                        )
                    })
                    .collect();
                o += &format!(
                    "{:<16} Log für Admin: {:<10} Profile: {}\n",
                    s(&u["id"]),
                    if u["share_log"] == true {
                        "sichtbar"
                    } else {
                        "nur Zähler"
                    },
                    ps.join(", ")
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
    if args[0] == "export" {
        println!("{text}");
        return Ok(());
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
        v.iter().map(std::string::ToString::to_string).collect()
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
        let (_, p, _) = request(&a(&["rules", "--profile", "kinder"])).unwrap();
        assert_eq!(p, "/api/v1/rules?profile=kinder");
        let (_, p, _) = request(&a(&["unrule", "--profile", "kinder", "x.com"])).unwrap();
        assert_eq!(p, "/api/v1/rules?pattern=x.com&profile=kinder");
        let (m, p, b) = request(&a(&["category", "werbung", "an"])).unwrap();
        assert_eq!((m, p.as_str()), ("POST", "/api/v1/categories"));
        assert!(b.unwrap().contains("\"enabled\":true"));
        assert!(request(&a(&["category", "werbung", "vielleicht"])).is_err());
        assert_eq!(
            request(&a(&["profile-del", "kinder"])).unwrap().1,
            "/api/v1/profiles?id=kinder"
        );
        assert!(request(&a(&["log", "x"])).is_err());
    }
}
