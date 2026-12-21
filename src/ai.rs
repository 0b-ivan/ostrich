//! Optionale KI-Einordnung unbekannter Domains. Läuft nie im DNS-Pfad, nur als Hintergrundjob.
//!
//! - Gefragt wird ein OpenAI-kompatibler Endpunkt (`ai_url`): OpenRouter, ein eigenes Ollama (`/v1`) und andere.
//! - Gesendet werden nur registrierbare Domains (z. B. `signal.org`). Nie Gerät, Zeit, Nutzer, IP oder Subdomain.
//!   Domains aus Geräten, deren Log der Nutzer nicht freigegeben hat, werden nicht gesendet.
//! - Die KI sperrt nie. Ihre Antwort ist ein Etikett „KI-Vermutung“ in der Anzeige und ändert keinen Filter.
//! - Mengenbegrenzung: Tagesbudget in Token und Anfragen, 30 Domains je Anfrage, Abbruch bei Fehlern mit
//!   wachsender Pause, Not-Aus (Datei `data/services/ai.off`, in den Einstellungen umschaltbar).

use crate::app::App;
use crate::querylog::{date_string, now_secs};
use crate::services::{Info, Src, askable, registrable};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// Einträge ohne Ergebnis werden nach so vielen Tagen erneut gefragt.
const RETRY_UNKNOWN_DAYS: u64 = 30;
/// Grobe Obergrenze der Ausgabe je Domain (Token), steuert `max_tokens` und die Budget-Vorabprüfung.
const OUT_PER_DOMAIN: u64 = 60;
/// Feste Eingabe (Anweisung) in Token, grob.
const PROMPT_FIXED: u64 = 170;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub service: String,
    pub company: String,
    pub purpose_de: String,
    pub purpose_en: String,
    /// `false` = die KI kannte die Domain nicht (wird gemerkt, damit nicht jeden Tag neu gefragt wird).
    pub known: bool,
    pub ts: u64,
}

#[derive(Default)]
struct Runtime {
    day: String,
    tokens: u64,
    requests: u32,
    errors: u32,
    fails: u32,
    pause_until: u64,
    last_error: String,
    waiting: usize,
}

/// Stand für die Anzeige in den Einstellungen.
#[derive(Clone, Debug, Default)]
pub struct Status {
    pub configured: bool,
    pub running: bool,
    pub model: String,
    pub host: String,
    pub tokens_today: u64,
    pub tokens_limit: u64,
    pub tokens_month: u64,
    pub requests_today: u32,
    pub requests_limit: u32,
    pub errors_today: u32,
    pub waiting: usize,
    pub labels: usize,
    pub last_error: String,
    pub paused_secs: u64,
}

pub struct Ai {
    dir: PathBuf,
    labels: RwLock<HashMap<String, Entry>>,
    stopped: AtomicBool,
    rt: Mutex<Runtime>,
}

fn open_db(dir: &Path) -> Result<rusqlite::Connection, String> {
    let c = rusqlite::Connection::open(dir.join("ai.db")).map_err(|e| e.to_string())?;
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS ai_label (domain TEXT PRIMARY KEY, service TEXT NOT NULL, company TEXT NOT NULL,
            purpose_de TEXT NOT NULL, purpose_en TEXT NOT NULL, known INTEGER NOT NULL, ts INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS ai_usage (day TEXT PRIMARY KEY, tokens INTEGER NOT NULL, requests INTEGER NOT NULL,
            errors INTEGER NOT NULL);",
    )
    .map_err(|e| e.to_string())?;
    Ok(c)
}

impl Ai {
    pub fn open(data_dir: &Path) -> Ai {
        let dir = data_dir.join("services");
        let _ = std::fs::create_dir_all(&dir);
        let ai = Ai {
            stopped: AtomicBool::new(dir.join("ai.off").exists()),
            dir,
            labels: RwLock::default(),
            rt: Mutex::default(),
        };
        // Die Datenbank wird nur angelegt, wenn schon eine existiert oder die KI benutzt wird.
        if ai.dir.join("ai.db").exists() {
            match ai.load() {
                Ok(()) => {}
                Err(e) => eprintln!("ki: {e}"),
            }
        }
        ai
    }

    fn load(&self) -> Result<(), String> {
        let db = open_db(&self.dir)?;
        let mut st = db
            .prepare(
                "SELECT domain, service, company, purpose_de, purpose_en, known, ts FROM ai_label",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    Entry {
                        service: r.get(1)?,
                        company: r.get(2)?,
                        purpose_de: r.get(3)?,
                        purpose_en: r.get(4)?,
                        known: r.get::<_, i64>(5)? != 0,
                        ts: r.get::<_, i64>(6)?.max(0) as u64,
                    },
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut map = self.labels.write().unwrap();
        for r in rows.flatten() {
            map.insert(r.0, r.1);
        }
        let today = date_string(now_secs());
        let mut rt = self.rt.lock().unwrap();
        if let Ok((t, q, e)) = db.query_row(
            "SELECT tokens, requests, errors FROM ai_usage WHERE day = ?1",
            [&today],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        ) {
            rt.tokens = t.max(0) as u64;
            rt.requests = q.max(0) as u32;
            rt.errors = e.max(0) as u32;
        }
        rt.day = today;
        Ok(())
    }

    /// Eintrag zu einer registrierbaren Domain, nur wenn die KI etwas wusste.
    pub fn get(&self, reg: &str, english: bool) -> Option<Info> {
        let map = self.labels.read().unwrap();
        let e = map.get(reg).filter(|e| e.known)?;
        Some(Info {
            service: e.service.clone(),
            company: e.company.clone(),
            purpose: if english && !e.purpose_en.is_empty() {
                e.purpose_en.clone()
            } else {
                e.purpose_de.clone()
            },
            src: Src::Ai,
        })
    }

    pub fn is_running(&self) -> bool {
        !self.stopped.load(Ordering::Relaxed)
    }

    /// Not-Aus (`false`) oder wieder an (`true`). Bleibt über Neustarts bestehen.
    pub fn set_running(&self, on: bool) -> Result<(), String> {
        let f = self.dir.join("ai.off");
        if on {
            match std::fs::remove_file(&f) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
        } else {
            std::fs::write(&f, "aus\n").map_err(|e| e.to_string())?;
        }
        self.stopped.store(!on, Ordering::Relaxed);
        Ok(())
    }

    /// Alle KI-Einordnungen löschen (Zähler bleiben).
    pub fn clear(&self) -> Result<(), String> {
        self.labels.write().unwrap().clear();
        if self.dir.join("ai.db").exists() {
            open_db(&self.dir)?
                .execute("DELETE FROM ai_label", [])
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn status(&self, cfg: &crate::config::Config) -> Status {
        let now = now_secs();
        self.roll_day(now);
        let rt = self.rt.lock().unwrap();
        let month = date_string(now)[..7].to_string();
        let tokens_month = open_db(&self.dir)
            .ok()
            .and_then(|db| {
                db.query_row(
                    "SELECT COALESCE(SUM(tokens), 0) FROM ai_usage WHERE day LIKE ?1",
                    [format!("{month}%")],
                    |r| r.get::<_, i64>(0),
                )
                .ok()
            })
            .unwrap_or(0)
            .max(0) as u64;
        Status {
            configured: configured(cfg),
            running: self.is_running(),
            model: cfg.ai_model.clone(),
            host: url_host(&cfg.ai_url),
            tokens_today: rt.tokens,
            tokens_limit: cfg.ai_daily_tokens,
            tokens_month,
            requests_today: rt.requests,
            requests_limit: cfg.ai_daily_requests,
            errors_today: rt.errors,
            waiting: rt.waiting,
            labels: self
                .labels
                .read()
                .unwrap()
                .values()
                .filter(|e| e.known)
                .count(),
            last_error: rt.last_error.clone(),
            paused_secs: rt.pause_until.saturating_sub(now),
        }
    }

    fn roll_day(&self, now: u64) {
        let today = date_string(now);
        let mut rt = self.rt.lock().unwrap();
        if rt.day != today {
            rt.day = today;
            rt.tokens = 0;
            rt.requests = 0;
            rt.errors = 0;
            rt.fails = 0;
            rt.pause_until = 0;
        }
    }

    fn save(&self, entries: &[(String, Entry)]) -> Result<(), String> {
        let mut db = open_db(&self.dir)?;
        let tx = db.transaction().map_err(|e| e.to_string())?;
        for (d, e) in entries {
            tx.execute(
                "INSERT OR REPLACE INTO ai_label (domain, service, company, purpose_de, purpose_en, known, ts) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                rusqlite::params![d, e.service, e.company, e.purpose_de, e.purpose_en, i64::from(e.known), e.ts as i64],
            )
            .map_err(|e| e.to_string())?;
        }
        let rt = self.rt.lock().unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO ai_usage (day, tokens, requests, errors) VALUES (?1,?2,?3,?4)",
            rusqlite::params![
                rt.day,
                rt.tokens as i64,
                i64::from(rt.requests),
                i64::from(rt.errors)
            ],
        )
        .map_err(|e| e.to_string())?;
        drop(rt);
        tx.commit().map_err(|e| e.to_string())
    }

    /// Noch nicht gefragt (oder die Wartezeit für „unbekannt“ ist um).
    fn needs_asking(&self, reg: &str, now: u64) -> bool {
        self.labels
            .read()
            .unwrap()
            .get(reg)
            .is_none_or(|e| !e.known && now.saturating_sub(e.ts) > RETRY_UNKNOWN_DAYS * 86400)
    }
}

pub fn configured(cfg: &crate::config::Config) -> bool {
    cfg.ai_enabled && !cfg.ai_model.trim().is_empty() && !cfg.ai_url.trim().is_empty()
}

fn url_host(url: &str) -> String {
    url.split("://")
        .nth(1)
        .unwrap_or(url)
        .split(['/', '?'])
        .next()
        .unwrap_or("")
        .to_string()
}

fn api_key(cfg: &crate::config::Config) -> String {
    if cfg.ai_key.is_empty() {
        std::env::var("OSTRICH_AI_KEY").unwrap_or_default()
    } else {
        cfg.ai_key.clone()
    }
}

/// Domains, die im Log vorkommen, aber nirgends bekannt sind. Höchstens `limit`, die häufigsten zuerst.
/// Nur Anfragen von Geräten, deren Log der Admin sehen darf.
fn candidates(app: &App, limit: usize) -> (Vec<String>, usize) {
    let now = now_secs();
    let st = app.store.snapshot();
    let mut hits: HashMap<String, u32> = HashMap::new();
    for e in app.log.recent(usize::MAX) {
        if let Some(d) = e.device.as_deref()
            && !st.admin_sees_device(d)
        {
            continue;
        }
        if let Some(reg) = registrable(&e.qname) {
            *hits.entry(reg).or_default() += 1;
        }
    }
    let mut list: Vec<(String, u32)> = hits
        .into_iter()
        .filter(|(d, n)| {
            *n >= app.cfg.ai_min_hits
                && askable(d, &app.cfg.public_host)
                && !app.svc.known(d)
                && app.svc.ai.needs_asking(d, now)
        })
        .collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let total = list.len();
    (
        list.into_iter().take(limit).map(|(d, _)| d).collect(),
        total,
    )
}

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(60)
        .collect()
}

/// Antwort der KI lesen. Es zählen nur Domains, nach denen gefragt wurde. Fehlt eine, gilt sie als unbekannt.
pub fn parse_reply(text: &str, asked: &[String], now: u64) -> Vec<(String, Entry)> {
    let items: Vec<serde_json::Value> = match (text.find('['), text.rfind(']')) {
        (Some(a), Some(b)) if a < b => serde_json::from_str(&text[a..=b]).unwrap_or_default(),
        _ => vec![],
    };
    let mut found: HashMap<&str, Entry> = HashMap::new();
    for it in &items {
        let Some(d) = it.get("d").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(asked_d) = asked.iter().find(|a| a.eq_ignore_ascii_case(d.trim())) else {
            continue;
        };
        let f = |k: &str| clean(it.get(k).and_then(|v| v.as_str()).unwrap_or(""));
        let unsure = it
            .get("u")
            .is_some_and(|v| v.as_i64() == Some(1) || v.as_bool() == Some(true));
        let (service, company, de, en) = (f("s"), f("c"), f("p"), f("e"));
        let known = !unsure && !(service.is_empty() && company.is_empty() && de.is_empty());
        found.insert(
            asked_d,
            Entry {
                service,
                company,
                purpose_de: de,
                purpose_en: en,
                known,
                ts: now,
            },
        );
    }
    asked
        .iter()
        .map(|d| {
            let e = found
                .remove(d.as_str())
                .filter(|e| e.known)
                .unwrap_or(Entry {
                    ts: now,
                    ..Default::default()
                });
            (d.clone(), e)
        })
        .collect()
}

fn request_body(model: &str, domains: &[String]) -> String {
    let system = "You label internet domains for a DNS log. Reply with a JSON array only, no other text. \
One object per input domain: {\"d\":domain,\"s\":product or service name,\"c\":company,\"p\":purpose in German (max 4 words),\"e\":same purpose in English,\"u\":1 if you are guessing or do not know}. \
Use empty strings when unknown.";
    serde_json::json!({
        "model": model,
        "temperature": 0,
        "max_tokens": OUT_PER_DOMAIN * domains.len() as u64 + 40,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": domains.join("\n")},
        ],
    })
    .to_string()
}

/// Antwort lesen: Text der KI und verbrauchte Token (laut `usage`, sonst geschätzt).
pub fn parse_response(body: &str, sent_chars: usize) -> Result<(String, u64), String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("keine JSON-Antwort: {e}"))?;
    if let Some(m) = v.pointer("/error/message").and_then(|m| m.as_str()) {
        return Err(clean(m));
    }
    let content = v
        .pointer("/choices/0/message/content")
        .and_then(|c| c.as_str())
        .ok_or("Antwort ohne Inhalt")?
        .to_string();
    let tokens = v
        .pointer("/usage/total_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| (sent_chars + content.len()) as u64 / 3);
    Ok((content, tokens))
}

/// Hintergrundjob. Beendet sich sofort, wenn die KI nicht eingerichtet ist.
pub async fn run(app: std::sync::Arc<App>) {
    let cfg = app.cfg.clone();
    if !configured(&cfg) {
        return;
    }
    // Datenbank beim ersten Start anlegen, damit Zähler gespeichert werden können.
    if let Err(e) = open_db(&app.svc.ai.dir) {
        eprintln!("ki: {e}");
        return;
    }
    let _ = app.svc.ai.load();
    eprintln!(
        "ki: Einordnung an ({} bei {})",
        cfg.ai_model,
        url_host(&cfg.ai_url)
    );
    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
    loop {
        let wait = step(&app).await;
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    }
}

/// Ein Durchlauf. Gibt die Wartezeit bis zum nächsten in Sekunden zurück.
async fn step(app: &std::sync::Arc<App>) -> u64 {
    const IDLE: u64 = 600;
    let (cfg, ai) = (&app.cfg, &app.svc.ai);
    let now = now_secs();
    ai.roll_day(now);
    if !ai.is_running() {
        return IDLE;
    }
    let (left_tokens, left_requests) = {
        let rt = ai.rt.lock().unwrap();
        if rt.pause_until > now {
            return rt.pause_until - now;
        }
        (
            cfg.ai_daily_tokens.saturating_sub(rt.tokens),
            cfg.ai_daily_requests.saturating_sub(rt.requests),
        )
    };
    if left_requests == 0 || left_tokens < PROMPT_FIXED + OUT_PER_DOMAIN {
        return IDLE;
    }
    // So viele Domains, wie das Resttagesbudget trägt.
    let fit = ((left_tokens - PROMPT_FIXED) / (OUT_PER_DOMAIN + 10)).max(1) as usize;
    let n = cfg.ai_batch.clamp(1, 100).min(fit);
    let (batch, total) = candidates(app, n);
    ai.rt.lock().unwrap().waiting = total;
    if batch.is_empty() {
        return IDLE;
    }
    let body = request_body(&cfg.ai_model, &batch);
    let sent = body.len();
    let url = format!("{}/chat/completions", cfg.ai_url.trim_end_matches('/'));
    let key = api_key(cfg);
    let auth = format!("Bearer {key}");
    let mut headers: Vec<(&str, &str)> = vec![("content-type", "application/json")];
    if !key.is_empty() {
        headers.push(("authorization", &auth));
    }
    let result =
        match crate::upstream::request(&app.client, "POST", &url, &headers, Some(body)).await {
            Ok((200, text)) => parse_response(&text, sent),
            Ok((s, text)) => Err(format!("HTTP {s}: {}", clean(&text))),
            Err(e) => Err(e),
        };
    let now = now_secs();
    match result {
        Ok((content, tokens)) => {
            let entries = parse_reply(&content, &batch, now);
            {
                let mut map = ai.labels.write().unwrap();
                for (d, e) in &entries {
                    map.insert(d.clone(), e.clone());
                }
                let mut rt = ai.rt.lock().unwrap();
                rt.tokens += tokens;
                rt.requests += 1;
                rt.fails = 0;
                rt.waiting = total.saturating_sub(batch.len());
                rt.last_error.clear();
            }
            let a = ai.save(&entries);
            if let Err(e) = a {
                eprintln!("ki: {e}");
            }
            if total > batch.len() { 30 } else { IDLE }
        }
        Err(e) => {
            let wait = {
                let mut rt = ai.rt.lock().unwrap();
                rt.errors += 1;
                rt.requests += 1;
                rt.fails += 1;
                rt.last_error = e.clone();
                let wait = [60, 600, 3600][(rt.fails as usize - 1).min(2)];
                rt.pause_until = now + wait;
                wait
            };
            eprintln!("ki: {e}");
            let _ = ai.save(&[]);
            wait
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked() -> Vec<String> {
        vec![
            "signal.org".into(),
            "unbekannt.example".into(),
            "x.io".into(),
        ]
    }

    #[test]
    fn antwort_wird_gelesen_und_gefiltert() {
        let reply = r#"Hier: [
          {"d":"signal.org","s":"Signal","c":"Signal Foundation","p":"Messenger","e":"Messenger","u":0},
          {"d":"unbekannt.example","s":"","c":"","p":"","e":"","u":1},
          {"d":"fremd.com","s":"Fremd","c":"X","p":"y","e":"y"}] Ende"#;
        let r = parse_reply(reply, &asked(), 5);
        assert_eq!(r.len(), 3, "jede gefragte Domain bekommt einen Eintrag");
        assert!(r[0].1.known);
        assert_eq!(r[0].1.service, "Signal");
        assert!(!r[1].1.known, "unsicher = unbekannt");
        assert!(!r[2].1.known, "fehlt in der Antwort = unbekannt");
        assert!(
            r.iter().all(|(d, _)| d != "fremd.com"),
            "ungefragte Domains werden verworfen"
        );
    }

    #[test]
    fn unsinn_ergibt_unbekannt_statt_fehler() {
        for s in ["", "kein json", "[{kaputt", "{\"d\":\"signal.org\"}"] {
            let r = parse_reply(s, &asked(), 1);
            assert_eq!(r.len(), 3);
            assert!(r.iter().all(|(_, e)| !e.known), "{s}");
        }
    }

    #[test]
    fn felder_werden_gekuerzt_und_bereinigt() {
        let long = "a".repeat(200);
        let reply =
            format!(r#"[{{"d":"x.io","s":"A\u0007B{long}","c":"","p":"zweck","e":"","u":0}}]"#);
        let r = parse_reply(&reply, &asked(), 1);
        let e = &r[2].1;
        assert!(e.known && e.service.chars().count() == 60 && !e.service.contains('\u{7}'));
    }

    #[test]
    fn verbrauch_aus_usage_oder_geschaetzt() {
        let b = r#"{"choices":[{"message":{"content":"[]"}}],"usage":{"prompt_tokens":100,"completion_tokens":20,"total_tokens":120}}"#;
        assert_eq!(parse_response(b, 0).unwrap(), ("[]".into(), 120));
        let b = r#"{"choices":[{"message":{"content":"123456"}}]}"#;
        assert_eq!(parse_response(b, 300).unwrap().1, 102);
        let e = parse_response(r#"{"error":{"message":"Rate limit"}}"#, 0);
        assert_eq!(e.unwrap_err(), "Rate limit");
        assert!(parse_response("<html>", 0).is_err());
    }

    #[test]
    fn anfrage_enthaelt_nur_domains() {
        let b = request_body("m", &asked());
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(
            v["messages"][1]["content"],
            "signal.org\nunbekannt.example\nx.io"
        );
        assert_eq!(v["model"], "m");
        assert_eq!(v["max_tokens"], OUT_PER_DOMAIN * 3 + 40);
    }

    #[test]
    fn budget_not_aus_und_speicher() {
        let dir = std::env::temp_dir().join(format!("ostrich-ai-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ai = Ai::open(&dir);
        assert!(ai.is_running());
        ai.set_running(false).unwrap();
        assert!(
            !Ai::open(&dir).is_running(),
            "Not-Aus bleibt nach einem Neustart"
        );
        ai.set_running(true).unwrap();
        assert!(Ai::open(&dir).is_running());
        let e = Entry {
            service: "Signal".into(),
            company: "Signal Foundation".into(),
            purpose_de: "Messenger".into(),
            purpose_en: "Messenger".into(),
            known: true,
            ts: now_secs(),
        };
        ai.labels
            .write()
            .unwrap()
            .insert("signal.org".into(), e.clone());
        ai.save(&[("signal.org".into(), e.clone())]).unwrap();
        let again = Ai::open(&dir);
        assert_eq!(again.get("signal.org", false).unwrap().service, "Signal");
        assert!(!again.needs_asking("signal.org", now_secs()));
        assert!(again.needs_asking("neu.example", now_secs()));
        again.clear().unwrap();
        assert!(Ai::open(&dir).get("signal.org", false).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unbekannte_werden_nach_30_tagen_neu_gefragt() {
        let dir = std::env::temp_dir().join(format!("ostrich-ai2-{}", std::process::id()));
        let ai = Ai::open(&dir);
        ai.labels.write().unwrap().insert(
            "x.io".into(),
            Entry {
                ts: 1000,
                ..Default::default()
            },
        );
        assert!(!ai.needs_asking("x.io", 1000 + 86400));
        assert!(ai.needs_asking("x.io", 1000 + 31 * 86400));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
