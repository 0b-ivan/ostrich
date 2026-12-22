//! Optionale KI-Einordnung unbekannter Domains. Läuft nie im DNS-Pfad, nur als Hintergrundjob.
//!
//! - Gefragt wird ein OpenAI-kompatibler Endpunkt (`ai_url`): OpenRouter, ein eigenes Ollama (`/v1`) und andere.
//! - Gesendet werden nur registrierbare Domains (z. B. `signal.org`). Nie Gerät, Zeit, Nutzer, IP oder Subdomain.
//!   Domains aus Geräten, deren Log der Nutzer nicht freigegeben hat, werden nicht gesendet.
//! - Die KI sperrt nie. Ihre Antwort ist ein Etikett „KI-Vermutung“ in der Anzeige und ändert keinen Filter.
//! - Einstellungen (An/Aus, Endpunkt, Modell, Schlüssel, Budgets) kommen aus der Oberfläche (`data/services/ai-settings.json`,
//!   Rechte 0600) und gelten vor der ostrich.toml. Der Schlüssel aus `OSTRICH_AI_KEY` (.env) hat Vorrang.
//! - Kosten: OpenRouter meldet sie je Antwort (`usage.cost`, US-Dollar). Sie werden dem Nutzer zugeschrieben, dessen Anfragen
//!   die Einordnung ausgelöst haben; Monatsbudgets je Nutzer und gesamt stoppen neue Anfragen.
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
pub const OPENROUTER_URL: &str = "https://openrouter.ai/api/v1";
const SETTINGS_FILE: &str = "ai-settings.json";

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

/// Einstellungen aus der Oberfläche. Leer/`None` = Wert aus der ostrich.toml.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
    pub enabled: Option<bool>,
    pub url: String,
    pub model: String,
    pub daily_tokens: Option<u64>,
    pub daily_requests: Option<u32>,
    /// Monatsbudget gesamt in US-Dollar, 0 = ohne Grenze.
    pub budget_global: f64,
    /// Monatsbudget je Nutzer (Vorgabe), 0 = ohne Grenze.
    pub budget_user: f64,
    /// Eigenes Monatsbudget einzelner Nutzer (Kennung, bei „Admin“ leer).
    pub budgets: std::collections::BTreeMap<String, f64>,
    /// Schlüssel (Datei mit Rechten 0600, wird nie angezeigt).
    pub key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum KeySrc {
    #[default]
    None,
    Env,
    Ui,
    Toml,
}

/// Gespeicherte Erklärung zu einer Domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explain {
    pub de: String,
    pub en: String,
    /// Wann sie entstanden ist (Unix-Sekunden).
    pub ts: u64,
    /// Stand der Dienste-Datenbank bei der Erzeugung (Firma und Kategorie). Ändert sie sich, gilt die Erklärung als veraltet.
    pub fp: String,
    /// Die KI war unsicher: kürzere Gültigkeit.
    pub unsure: bool,
}

/// Warum eine KI-Anfrage jetzt nicht geht.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// KI aus, nicht eingerichtet oder Not-Aus.
    Off,
    /// Monatsbudget (gesamt oder des Nutzers) aufgebraucht.
    Budget,
    /// Tageslimit (Token oder Anfragen) erreicht.
    Limit,
}

/// Die wirksamen Werte: Oberfläche vor ostrich.toml, beim Schlüssel zuerst die Umgebung.
#[derive(Clone, Debug, Default)]
pub struct Eff {
    pub enabled: bool,
    pub url: String,
    pub model: String,
    pub key: String,
    pub key_src: KeySrc,
    pub daily_tokens: u64,
    pub daily_requests: u32,
}

impl Eff {
    pub fn configured(&self) -> bool {
        self.enabled && !self.model.trim().is_empty() && !self.url.trim().is_empty()
    }
}

/// Monatsbudget eines Nutzers (leer = Admin). 0 = ohne Grenze.
pub fn budget_for(set: &Settings, owner: &str) -> f64 {
    match set.budgets.get(owner) {
        Some(b) => *b,
        None if owner.is_empty() => 0.0,
        None => set.budget_user,
    }
}

/// Verbrauch eines Nutzers im Monat.
#[derive(Clone, Debug, Default)]
pub struct Use {
    pub tokens: u64,
    pub micro: i64,
    pub domains: u32,
}

/// Ein Modell aus der Liste des Anbieters (`GET …/models`). Preise in US-Dollar je 1 Mio. Token, `None` = unbekannt.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Model {
    pub id: String,
    pub name: String,
    pub prompt: Option<f64>,
    pub completion: Option<f64>,
    pub context: u64,
}

impl Model {
    pub fn free(&self) -> bool {
        self.prompt == Some(0.0) && self.completion == Some(0.0)
    }
}

/// Modellliste lesen (OpenRouter-Format, Ollama liefert nur `id`). Nur Modelle, die Text ausgeben.
pub fn parse_models(body: &str) -> Result<Vec<Model>, String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("keine JSON-Antwort: {e}"))?;
    let data = v
        .get("data")
        .and_then(|d| d.as_array())
        .ok_or("Antwort ohne Modellliste")?;
    let price = |m: &serde_json::Value, k: &str| {
        m.pointer(&format!("/pricing/{k}"))
            .and_then(|p| {
                p.as_str()
                    .and_then(|s| s.parse::<f64>().ok())
                    .or_else(|| p.as_f64())
            })
            .filter(|p| p.is_finite() && *p >= 0.0)
            .map(|p| p * 1e6)
    };
    let mut out: Vec<Model> = data
        .iter()
        .filter_map(|m| {
            let id = m.get("id")?.as_str()?.trim();
            if id.is_empty() || id.len() > 200 || id.contains("embed") {
                return None;
            }
            if let Some(mo) = m.pointer("/architecture/modality").and_then(|x| x.as_str())
                && !mo.ends_with("->text")
            {
                return None;
            }
            Some(Model {
                id: id.to_string(),
                name: clean(m.get("name").and_then(|n| n.as_str()).unwrap_or(id)),
                prompt: price(m, "prompt"),
                completion: price(m, "completion"),
                context: m
                    .get("context_length")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            })
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    Ok(out)
}

/// Empfehlung für die Domain-Einordnung: günstig, ausreichend Kontext, bekannte Modellfamilie, keine Vorschau-
/// oder Denkmodelle. Das ist eine Faustregel, keine Messung der Qualität.
pub fn recommended(models: &[Model]) -> Vec<&Model> {
    const FAMILIES: &[&str] = &[
        "gemini-2",
        "gemini-flash",
        "gpt-4o-mini",
        "gpt-4.1-mini",
        "gpt-4.1-nano",
        "gpt-5-mini",
        "gpt-5-nano",
        "llama-3",
        "llama-4",
        "mistral-small",
        "mistral-nemo",
        "qwen",
        "haiku",
        "deepseek-chat",
    ];
    const NOT: &[&str] = &[
        "preview", "exp", "thinking", "reason", "r1", "vision", "-vl", "audio", "free", "image",
        "guard",
    ];
    let mut v: Vec<&Model> = models
        .iter()
        .filter(|m| {
            let id = m.id.to_lowercase();
            matches!((m.prompt, m.completion), (Some(p), Some(c)) if p > 0.0 && p <= 0.3 && c <= 1.5)
                && m.context >= 16_000
                && FAMILIES.iter().any(|f| id.contains(f))
                && !NOT.iter().any(|n| id.contains(n))
        })
        .collect();
    v.sort_by(|a, b| {
        let k = |m: &Model| m.prompt.unwrap_or(0.0) + m.completion.unwrap_or(0.0);
        k(a).total_cmp(&k(b)).then_with(|| a.id.cmp(&b.id))
    });
    v.truncate(6);
    v
}

pub fn dollars(micro: i64) -> String {
    format!("${:.4}", micro as f64 / 1e6)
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
    pub enabled: bool,
    pub running: bool,
    pub url: String,
    pub key_src: KeySrc,
    pub key_hint: String,
    pub key_len: usize,
    pub cost_today: i64,
    pub cost_month: i64,
    pub budget_global: f64,
    pub budget_stop: bool,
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
    set: RwLock<Settings>,
    loaded: AtomicBool,
    models: Mutex<(u64, Vec<Model>)>,
    kick: tokio::sync::Notify,
}

fn open_db(dir: &Path) -> Result<rusqlite::Connection, String> {
    let c = rusqlite::Connection::open(dir.join("ai.db")).map_err(|e| e.to_string())?;
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS ai_label (domain TEXT PRIMARY KEY, service TEXT NOT NULL, company TEXT NOT NULL,
            purpose_de TEXT NOT NULL, purpose_en TEXT NOT NULL, known INTEGER NOT NULL, ts INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS ai_explain (domain TEXT PRIMARY KEY, de TEXT NOT NULL, en TEXT NOT NULL,
            ts INTEGER NOT NULL, fp TEXT NOT NULL, unsure INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS ai_usage (day TEXT PRIMARY KEY, tokens INTEGER NOT NULL, requests INTEGER NOT NULL,
            errors INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS ai_cost (day TEXT NOT NULL, owner TEXT NOT NULL, tokens INTEGER NOT NULL,
            cost_micro INTEGER NOT NULL, domains INTEGER NOT NULL, PRIMARY KEY (day, owner));",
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
            set: RwLock::default(),
            loaded: AtomicBool::new(false),
            models: Mutex::default(),
            kick: tokio::sync::Notify::new(),
        };
        if let Ok(t) = std::fs::read_to_string(ai.dir.join(SETTINGS_FILE)) {
            match serde_json::from_str::<Settings>(&t) {
                Ok(v) => *ai.set.write().unwrap() = v,
                Err(e) => eprintln!("ki: {SETTINGS_FILE}: {e}"),
            }
        }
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

    pub fn settings(&self) -> Settings {
        self.set.read().unwrap().clone()
    }

    /// Einstellungen ändern und sofort sicher ablegen (Datei 0600, erst Nebendatei, dann umbenennen).
    pub fn update_settings(&self, f: impl FnOnce(&mut Settings)) -> Result<(), String> {
        let mut g = self.set.write().unwrap();
        let mut n = g.clone();
        f(&mut n);
        let body = serde_json::to_string_pretty(&n).map_err(|e| e.to_string())?;
        let path = self.dir.join(SETTINGS_FILE);
        let tmp = path.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut file = o.open(&tmp).map_err(|e| e.to_string())?;
            file.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
        }
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
        *g = n;
        Ok(())
    }

    /// Wirksame Werte: Oberfläche vor ostrich.toml, beim Schlüssel zuerst die Umgebung (.env).
    pub fn eff(&self, cfg: &crate::config::Config) -> Eff {
        let s = self.set.read().unwrap();
        let pick = |ui: &str, toml: &str| {
            if ui.trim().is_empty() {
                toml.trim().to_string()
            } else {
                ui.trim().to_string()
            }
        };
        let env = std::env::var("OSTRICH_AI_KEY").unwrap_or_default();
        let (key, key_src) = if !env.trim().is_empty() {
            (env.trim().to_string(), KeySrc::Env)
        } else if !s.key.is_empty() {
            (s.key.clone(), KeySrc::Ui)
        } else if !cfg.ai_key.is_empty() {
            (cfg.ai_key.clone(), KeySrc::Toml)
        } else {
            (String::new(), KeySrc::None)
        };
        Eff {
            enabled: s.enabled.unwrap_or(cfg.ai_enabled),
            url: if !s.url.trim().is_empty() {
                s.url.trim().to_string()
            } else if key.starts_with("sk-or-") {
                // Ein OpenRouter-Schlüssel braucht keinen Endpunkt von Hand.
                OPENROUTER_URL.to_string()
            } else {
                cfg.ai_url.trim().to_string()
            },
            model: pick(&s.model, &cfg.ai_model),
            key,
            key_src,
            daily_tokens: s.daily_tokens.unwrap_or(cfg.ai_daily_tokens),
            daily_requests: s.daily_requests.unwrap_or(cfg.ai_daily_requests),
        }
    }

    /// Zuletzt geladene Modellliste und wann (Unix-Sekunden).
    pub fn models(&self) -> (u64, Vec<Model>) {
        self.models.lock().unwrap().clone()
    }

    /// Schlüssel prüfen: bei OpenRouter `GET …/key` (Name, Verbrauch, Restguthaben), sonst die Modellliste mit dem
    /// Schlüssel. Gibt eine lesbare Meldung zurück, bei Ablehnung den Grund des Anbieters.
    pub async fn test_key(
        &self,
        client: &crate::upstream::HttpsClient,
        cfg: &crate::config::Config,
    ) -> Result<String, String> {
        let eff = self.eff(cfg);
        if eff.key.is_empty() {
            return Err("Kein Schlüssel gesetzt".into());
        }
        let openrouter = url_host(&eff.url).ends_with("openrouter.ai");
        let path = if openrouter { "key" } else { "models" };
        let url = format!("{}/{path}", eff.url.trim_end_matches('/'));
        let auth = format!("Bearer {}", eff.key);
        let headers: Vec<(&str, &str)> =
            vec![("accept", "application/json"), ("authorization", &auth)];
        let (status, text) = crate::upstream::request(client, "GET", &url, &headers, None).await?;
        if status != 200 {
            return Err(http_error(status, &text));
        }
        if !openrouter {
            return Ok("Der Anbieter hat den Schlüssel angenommen".into());
        }
        key_summary(&text)
    }

    /// Modellliste des Anbieters laden (`…/models`). Mit Schlüssel, falls einer gesetzt ist.
    pub async fn refresh_models(
        &self,
        client: &crate::upstream::HttpsClient,
        cfg: &crate::config::Config,
    ) -> Result<usize, String> {
        let eff = self.eff(cfg);
        if eff.url.is_empty() {
            return Err("Kein Endpunkt".into());
        }
        let url = format!("{}/models", eff.url.trim_end_matches('/'));
        let auth = format!("Bearer {}", eff.key);
        let mut headers: Vec<(&str, &str)> = vec![("accept", "application/json")];
        if !eff.key.is_empty() {
            headers.push(("authorization", &auth));
        }
        let (status, text) = crate::upstream::request(client, "GET", &url, &headers, None).await?;
        if status != 200 {
            return Err(format!("HTTP {status}: {}", clean(&text)));
        }
        let list = parse_models(&text)?;
        let n = list.len();
        *self.models.lock().unwrap() = (now_secs(), list);
        Ok(n)
    }

    /// Datenbank anlegen und Zähler laden, sobald die KI zum ersten Mal läuft.
    fn ensure_loaded(&self) -> bool {
        if self.loaded.load(Ordering::Relaxed) {
            return true;
        }
        if let Err(e) = open_db(&self.dir) {
            eprintln!("ki: {e}");
            return false;
        }
        let _ = self.load();
        self.loaded.store(true, Ordering::Relaxed);
        true
    }

    /// Kosten und Token des Tages je Nutzer festhalten.
    fn record_cost(&self, parts: &HashMap<String, Use>) -> Result<(), String> {
        let mut db = open_db(&self.dir)?;
        let tx = db.transaction().map_err(|e| e.to_string())?;
        let day = date_string(now_secs());
        for (owner, u) in parts {
            tx.execute(
                "INSERT INTO ai_cost (day, owner, tokens, cost_micro, domains) VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(day, owner) DO UPDATE SET tokens = tokens + ?3, cost_micro = cost_micro + ?4, domains = domains + ?5",
                rusqlite::params![day, owner, u.tokens as i64, u.micro, i64::from(u.domains)],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    /// Verbrauch des laufenden Monats je Nutzer (leer = Admin).
    pub fn month_use(&self) -> HashMap<String, Use> {
        let mut out = HashMap::new();
        if !self.dir.join("ai.db").exists() {
            return out;
        }
        let Ok(db) = open_db(&self.dir) else {
            return out;
        };
        let month = date_string(now_secs())[..7].to_string();
        let Ok(mut st) = db.prepare(
            "SELECT owner, SUM(tokens), SUM(cost_micro), SUM(domains) FROM ai_cost WHERE day LIKE ?1 GROUP BY owner",
        ) else {
            return out;
        };
        let rows = st.query_map([format!("{month}%")], |r| {
            Ok((
                r.get::<_, String>(0)?,
                Use {
                    tokens: r.get::<_, i64>(1)?.max(0) as u64,
                    micro: r.get::<_, i64>(2)?,
                    domains: r.get::<_, i64>(3)?.max(0) as u32,
                },
            ))
        });
        if let Ok(rows) = rows {
            for (o, u) in rows.flatten() {
                out.insert(o, u);
            }
        }
        out
    }

    fn cost_today(&self) -> i64 {
        if !self.dir.join("ai.db").exists() {
            return 0;
        }
        open_db(&self.dir)
            .ok()
            .and_then(|db| {
                db.query_row(
                    "SELECT COALESCE(SUM(cost_micro), 0) FROM ai_cost WHERE day = ?1",
                    [date_string(now_secs())],
                    |r| r.get::<_, i64>(0),
                )
                .ok()
            })
            .unwrap_or(0)
    }

    /// Gespeicherte Erklärung zu einer Domain (für alle Nutzer gleich, ohne Nutzer- oder Gerätebezug). Auch bei
    /// ausgeschalteter KI lesbar.
    pub fn explanation(&self, domain: &str) -> Option<Explain> {
        if !self.dir.join("ai.db").exists() {
            return None;
        }
        open_db(&self.dir)
            .ok()?
            .query_row(
                "SELECT de, en, ts, fp, unsure FROM ai_explain WHERE domain = ?1",
                [domain],
                |r| {
                    Ok(Explain {
                        de: r.get(0)?,
                        en: r.get(1)?,
                        ts: r.get::<_, i64>(2)?.max(0) as u64,
                        fp: r.get(3)?,
                        unsure: r.get::<_, i64>(4)? != 0,
                    })
                },
            )
            .ok()
    }

    /// Mehrere Erklärungen mit einer Verbindung lesen (Domain -> Erklärung, nur vorhandene).
    pub fn explanations(&self, domains: &[&str]) -> HashMap<String, Explain> {
        let mut out = HashMap::new();
        if domains.is_empty() || !self.dir.join("ai.db").exists() {
            return out;
        }
        let Ok(db) = open_db(&self.dir) else {
            return out;
        };
        for d in domains {
            if let Ok(e) = db.query_row(
                "SELECT de, en, ts, fp, unsure FROM ai_explain WHERE domain = ?1",
                [d],
                |r| {
                    Ok(Explain {
                        de: r.get(0)?,
                        en: r.get(1)?,
                        ts: r.get::<_, i64>(2)?.max(0) as u64,
                        fp: r.get(3)?,
                        unsure: r.get::<_, i64>(4)? != 0,
                    })
                },
            ) {
                out.insert((*d).to_string(), e);
            }
        }
        out
    }

    pub fn save_explanation(&self, domain: &str, e: &Explain) -> Result<(), String> {
        open_db(&self.dir)?
            .execute(
                "INSERT OR REPLACE INTO ai_explain (domain, de, en, ts, fp, unsure) VALUES (?1,?2,?3,?4,?5,?6)",
                rusqlite::params![domain, e.de, e.en, e.ts as i64, e.fp, i64::from(e.unsure)],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Darf jetzt eine Anfrage an die KI gehen? Prüft Schalter, Not-Aus, Monatsbudgets (gesamt und des Nutzers)
    /// und das Tageslimit. `owner`: Nutzer, dem die Kosten zufallen (leer = Admin).
    pub fn gate(&self, cfg: &crate::config::Config, owner: &str) -> Result<Eff, Gate> {
        let eff = self.eff(cfg);
        if !eff.configured() || !self.is_running() {
            return Err(Gate::Off);
        }
        self.roll_day(now_secs());
        let set = self.settings();
        let used = self.month_use();
        let total: i64 = used.values().map(|u| u.micro).sum();
        let own = budget_for(&set, owner);
        if (set.budget_global > 0.0 && total as f64 >= set.budget_global * 1e6)
            || (own > 0.0 && used.get(owner).is_some_and(|u| u.micro as f64 >= own * 1e6))
        {
            return Err(Gate::Budget);
        }
        let rt = self.rt.lock().unwrap();
        if rt.requests >= eff.daily_requests || eff.daily_tokens.saturating_sub(rt.tokens) < 800 {
            return Err(Gate::Limit);
        }
        Ok(eff)
    }

    /// Verbrauch einer Anfrage verbuchen (Tageszähler und Kosten des Nutzers).
    pub fn account(&self, owner: &str, tokens: u64, micro: i64, ok: bool, err: &str) {
        let mut parts: HashMap<String, Use> = HashMap::new();
        parts.insert(
            owner.to_string(),
            Use {
                tokens,
                micro,
                domains: 1,
            },
        );
        if let Err(e) = self.record_cost(&parts) {
            eprintln!("ki: {e}");
        }
        {
            let mut rt = self.rt.lock().unwrap();
            rt.tokens += tokens;
            rt.requests += 1;
            if ok {
                rt.last_error.clear();
            } else {
                rt.errors += 1;
                rt.last_error = err.to_string();
            }
        }
        let _ = self.save(&[]);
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

    /// Sofort einordnen: Wartezeit nach Fehlern und Fehlerzähler zurücksetzen, den Hintergrundjob wecken.
    pub fn run_now(&self) {
        {
            let mut rt = self.rt.lock().unwrap();
            rt.pause_until = 0;
            rt.fails = 0;
        }
        self.kick.notify_one();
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
        let eff = self.eff(cfg);
        let set = self.settings();
        let cost_month: i64 = self.month_use().values().map(|u| u.micro).sum();
        let cost_today = self.cost_today();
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
            configured: eff.configured(),
            enabled: eff.enabled,
            running: self.is_running(),
            model: eff.model.clone(),
            host: url_host(&eff.url),
            url: eff.url.clone(),
            key_src: eff.key_src,
            key_hint: key_hint(&eff.key),
            key_len: eff.key.chars().count(),
            cost_today,
            cost_month,
            budget_global: set.budget_global,
            budget_stop: set.budget_global > 0.0 && cost_month as f64 >= set.budget_global * 1e6,
            tokens_today: rt.tokens,
            tokens_limit: eff.daily_tokens,
            tokens_month,
            requests_today: rt.requests,
            requests_limit: eff.daily_requests,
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

/// Fehlermeldung des Anbieters mit Hinweis auf die üblichen Ursachen. OpenRouter meldet fehlendes Guthaben
/// teils als 401 „User not found“ statt 402.
pub fn http_error(status: u16, text: &str) -> String {
    let hint = match status {
        401..=403 => {
            " (Schlüssel ungültig oder kein Guthaben, bei OpenRouter unter Credits und Keys prüfen)"
        }
        429 => " (zu viele Anfragen oder Tageslimit des Modells erreicht)",
        _ => "",
    };
    format!("HTTP {status}: {}{hint}", clean(text))
}

/// Antwort von OpenRouter `GET /key` als eine Zeile: Name, Verbrauch, Restguthaben, Free-Tier.
pub fn key_summary(text: &str) -> Result<String, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("keine JSON-Antwort: {e}"))?;
    let d = v.get("data").unwrap_or(&v);
    let label = clean(d.get("label").and_then(|x| x.as_str()).unwrap_or("?"));
    let usage = d
        .get("usage")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(0.0);
    let left = match d.get("limit_remaining").and_then(serde_json::Value::as_f64) {
        Some(l) => format!("${l:.2}"),
        None => "ohne Limit".into(),
    };
    let free = d
        .get("is_free_tier")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    Ok(format!(
        "{label} · Verbrauch ${usage:.4} · Rest {left}{}",
        if free {
            " · Free-Tier (ohne Guthaben)"
        } else {
            ""
        }
    ))
}

/// Schlüssel aus eingefügtem Text: Leerraum, Anführungszeichen, `Bearer ` und `OSTRICH_AI_KEY=` fallen weg.
pub fn clean_key(raw: &str) -> String {
    let mut k = raw.trim();
    loop {
        let before = k;
        k = k
            .trim_matches(|c: char| c == '"' || c == '\'' || c == '`')
            .trim();
        for p in [
            "OSTRICH_AI_KEY=",
            "export OSTRICH_AI_KEY=",
            "Bearer ",
            "bearer ",
        ] {
            if let Some(r) = k.strip_prefix(p) {
                k = r.trim();
            }
        }
        if k == before {
            break;
        }
    }
    k.to_string()
}

/// Anzeige des Schlüssels: bei OpenRouter-Schlüsseln die Vorsilbe und die letzten vier Zeichen, sonst nur die
/// letzten vier. Nie mehr, damit sich der Schlüssel nicht erraten lässt.
pub fn key_hint(key: &str) -> String {
    let n = key.chars().count();
    let tail = |k: usize| key.chars().skip(n.saturating_sub(k)).collect::<String>();
    if n == 0 {
        String::new()
    } else if n < 12 {
        "••••".into()
    } else if key.starts_with("sk-or-") {
        format!("sk-or-…{}", tail(4))
    } else {
        format!("••••{}", tail(4))
    }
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

/// Domains, die im Log vorkommen, aber nirgends bekannt sind, mit dem Nutzer, dessen Anfragen sie am meisten
/// auslösen (leer = Admin). Höchstens `limit`, die häufigsten zuerst. Nur Anfragen von Geräten, deren Log der
/// Admin sehen darf. Domains von Nutzern, deren Monatsbudget aufgebraucht ist, fehlen hier.
fn candidates(
    app: &App,
    limit: usize,
    over_budget: &dyn Fn(&str) -> bool,
) -> (Vec<(String, String)>, usize) {
    let now = now_secs();
    let st = app.store.snapshot();
    let owner_of: HashMap<&str, String> = st
        .devices
        .iter()
        .map(|d| {
            (
                d.name.as_str(),
                st.find_profile(&d.profile)
                    .and_then(|p| p.owner.clone())
                    .unwrap_or_default(),
            )
        })
        .collect();
    let mut hits: HashMap<String, HashMap<String, u32>> = HashMap::new();
    for e in app.log.recent(usize::MAX) {
        if let Some(d) = e.device.as_deref()
            && !st.admin_sees_device(d)
        {
            continue;
        }
        if let Some(reg) = registrable(&e.qname) {
            let owner = e
                .device
                .as_deref()
                .and_then(|d| owner_of.get(d).cloned())
                .unwrap_or_default();
            *hits.entry(reg).or_default().entry(owner).or_default() += 1;
        }
    }
    let mut list: Vec<(String, String, u32)> = hits
        .into_iter()
        .filter_map(|(d, by)| {
            let n: u32 = by.values().sum();
            let owner = by
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
                .map(|(o, _)| o)
                .unwrap_or_default();
            (n >= app.cfg.ai_min_hits
                && askable(&d, &app.cfg.public_host)
                && !app.svc.known(&d)
                && app.svc.ai.needs_asking(&d, now)
                && !over_budget(&owner))
            .then_some((d, owner, n))
        })
        .collect();
    list.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    let total = list.len();
    (
        list.into_iter()
            .take(limit)
            .map(|(d, o, _)| (d, o))
            .collect(),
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

fn request_body(model: &str, domains: &[String], report_cost: bool) -> String {
    let system = "You label internet domains for a DNS log. Reply with a JSON array only, no other text. \
One object per input domain: {\"d\":domain,\"s\":product or service name,\"c\":company,\"p\":purpose in German (max 4 words),\"e\":same purpose in English,\"u\":1 if you are guessing or do not know}. \
Use empty strings when unknown.";
    let mut v = serde_json::json!({
        "model": model,
        "temperature": 0,
        "max_tokens": OUT_PER_DOMAIN * domains.len() as u64 + 40,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": domains.join("\n")},
        ],
    });
    if report_cost {
        // OpenRouter: Kosten der Anfrage in `usage.cost` mitschicken lassen.
        v["usage"] = serde_json::json!({"include": true});
    }
    v.to_string()
}

/// Antwort lesen: Text der KI, verbrauchte Token (laut `usage`, sonst geschätzt) und Kosten in Mikro-Dollar
/// (laut `usage.cost`, sonst 0, etwa bei Ollama oder kostenlosen Modellen).
pub fn parse_response(body: &str, sent_chars: usize) -> Result<(String, u64, i64), String> {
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
    let micro = v
        .pointer("/usage/cost")
        .and_then(serde_json::Value::as_f64)
        .filter(|c| c.is_finite() && *c > 0.0)
        .map_or(0, |c| (c * 1e6).round() as i64);
    Ok((content, tokens, micro))
}

/// Eine Frage an die KI (Chat-Anfrage): Antworttext, Token und Kosten in Mikro-Dollar. Verbucht nichts.
pub async fn chat(
    app: &App,
    eff: &Eff,
    system: &str,
    user: &str,
    max_tokens: u64,
) -> Result<(String, u64, i64), String> {
    let report = url_host(&eff.url).ends_with("openrouter.ai");
    let mut v = serde_json::json!({
        "model": eff.model,
        "temperature": 0,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    });
    if report {
        v["usage"] = serde_json::json!({"include": true});
    }
    let body = v.to_string();
    let sent = body.len();
    let url = format!("{}/chat/completions", eff.url.trim_end_matches('/'));
    let auth = format!("Bearer {}", eff.key);
    let mut headers: Vec<(&str, &str)> = vec![("content-type", "application/json")];
    if !eff.key.is_empty() {
        headers.push(("authorization", &auth));
    }
    match crate::upstream::request(&app.client, "POST", &url, &headers, Some(body)).await {
        Ok((200, text)) => parse_response(&text, sent),
        Ok((s, text)) => Err(http_error(s, &text)),
        Err(e) => Err(e),
    }
}

/// Wartet `secs` Sekunden oder bis `run_now` den Job weckt.
async fn nap(app: &App, secs: u64) {
    tokio::select! {
        () = tokio::time::sleep(std::time::Duration::from_secs(secs)) => {}
        () = app.svc.ai.kick.notified() => {}
    }
}

/// Hintergrundjob. Prüft bei jedem Durchlauf neu, ob die KI an ist, damit der Schalter in der Oberfläche sofort wirkt.
pub async fn run(app: std::sync::Arc<App>) {
    nap(&app, 120).await;
    loop {
        let wait = step(&app).await;
        nap(&app, wait).await;
    }
}

/// Ein Durchlauf. Gibt die Wartezeit bis zum nächsten in Sekunden zurück.
async fn step(app: &std::sync::Arc<App>) -> u64 {
    const IDLE: u64 = 600;
    const OFF: u64 = 60;
    let (cfg, ai) = (&app.cfg, &app.svc.ai);
    let eff = ai.eff(cfg);
    if !eff.configured() {
        return OFF;
    }
    if !ai.ensure_loaded() {
        return IDLE;
    }
    let now = now_secs();
    ai.roll_day(now);
    if !ai.is_running() {
        return IDLE;
    }
    // Budgets: gesamt und je Nutzer, in Mikro-Dollar, laufender Monat.
    let set = ai.settings();
    let used = ai.month_use();
    let total_micro: i64 = used.values().map(|u| u.micro).sum();
    if set.budget_global > 0.0 && total_micro as f64 >= set.budget_global * 1e6 {
        return IDLE;
    }
    let over_budget = |owner: &str| {
        let b = budget_for(&set, owner);
        b > 0.0 && used.get(owner).is_some_and(|u| u.micro as f64 >= b * 1e6)
    };
    let (left_tokens, left_requests) = {
        let rt = ai.rt.lock().unwrap();
        if rt.pause_until > now {
            return rt.pause_until - now;
        }
        (
            eff.daily_tokens.saturating_sub(rt.tokens),
            eff.daily_requests.saturating_sub(rt.requests),
        )
    };
    if left_requests == 0 || left_tokens < PROMPT_FIXED + OUT_PER_DOMAIN {
        return IDLE;
    }
    // So viele Domains, wie das Resttagesbudget trägt.
    let fit = ((left_tokens - PROMPT_FIXED) / (OUT_PER_DOMAIN + 10)).max(1) as usize;
    let n = cfg.ai_batch.clamp(1, 100).min(fit);
    let (picked, total) = candidates(app, n, &over_budget);
    ai.rt.lock().unwrap().waiting = total;
    if picked.is_empty() {
        return IDLE;
    }
    let batch: Vec<String> = picked.iter().map(|(d, _)| d.clone()).collect();
    let report = url_host(&eff.url).ends_with("openrouter.ai");
    let body = request_body(&eff.model, &batch, report);
    let sent = body.len();
    let url = format!("{}/chat/completions", eff.url.trim_end_matches('/'));
    let key = eff.key.clone();
    let auth = format!("Bearer {key}");
    let mut headers: Vec<(&str, &str)> = vec![("content-type", "application/json")];
    if !key.is_empty() {
        headers.push(("authorization", &auth));
    }
    let result =
        match crate::upstream::request(&app.client, "POST", &url, &headers, Some(body)).await {
            Ok((200, text)) => parse_response(&text, sent),
            Ok((s, text)) => Err(http_error(s, &text)),
            Err(e) => Err(e),
        };
    let now = now_secs();
    match result {
        Ok((content, tokens, micro)) => {
            let mut parts: HashMap<String, Use> = HashMap::new();
            let k = picked.len() as u64;
            for (i, (_, owner)) in picked.iter().enumerate() {
                let u = parts.entry(owner.clone()).or_default();
                // Rest der Division geht an die erste Domain, damit nichts verloren geht.
                let first = u64::from(i == 0);
                u.tokens += tokens / k + first * (tokens % k);
                u.micro += micro / k as i64 + if i == 0 { micro % k as i64 } else { 0 };
                u.domains += 1;
            }
            if let Err(e) = ai.record_cost(&parts) {
                eprintln!("ki: {e}");
            }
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
            eprintln!(
                "ki: {} Domains eingeordnet ({} gesendet), {tokens} Token, {}",
                entries.iter().filter(|(_, e)| e.known).count(),
                batch.len(),
                dollars(micro)
            );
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
            eprintln!(
                "WARNUNG ki: Anfrage an {} ({}) fehlgeschlagen: {e}. Nächster Versuch in {wait} s.",
                url_host(&eff.url),
                eff.model
            );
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
        assert_eq!(parse_response(b, 0).unwrap(), ("[]".into(), 120, 0));
        let b = r#"{"choices":[{"message":{"content":"123456"}}]}"#;
        assert_eq!(parse_response(b, 300).unwrap().1, 102);
        let e = parse_response(r#"{"error":{"message":"Rate limit"}}"#, 0);
        assert_eq!(e.unwrap_err(), "Rate limit");
        assert!(parse_response("<html>", 0).is_err());
    }

    #[test]
    fn kosten_aus_usage_cost() {
        let b = r#"{"choices":[{"message":{"content":"[]"}}],"usage":{"total_tokens":120,"cost":0.000345}}"#;
        assert_eq!(parse_response(b, 0).unwrap().2, 345);
        let free =
            r#"{"choices":[{"message":{"content":"[]"}}],"usage":{"total_tokens":5,"cost":0}}"#;
        assert_eq!(parse_response(free, 0).unwrap().2, 0);
        let v: serde_json::Value =
            serde_json::from_str(&request_body("m", &asked(), true)).unwrap();
        assert_eq!(v["usage"]["include"], true);
        assert!(
            serde_json::from_str::<serde_json::Value>(&request_body("m", &asked(), false)).unwrap()
                ["usage"]
                .is_null()
        );
    }

    #[test]
    fn modellliste_und_empfehlung() {
        let body = r#"{"data":[
          {"id":"openai/gpt-4o-mini","name":"OpenAI: GPT-4o-mini","context_length":128000,"pricing":{"prompt":"0.00000015","completion":"0.0000006"},"architecture":{"modality":"text+image->text"}},
          {"id":"meta-llama/llama-3.3-70b-instruct:free","name":"Llama 3.3 70B (free)","context_length":65536,"pricing":{"prompt":"0","completion":"0"}},
          {"id":"google/gemini-2.5-pro-preview","name":"Gemini Pro Preview","context_length":1000000,"pricing":{"prompt":"0.00000125","completion":"0.00001"}},
          {"id":"openai/text-embedding-3-small","name":"Embedding","context_length":8000,"pricing":{"prompt":"0.00000002","completion":"0"}},
          {"id":"black-forest/flux","name":"Bild","context_length":0,"pricing":{"prompt":"0","completion":"0"},"architecture":{"modality":"text->image"}},
          {"id":"mistralai/mistral-small-3.1","name":"Mistral Small","context_length":32000,"pricing":{"prompt":"0.0000001","completion":"0.0000003"}}
        ]}"#;
        let m = parse_models(body).unwrap();
        let ids: Vec<&str> = m.iter().map(|x| x.id.as_str()).collect();
        assert!(
            !ids.contains(&"openai/text-embedding-3-small"),
            "Embeddings fallen raus"
        );
        assert!(!ids.contains(&"black-forest/flux"), "nur Textausgabe");
        let gpt = m.iter().find(|x| x.id == "openai/gpt-4o-mini").unwrap();
        assert!(
            (gpt.prompt.unwrap() - 0.15).abs() < 1e-9
                && (gpt.completion.unwrap() - 0.6).abs() < 1e-9
        );
        assert!(m.iter().find(|x| x.id.ends_with(":free")).unwrap().free());
        let rec: Vec<&str> = recommended(&m).iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            rec,
            vec!["mistralai/mistral-small-3.1", "openai/gpt-4o-mini"],
            "günstigste zuerst, keine Vorschau, nichts Kostenloses"
        );
        assert!(parse_models("{}").is_err());
    }

    #[test]
    fn openrouter_schluessel_setzt_endpunkt_selbst() {
        let dir = std::env::temp_dir().join(format!("ostrich-ai4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ai = Ai::open(&dir);
        let cfg = crate::config::Config {
            ai_url: "http://127.0.0.1:11434/v1".into(),
            ..Default::default()
        };
        assert_eq!(ai.eff(&cfg).url, "http://127.0.0.1:11434/v1");
        ai.update_settings(|s| s.key = "sk-or-v1-abcdefgh".into())
            .unwrap();
        assert_eq!(ai.eff(&cfg).url, OPENROUTER_URL);
        ai.update_settings(|s| s.url = "http://eigener.example/v1".into())
            .unwrap();
        assert_eq!(
            ai.eff(&cfg).url,
            "http://eigener.example/v1",
            "ein eingetragener Endpunkt gewinnt"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn schluesselpruefung_liest_openrouter_antwort() {
        let ok = r#"{"data":{"label":"sk-or-v1-abc...xyz","usage":0.42,"limit_remaining":4.58,"is_free_tier":false}}"#;
        let m = key_summary(ok).unwrap();
        assert!(
            m.contains("sk-or-v1-abc...xyz") && m.contains("$0.4200") && m.contains("$4.58"),
            "{m}"
        );
        let free = r#"{"data":{"label":"k","usage":0,"limit_remaining":null,"is_free_tier":true}}"#;
        let m = key_summary(free).unwrap();
        assert!(m.contains("ohne Limit") && m.contains("Free-Tier"), "{m}");
        assert!(key_summary("<html>").is_err());
    }

    #[test]
    fn fehlertext_nennt_ursache() {
        let e = http_error(401, r#"{"error":{"message":"User not found.","code":401}}"#);
        assert!(
            e.starts_with("HTTP 401: ") && e.contains("kein Guthaben"),
            "{e}"
        );
        assert!(http_error(402, "x").contains("Guthaben"));
        assert!(http_error(429, "x").contains("Tageslimit"));
        assert_eq!(http_error(500, "boom"), "HTTP 500: boom");
    }

    #[test]
    fn budget_je_nutzer_und_schluessel() {
        let mut s = Settings {
            budget_user: 1.5,
            ..Default::default()
        };
        s.budgets.insert("anna".into(), 0.0);
        s.budgets.insert("tom".into(), 3.0);
        assert_eq!(budget_for(&s, "ben"), 1.5);
        assert_eq!(budget_for(&s, "anna"), 0.0);
        assert_eq!(budget_for(&s, "tom"), 3.0);
        assert_eq!(
            budget_for(&s, ""),
            0.0,
            "der Admin hat nur das Gesamtbudget"
        );
        assert_eq!(key_hint(""), "");
        assert_eq!(key_hint("kurz"), "••••");
        assert_eq!(key_hint("sk-or-v1-abcdef123456"), "sk-or-…3456");
        assert_eq!(key_hint("abcdefghijkl3456"), "••••3456");
        assert_eq!(clean_key("  \"sk-or-v1-abc\"\n"), "sk-or-v1-abc");
        assert_eq!(clean_key("OSTRICH_AI_KEY='sk-or-v1-abc'"), "sk-or-v1-abc");
        assert_eq!(clean_key("Bearer sk-or-v1-abc"), "sk-or-v1-abc");
    }

    #[test]
    fn einstellungen_vor_toml_und_kosten_je_nutzer() {
        let dir = std::env::temp_dir().join(format!("ostrich-ai3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ai = Ai::open(&dir);
        let cfg = crate::config::Config::default();
        assert!(!ai.eff(&cfg).configured());
        ai.update_settings(|s| {
            s.enabled = Some(true);
            s.model = "x/y:free".into();
            s.key = "geheim-geheim-1234".into();
        })
        .unwrap();
        let e = Ai::open(&dir).eff(&cfg);
        assert!(e.configured());
        assert_eq!(e.model, "x/y:free");
        assert_eq!(e.url, cfg.ai_url);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dir.join("services").join(SETTINGS_FILE)).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
        assert!(ai.ensure_loaded());
        let mut p = HashMap::new();
        p.insert(
            "anna".to_string(),
            Use {
                tokens: 100,
                micro: 2500,
                domains: 2,
            },
        );
        p.insert(
            String::new(),
            Use {
                tokens: 50,
                micro: 0,
                domains: 1,
            },
        );
        ai.record_cost(&p).unwrap();
        ai.record_cost(&p).unwrap();
        let u = ai.month_use();
        assert_eq!(u["anna"].micro, 5000);
        assert_eq!(u[""].tokens, 100);
        assert_eq!(ai.cost_today(), 5000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn anfrage_enthaelt_nur_domains() {
        let b = request_body("m", &asked(), false);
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
