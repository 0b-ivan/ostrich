//! Erklärungen zu Block-Empfehlungen („Erklären“): Wer steckt hinter einer Domain, wofür wird sie gebraucht, was
//! geht beim Blocken kaputt.
//!
//! - Eine Erklärung entsteht einmal pro Domain und liegt danach in der Datenbank (`ai.db`), für alle Nutzer gleich,
//!   ohne Nutzer- oder Gerätebezug. Sie wird auch bei ausgeschalteter KI angezeigt.
//! - Gefragt wird die KI nur auf Klick und nur mit dem Domainnamen und den Angaben der Dienste-Datenbank
//!   (Firma, Kategorie). Die Kosten gehen auf das Budget des Nutzers, der geklickt hat.
//! - Wie eine DNS-TTL läuft jede Erklärung ab: nach 90 Tagen (14 Tage, wenn die KI unsicher war) oder sofort, wenn
//!   sich Firma oder Kategorie der Domain in der Dienste-Datenbank geändert haben. Abgelaufene Erklärungen bleiben
//!   sichtbar (mit Datum) und werden im Hintergrund erneuert, aber nur, wenn jemand sie wirklich ansieht und die KI
//!   benutzt werden darf. Ist sie aus oder das Budget leer, bleibt der alte Text stehen.
use crate::ai::{Explain, Gate};
use crate::app::App;
use crate::blockrec::Rec;
use crate::querylog::now_secs;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

/// So lange gilt eine Erklärung.
pub const TTL_SECS: u64 = 90 * 86_400;
/// So lange gilt eine Erklärung, bei der die KI unsicher war.
pub const TTL_UNSURE_SECS: u64 = 14 * 86_400;
/// Nach einem Fehler wird dieselbe Domain so lange nicht erneut im Hintergrund versucht.
const RETRY_SECS: u64 = 3_600;
/// So viele Erneuerungen löst ein Seitenaufruf höchstens aus.
const MAX_REFRESH: usize = 3;

/// Domains, die gerade erneuert werden oder nach einem Fehler pausieren: Domain -> frühestens wieder ab.
static BUSY: LazyLock<Mutex<HashMap<String, u64>>> = LazyLock::new(Mutex::default);

/// Stand der Dienste-Datenbank zu einer Empfehlung. Ändert er sich, ist die Erklärung veraltet.
pub fn fingerprint(company: &str, category: u8) -> String {
    format!("{company}|{category}")
}

/// Ist die Erklärung abgelaufen oder passt sie nicht mehr zur Dienste-Datenbank?
pub fn is_stale(e: &Explain, fp: &str, now: u64) -> bool {
    let ttl = if e.unsure { TTL_UNSURE_SECS } else { TTL_SECS };
    now.saturating_sub(e.ts) > ttl || e.fp != fp
}

/// Text in der Sprache der Oberfläche, sonst in der anderen.
pub fn text(e: &Explain, english: bool) -> &str {
    let (a, b) = if english {
        (&e.en, &e.de)
    } else {
        (&e.de, &e.en)
    };
    if a.is_empty() { b } else { a }
}

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(320)
        .collect()
}

/// Antwort der KI lesen: deutscher Text, englischer Text, unsicher. `None` bei Unsinn oder leerem Ergebnis.
pub fn parse_reply(reply: &str) -> Option<(String, String, bool)> {
    let (a, b) = (reply.find('{')?, reply.rfind('}')?);
    if a >= b {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(&reply[a..=b]).ok()?;
    let f = |k: &str| clean(v.get(k).and_then(|x| x.as_str()).unwrap_or(""));
    let (de, en) = (f("de"), f("en"));
    if de.is_empty() && en.is_empty() {
        return None;
    }
    let unsure = v
        .get("u")
        .is_some_and(|x| x.as_i64() == Some(1) || x.as_bool() == Some(true));
    Some((de, en, unsure))
}

const SYSTEM: &str = "You explain internet domains to a non-technical home user who runs a DNS filter. \
Reply with JSON only: {\"de\":\"German text\",\"en\":\"English text\",\"u\":0 or 1}. Each text has at most two short sentences and \
300 characters: who runs the domain, what it is used for, and what usually stops working if it is blocked. \
Use the given facts. Set u to 1 if you are guessing. Never invent details.";

/// Warum keine Erklärung entstanden ist.
#[derive(Debug, PartialEq, Eq)]
pub enum Fail {
    Gate(Gate),
    /// Fehler der Anfrage oder unbrauchbare Antwort.
    Error(String),
}

/// Erklärung erzeugen und speichern. Die Kosten gehen an `owner` (leer = Admin).
pub async fn generate(app: &App, rec: &Rec, owner: &str) -> Result<Explain, Fail> {
    let ai = &app.svc.ai;
    let eff = ai.gate(&app.cfg, owner).map_err(Fail::Gate)?;
    let user = format!(
        "domain: {}\ncompany (database): {}\ncategory (database): {}",
        rec.domain, rec.company, rec.purpose
    );
    match crate::ai::chat(app, &eff, SYSTEM, &user, 400).await {
        Ok((reply, tokens, micro)) => {
            let Some((de, en, unsure)) = parse_reply(&reply) else {
                ai.account(owner, tokens, micro, false, "Erklärung nicht lesbar");
                return Err(Fail::Error("Antwort der KI nicht lesbar".into()));
            };
            ai.account(owner, tokens, micro, true, "");
            let e = Explain {
                de,
                en,
                ts: now_secs(),
                fp: fingerprint(&rec.company, rec.category),
                unsure,
            };
            ai.save_explanation(&rec.domain, &e).map_err(Fail::Error)?;
            eprintln!(
                "ki: Erklärung zu {} gespeichert, {tokens} Token",
                rec.domain
            );
            Ok(e)
        }
        Err(msg) => {
            ai.account(owner, 0, 0, false, &msg);
            eprintln!(
                "WARNUNG ki: Erklärung zu {} fehlgeschlagen: {msg}",
                rec.domain
            );
            Err(Fail::Error(msg))
        }
    }
}

/// Wird beim Anzeigen der Meldungen aufgerufen: Abgelaufene Erklärungen der sichtbaren Empfehlungen im Hintergrund
/// erneuern (höchstens 3 je Aufruf), wenn die KI benutzt werden darf. Ohne Erklärung passiert nichts, die entsteht
/// nur auf Klick.
pub fn refresh_viewed(app: &Arc<App>, member: Option<&str>) {
    let owner = member.unwrap_or("").to_string();
    let now = now_secs();
    let mut todo: Vec<Rec> = vec![];
    for r in crate::blockrec::for_requester(app, member)
        .into_iter()
        .take(crate::blockrec::MAX_PER_PROFILE * 4)
    {
        if todo.len() >= MAX_REFRESH || todo.iter().any(|t| t.domain == r.domain) {
            continue;
        }
        let stale = app
            .svc
            .ai
            .explanation(&r.domain)
            .is_some_and(|e| is_stale(&e, &fingerprint(&r.company, r.category), now));
        if stale && app.svc.ai.gate(&app.cfg, &owner).is_ok() {
            todo.push(r);
        }
    }
    for r in todo {
        {
            let mut busy = BUSY.lock().unwrap();
            if busy.get(&r.domain).is_some_and(|until| *until > now) {
                continue;
            }
            busy.insert(r.domain.clone(), now + RETRY_SECS);
        }
        let (app, owner) = (app.clone(), owner.clone());
        tokio::spawn(async move {
            if generate(&app, &r, &owner).await.is_ok() {
                BUSY.lock().unwrap().remove(&r.domain);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(ts: u64, unsure: bool) -> Explain {
        Explain {
            de: "Deutsch".into(),
            en: "English".into(),
            ts,
            fp: fingerprint("Mixpanel", 6),
            unsure,
        }
    }

    #[test]
    fn ablauf_wie_bei_einer_ttl() {
        let fp = fingerprint("Mixpanel", 6);
        let day = 86_400;
        assert!(!is_stale(&e(0, false), &fp, 89 * day));
        assert!(is_stale(&e(0, false), &fp, 91 * day));
        assert!(!is_stale(&e(0, true), &fp, 13 * day));
        assert!(
            is_stale(&e(0, true), &fp, 15 * day),
            "unsicher läuft früher ab"
        );
    }

    #[test]
    fn aenderung_in_der_datenbank_entwertet_sofort() {
        let old = e(1000, false);
        assert!(!is_stale(&old, &fingerprint("Mixpanel", 6), 1001));
        assert!(
            is_stale(&old, &fingerprint("Mixpanel", 4), 1001),
            "Kategorie geändert"
        );
        assert!(
            is_stale(&old, &fingerprint("Andere Firma", 6), 1001),
            "Firma geändert"
        );
    }

    #[test]
    fn antwort_lesen_und_saeubern() {
        let (de, en, u) = parse_reply(
            "Hier: {\"de\":\" Misst Nutzung.\\n\",\"en\":\"Measures usage.\",\"u\":0} ok",
        )
        .unwrap();
        assert_eq!(
            (de.as_str(), en.as_str(), u),
            ("Misst Nutzung.", "Measures usage.", false)
        );
        let (_, _, u) = parse_reply("{\"de\":\"x\",\"en\":\"\",\"u\":1}").unwrap();
        assert!(u);
        assert!(parse_reply("kein json").is_none());
        assert!(parse_reply("{\"de\":\"\",\"en\":\"\"}").is_none());
        let long = format!("{{\"de\":\"{}\",\"en\":\"\"}}", "a".repeat(900));
        assert_eq!(parse_reply(&long).unwrap().0.chars().count(), 320);
    }

    #[test]
    fn sprache_mit_rueckfall() {
        let mut x = e(0, false);
        assert_eq!(text(&x, false), "Deutsch");
        assert_eq!(text(&x, true), "English");
        x.en.clear();
        assert_eq!(text(&x, true), "Deutsch");
    }
}
