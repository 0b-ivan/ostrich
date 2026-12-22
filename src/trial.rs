//! Sperre auf Probe (24 Stunden): Eine Block-Empfehlung lässt sich zur Probe annehmen. Die Deny-Regel gilt 24 Stunden
//! und wird dann von selbst aufgehoben, wenn niemand sie behalten hat. Bis dahin (und noch 7 Tage danach) steht unter
//! „Meldungen“ die Frage, ob alles noch lief: dauerhaft blocken oder zurücknehmen. So kostet ein Fehlgriff höchstens
//! einen Tag. Ostrich erkennt nicht selbst, ob etwas kaputt ist, DNS sieht nur Anfragen.
use crate::app::App;
use crate::state::{Rule, RuleKind, State, Trial};
use std::sync::Arc;

pub const DURATION: u64 = 24 * 3600;
/// So lange bleibt ein abgelaufener Versuch als Frage stehen.
pub const KEEP_ENDED: u64 = 7 * 86_400;

/// Sperre auf Probe beginnen. `false`, wenn das Profil zu dieser Domain schon eine Regel hat.
pub fn start(st: &mut State, profile: &str, pattern: &str, now: u64) -> bool {
    let p = st.profile_mut(profile);
    if p.rules.iter().any(|r| r.pattern == pattern) {
        return false;
    }
    p.rules.push(Rule {
        kind: RuleKind::Deny,
        pattern: pattern.into(),
    });
    st.trials
        .retain(|t| !(t.profile == profile && t.pattern == pattern));
    st.trials.push(Trial {
        profile: profile.into(),
        pattern: pattern.into(),
        until: now + DURATION,
        ended: 0,
    });
    true
}

/// Dauerhaft blocken: Der Versuch endet, die Regel bleibt (oder kommt wieder, wenn er schon abgelaufen war).
pub fn keep(st: &mut State, profile: &str, pattern: &str) {
    if !st
        .trials
        .iter()
        .any(|t| t.profile == profile && t.pattern == pattern)
    {
        return;
    }
    st.trials
        .retain(|t| !(t.profile == profile && t.pattern == pattern));
    let p = st.profile_mut(profile);
    match p.rules.iter_mut().find(|r| r.pattern == pattern) {
        Some(r) => r.kind = RuleKind::Deny,
        None => p.rules.push(Rule {
            kind: RuleKind::Deny,
            pattern: pattern.into(),
        }),
    }
}

/// Zurücknehmen: Versuch und Deny-Regel weg (eine inzwischen geänderte Regel, etwa Erlauben, bleibt).
pub fn undo(st: &mut State, profile: &str, pattern: &str) {
    st.trials
        .retain(|t| !(t.profile == profile && t.pattern == pattern));
    st.profile_mut(profile)
        .rules
        .retain(|r| !(r.pattern == pattern && r.kind == RuleKind::Deny));
}

/// Nur den Eintrag entfernen (die Frage ausblenden), Regeln bleiben, wie sie sind.
pub fn drop_entry(st: &mut State, profile: &str, pattern: &str) {
    st.trials
        .retain(|t| !(t.profile == profile && t.pattern == pattern));
}

/// Abgelaufene Versuche aufheben, alte Einträge entfernen. `true`, wenn sich Regeln geändert haben.
pub fn tick(st: &mut State, now: u64) -> bool {
    let mut rules_changed = false;
    let due: Vec<(String, String)> = st
        .trials
        .iter()
        .filter(|t| t.ended == 0 && t.until <= now)
        .map(|t| (t.profile.clone(), t.pattern.clone()))
        .collect();
    for (profile, pattern) in due {
        if st.find_profile(&profile).is_some() {
            let p = st.profile_mut(&profile);
            let n = p.rules.len();
            p.rules
                .retain(|r| !(r.pattern == pattern && r.kind == RuleKind::Deny));
            rules_changed |= p.rules.len() != n;
        }
        if let Some(t) = st
            .trials
            .iter_mut()
            .find(|t| t.profile == profile && t.pattern == pattern)
        {
            t.ended = now;
        }
    }
    let known: Vec<String> = st.profiles.iter().map(|p| p.id.clone()).collect();
    st.trials.retain(|t| {
        (t.ended == 0 || now.saturating_sub(t.ended) < KEEP_ENDED) && known.contains(&t.profile)
    });
    rules_changed
}

/// Hintergrundjob: einmal pro Minute prüfen.
pub async fn run(app: Arc<App>) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let now = crate::querylog::now_secs();
        let pending = app.store.snapshot().trials.iter().any(|t| {
            (t.ended == 0 && t.until <= now)
                || (t.ended > 0 && now.saturating_sub(t.ended) >= KEEP_ENDED)
        });
        if !pending {
            continue;
        }
        let mut changed = false;
        if app.store.update(|s| changed = tick(s, now)).is_ok() && changed {
            app.apply_rules();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st() -> State {
        let mut s = State::default();
        s.migrate();
        s
    }

    fn deny(s: &State, p: &str, d: &str) -> bool {
        s.find_profile(p)
            .unwrap()
            .rules
            .iter()
            .any(|r| r.pattern == d && r.kind == RuleKind::Deny)
    }

    #[test]
    fn probesperre_endet_von_selbst() {
        let mut s = st();
        assert!(start(&mut s, "standard", "ads.example", 1000));
        assert!(deny(&s, "standard", "ads.example"));
        assert!(
            !start(&mut s, "standard", "ads.example", 1000),
            "schon eine Regel"
        );
        assert!(!tick(&mut s, 1000 + DURATION - 1));
        assert!(deny(&s, "standard", "ads.example"));
        assert!(tick(&mut s, 1000 + DURATION), "Regel wird aufgehoben");
        assert!(!deny(&s, "standard", "ads.example"));
        assert_eq!(s.trials.len(), 1, "die Frage bleibt stehen");
        assert_eq!(s.trials[0].ended, 1000 + DURATION);
        // nach 7 Tagen verschwindet auch die Frage
        tick(&mut s, 1000 + DURATION + KEEP_ENDED);
        assert!(s.trials.is_empty());
    }

    #[test]
    fn behalten_und_zuruecknehmen() {
        let mut s = st();
        start(&mut s, "standard", "a.example", 0);
        keep(&mut s, "standard", "a.example");
        assert!(deny(&s, "standard", "a.example") && s.trials.is_empty());
        tick(&mut s, DURATION * 5);
        assert!(deny(&s, "standard", "a.example"), "behalten bleibt");

        start(&mut s, "standard", "b.example", 0);
        undo(&mut s, "standard", "b.example");
        assert!(!deny(&s, "standard", "b.example") && s.trials.is_empty());

        // abgelaufen, dann doch dauerhaft
        start(&mut s, "standard", "c.example", 0);
        tick(&mut s, DURATION);
        assert!(!deny(&s, "standard", "c.example"));
        keep(&mut s, "standard", "c.example");
        assert!(deny(&s, "standard", "c.example") && s.trials.is_empty());
    }

    #[test]
    fn geaenderte_regel_bleibt_unberuehrt() {
        let mut s = st();
        start(&mut s, "standard", "d.example", 0);
        // Nutzer macht daraus ausdrücklich Erlauben
        s.profile_mut("standard").rules[0].kind = RuleKind::Allow;
        assert!(!tick(&mut s, DURATION), "nichts aufzuheben");
        assert!(
            s.find_profile("standard")
                .unwrap()
                .rules
                .iter()
                .any(|r| r.kind == RuleKind::Allow)
        );
        undo(&mut s, "standard", "d.example");
        assert!(
            s.find_profile("standard")
                .unwrap()
                .rules
                .iter()
                .any(|r| r.kind == RuleKind::Allow),
            "Erlauben bleibt"
        );
    }
}
