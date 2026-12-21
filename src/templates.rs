//! Vorlagen für neue Profile. Sie benutzen nur vorhandene Bausteine (Kategorien, Dienste, Sichere Suche, Zeitpläne).
use crate::i18n::txk;
use crate::safesearch::SafeSearch;
use crate::state::{Profile, Schedule, State, Timing};

pub struct Template {
    pub id: &'static str,
    pub name: &'static str,
    pub desc: &'static str,
    /// Braucht einen globalen Zeitplan (nur der Admin darf ihn anlegen).
    pub needs_schedule: bool,
}

pub const TEMPLATES: [Template; 5] = [
    Template {
        id: "werbung",
        name: txk("Nur Werbung"),
        desc: txk("Blockt nur Werbung und Tracker. Sonst bleibt alles offen."),
        needs_schedule: false,
    },
    Template {
        id: "standard",
        name: txk("Standard"),
        desc: txk("Werbung, Tracker und Schadsoftware. Mit Schutz vor DNS-Rebinding."),
        needs_schedule: false,
    },
    Template {
        id: "streng",
        name: txk("Streng (Sicherheit)"),
        desc: txk(
            "Alle Sicherheitsoptionen: Schadsoftware, neue Domains, DynDNS, Schadsoftware-Hoster, Missbrauchs-Endungen, Mining, Tunnel- und IPFS-Dienste.",
        ),
        needs_schedule: false,
    },
    Template {
        id: "kind",
        name: txk("Kind"),
        desc: txk(
            "Werbung, Schadsoftware, Erwachsenes und Glücksspiel gesperrt. Sichere Suche an, YouTube streng, Tunnel-Dienste gesperrt. Nur der Admin ändert das Profil.",
        ),
        needs_schedule: false,
    },
    Template {
        id: "fokus",
        name: txk("Fokus (Arbeit)"),
        desc: txk(
            "Werbung und Schadsoftware. Soziale Netze, Streaming und Spiele sind Mo bis Fr von 8 bis 17 Uhr gesperrt.",
        ),
        needs_schedule: true,
    },
];

pub fn find(id: &str) -> Option<&'static Template> {
    TEMPLATES.iter().find(|t| t.id == id)
}

const FOKUS_DIENSTE: [&str; 10] = [
    "tiktok",
    "instagram",
    "facebook",
    "snapchat",
    "x",
    "reddit",
    "twitch",
    "discord",
    "roblox",
    "netflix",
];

fn ids(v: &[&str]) -> Vec<String> {
    v.iter().map(std::string::ToString::to_string).collect()
}

/// Das Profil aus der Vorlage (ohne Kennung, Name und Besitzer). Legt bei Bedarf den Zeitplan „Arbeitszeit“ an.
/// `None` bei unbekannter Vorlage.
pub fn build(st: &mut State, id: &str) -> Option<Profile> {
    let mut p = Profile::default();
    match id {
        "werbung" => p.categories = ids(&["werbung"]),
        "standard" => {
            p.categories = ids(&["werbung", "malware"]);
            p.rebinding = Some(true);
        }
        "streng" => {
            p.categories = ids(&[
                "werbung", "malware", "nrd7", "dyndns", "hoster", "tlds", "crypto",
            ]);
            p.services = ids(&["tunnel", "ipfs"]);
            p.rebinding = Some(true);
        }
        "kind" => {
            p.categories = ids(&["werbung", "malware", "adult", "gluecksspiel"]);
            p.services = ids(&["tunnel"]);
            p.safesearch = SafeSearch {
                google: true,
                bing: true,
                duckduckgo: true,
                youtube: 2,
            };
            p.rebinding = Some(true);
            p.kid = true;
        }
        "fokus" => {
            p.categories = ids(&["werbung", "malware"]);
            p.services = ids(&FOKUS_DIENSTE);
            let sid = match st.schedules.iter().find(|s| s.name == "Arbeitszeit") {
                Some(s) => s.id.clone(),
                None => {
                    let sid = crate::auth::random_hex(3);
                    st.schedules.push(Schedule {
                        id: sid.clone(),
                        name: "Arbeitszeit".into(),
                        days: 0b0011111,
                        from: 8 * 60,
                        to: 17 * 60,
                    });
                    sid
                }
            };
            p.timings = FOKUS_DIENSTE
                .iter()
                .map(|d| Timing {
                    id: d.to_string(),
                    schedule: sid.clone(),
                    invert: false,
                })
                .collect();
        }
        _ => return None,
    }
    Some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alle_bausteine_gibt_es() {
        for t in &TEMPLATES {
            let mut st = State::default();
            let p = build(&mut st, t.id).expect(t.id);
            for c in &p.categories {
                assert!(crate::catalog::find(c).is_some(), "{}: Kategorie {c}", t.id);
            }
            for s in &p.services {
                assert!(crate::catalog::service(s).is_some(), "{}: Dienst {s}", t.id);
            }
            for tm in &p.timings {
                assert!(st.schedules.iter().any(|s| s.id == tm.schedule));
            }
            assert_eq!(t.needs_schedule, !p.timings.is_empty(), "{}", t.id);
        }
        assert!(build(&mut State::default(), "gibt-es-nicht").is_none());
    }

    #[test]
    fn zeitplan_wird_nur_einmal_angelegt() {
        let mut st = State::default();
        build(&mut st, "fokus");
        build(&mut st, "fokus");
        assert_eq!(st.schedules.len(), 1);
    }
}
