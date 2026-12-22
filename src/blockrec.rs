//! Block-Empfehlungen: Domains, die ein Gerät oft aufruft, die durchgelassen wurden und laut Dienste-Datenbank
//! (AdGuard companiesdb) zu Werbung, Webanalyse, Telemetrie oder App-Analyse gehören.
//!
//! Jeder bekommt nur Vorschläge für seine eigenen Profile (Auswahl über das Profil des Geräts, wie bei
//! `livestats::Scope`). Der Nutzer entscheidet: „Blocken“ legt eine Deny-Regel im Profil an, „Behalten“ merkt
//! sich die Ablehnung, damit die Domain nicht wieder vorgeschlagen wird. Es ändert sich nie etwas von selbst.
use crate::app::App;
use crate::querylog::Event;
use crate::services::Services;
use crate::state::State;
use std::collections::HashMap;

/// So oft muss ein Gerät eine Domain im Log aufgerufen haben, bevor sie vorgeschlagen wird.
pub const MIN_HITS: u32 = 3;
/// Höchstzahl Vorschläge je Profil in der Meldung.
pub const MAX_PER_PROFILE: usize = 8;
/// So viele abgelehnte Vorschläge merkt sich der Zustand höchstens (die ältesten fallen heraus).
pub const MAX_KEPT: usize = 500;
const PREFIX: &str = "blk:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rec {
    pub profile: String,
    /// Domain, die als Regel eingetragen würde (gilt samt Subdomains).
    pub domain: String,
    pub company: String,
    pub purpose: String,
    /// Kategorie der companiesdb (für den Hinweis, was beim Blocken passiert).
    pub category: u8,
    pub hits: u32,
    /// Anzeigenamen der Geräte, die sie aufgerufen haben.
    pub devices: Vec<String>,
}

/// Kennung einer abgelehnten Empfehlung im Zustand (`State.dismissed`).
pub fn kept_id(profile: &str, domain: &str) -> String {
    format!("{PREFIX}{profile}:{domain}")
}

/// Merkt eine Ablehnung; die ältesten Ablehnungen fallen heraus, andere Meldungen bleiben unberührt.
pub fn remember_kept(dismissed: &mut Vec<String>, id: String) {
    if dismissed.contains(&id) {
        return;
    }
    dismissed.push(id);
    let n = dismissed.iter().filter(|d| d.starts_with(PREFIX)).count();
    let mut drop = n.saturating_sub(MAX_KEPT);
    dismissed.retain(|d| {
        if drop > 0 && d.starts_with(PREFIX) {
            drop -= 1;
            false
        } else {
            true
        }
    });
}

/// Sagt eine Regel schon etwas zu dieser Domain (gleiche Domain, Eltern- oder Unterdomain)?
fn covered(rules: &[crate::state::Rule], domain: &str) -> bool {
    rules.iter().any(|r| {
        r.pattern == domain
            || domain.ends_with(&format!(".{}", r.pattern))
            || r.pattern.ends_with(&format!(".{domain}"))
    })
}

/// Vorschläge aus den Log-Einträgen für Profile, die einem der `owners` gehören (`None` = Admin).
/// `events` dürfen alle sein: Es zählen nur durchgelassene Anfragen von Geräten, deren Profil in der Auswahl liegt.
///
/// `handled(profil, name)`: Hat das Profil heute schon eine Entscheidung zu diesem Namen (Liste, Kategorie, Dienst,
/// Sicherheit, Allow- oder Deny-Regel)? Dann kommt kein Vorschlag, auch wenn die Anfrage früher durchging.
pub fn scan(
    st: &State,
    events: &[Event],
    svc: &Services,
    owners: &[Option<&str>],
    handled: &dyn Fn(&str, &str) -> bool,
) -> Vec<Rec> {
    let mut acc: HashMap<(String, String), Rec> = HashMap::new();
    let mut cache: HashMap<String, Option<crate::services::BlockHit>> = HashMap::new();
    for e in events {
        if e.blocked || e.reason == "regel-allow" {
            continue;
        }
        let Some(dev) = e.device.as_deref() else {
            continue;
        };
        let Some(d) = st.devices.iter().find(|d| d.name == dev) else {
            continue;
        };
        let Some(p) = st.find_profile(&d.profile) else {
            continue;
        };
        // Ein gesperrtes Kinderprofil ändert nur der Admin, also schlägt es auch nur ihm etwas vor.
        if !owners.contains(&p.owner.as_deref()) || (p.kid && p.owner.is_some()) {
            continue;
        }
        let found = cache
            .entry(e.qname.clone())
            .or_insert_with(|| svc.block_candidate(&e.qname))
            .clone();
        let Some(crate::services::BlockHit {
            domain,
            company,
            purpose,
            category,
        }) = found
        else {
            continue;
        };
        if covered(&p.rules, &domain)
            || st.dismissed.contains(&kept_id(&p.id, &domain))
            || st
                .trials
                .iter()
                .any(|t| t.profile == p.id && t.pattern == domain)
            || handled(&p.id, &e.qname)
            || handled(&p.id, &domain)
        {
            continue;
        }
        let r = acc
            .entry((p.id.clone(), domain.clone()))
            .or_insert_with(|| Rec {
                profile: p.id.clone(),
                domain,
                company,
                purpose,
                category,
                hits: 0,
                devices: vec![],
            });
        r.hits += 1;
        let label = st.device_label(dev);
        if !r.devices.contains(&label) {
            r.devices.push(label);
        }
    }
    let mut v: Vec<Rec> = acc.into_values().filter(|r| r.hits >= MIN_HITS).collect();
    v.sort_by(|a, b| {
        b.hits
            .cmp(&a.hits)
            .then_with(|| a.profile.cmp(&b.profile))
            .then_with(|| a.domain.cmp(&b.domain))
    });
    for r in &mut v {
        r.devices.sort();
    }
    v
}

/// Vorschläge für den Anfragenden: ein Nutzer für seine Profile, der Admin für seine eigenen (und die seines
/// SSO-Kontos). Fremde Profile kommen nie vor.
pub fn owners_for(member: Option<&str>) -> Vec<Option<String>> {
    match member {
        Some(u) => vec![Some(u.to_string())],
        None => std::iter::once(None)
            .chain(crate::admin::me().map(Some))
            .collect(),
    }
}

pub fn for_requester(app: &App, member: Option<&str>) -> Vec<Rec> {
    let st = app.store.snapshot();
    let owned = owners_for(member);
    let owners: Vec<Option<&str>> = owned.iter().map(Option::as_deref).collect();
    let events = app.log.recent(usize::MAX);
    let profiles = app.profiles.load();
    scan(&st, &events, &app.svc, &owners, &|pid, name| {
        profiles.get(pid).filter.handles(name)
    })
}

/// Eine Liste (Kategorie), die ein Profil noch nicht nutzt und die viele der empfohlenen Domains schon abdecken würde.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRec {
    pub category: &'static str,
    pub name: &'static str,
    pub covered: usize,
    pub total: usize,
}

/// Mindestzahl abgedeckter Domains, damit eine Liste statt Einzeldomains vorgeschlagen wird.
pub const LIST_MIN: usize = 3;

/// Beste Kategorie, die das Profil nicht eingeschaltet hat und deren Menge schon geladen ist (weil ein anderes Profil
/// sie nutzt), gemessen an den empfohlenen Domains des Profils: mindestens [`LIST_MIN`] und mindestens die Hälfte.
/// Nicht geladene Listen lassen sich nicht messen, Ostrich lädt für eine Empfehlung nichts herunter.
pub fn best_list(
    profile: &crate::state::Profile,
    recs: &[&Rec],
    sets: &HashMap<String, std::sync::Arc<crate::filter::DomainSet>>,
) -> Option<ListRec> {
    let total = recs.len();
    crate::catalog::CATEGORIES
        .iter()
        .filter(|c| !profile.categories.iter().any(|e| e == c.id))
        .filter_map(|c| {
            let set = sets.get(c.url)?;
            let covered = recs.iter().filter(|r| set.matches(&r.domain)).count();
            (covered >= LIST_MIN && covered * 2 >= total).then_some(ListRec {
                category: c.id,
                name: c.name,
                covered,
                total,
            })
        })
        .max_by_key(|l| l.covered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::querylog::Detail;
    use crate::state::{DeviceKey, Profile, Rule, RuleKind};

    fn ev(dev: &str, name: &str, blocked: bool) -> Event {
        Event {
            ts: 1,
            device: Some(dev.into()),
            qname: name.into(),
            qtype: "A".into(),
            blocked,
            reason: "",
            detail: Detail::default(),
        }
    }

    fn state() -> State {
        let mut st = State {
            profiles: vec![
                Profile {
                    id: "standard".into(),
                    name: "Standard".into(),
                    ..Default::default()
                },
                Profile {
                    id: "anna".into(),
                    name: "Anna".into(),
                    owner: Some("anna".into()),
                    ..Default::default()
                },
                Profile {
                    id: "kind".into(),
                    name: "Kind".into(),
                    owner: Some("anna".into()),
                    kid: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let dev = |n: &str, p: &str| DeviceKey {
            name: n.into(),
            hash: String::new(),
            created: 0,
            profile: p.into(),
            label: String::new(),
        };
        st.devices = vec![
            dev("admin1", "standard"),
            dev("a1", "anna"),
            dev("k1", "kind"),
        ];
        st
    }

    fn svc() -> std::sync::Arc<Services> {
        let dir = std::env::temp_dir().join(format!("ostrich-blockrec-{}", std::process::id()));
        let s = Services::new(&dir);
        s.install_for_test(
            r#"{"categories":{},"trackers":{
              "mixpanel":{"name":"mixpanel","categoryId":6,"companyId":"mixpanel"},
              "cdn":{"name":"cdn","categoryId":9,"companyId":"cdn"}},
              "trackerDomains":{"mixpanel.com":"mixpanel","cdn.example":"cdn"}}"#,
            r#"{"companies":{"mixpanel":{"name":"Mixpanel"},"cdn":{"name":"CDN Co"}}}"#,
        );
        s
    }

    fn many(dev: &str, name: &str, n: usize) -> Vec<Event> {
        (0..n).map(|_| ev(dev, name, false)).collect()
    }

    #[test]
    fn nur_eigene_profile_und_nur_tracker() {
        let st = state();
        let s = svc();
        let mut evs = many("a1", "api.mixpanel.com", 3);
        evs.extend(many("admin1", "api.mixpanel.com", 5));
        evs.extend(many("a1", "x.cdn.example", 9));
        let r = scan(&st, &evs, &s, &[Some("anna")], &|_, _| false);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0].profile, "anna");
        assert_eq!(r[0].domain, "mixpanel.com");
        assert_eq!(r[0].hits, 3);
        assert_eq!(r[0].company, "Mixpanel");
        let admin = scan(&st, &evs, &s, &[None], &|_, _| false);
        assert_eq!(admin.len(), 1);
        assert_eq!(admin[0].profile, "standard");
        assert_eq!(admin[0].hits, 5);
    }

    #[test]
    fn schwelle_geblockt_regel_und_kinderprofil() {
        let mut st = state();
        let s = svc();
        // zu selten
        assert!(
            scan(
                &st,
                &many("a1", "mixpanel.com", 2),
                &s,
                &[Some("anna")],
                &|_, _| false
            )
            .is_empty()
        );
        // schon geblockt
        let blocked: Vec<Event> = (0..5).map(|_| ev("a1", "mixpanel.com", true)).collect();
        assert!(scan(&st, &blocked, &s, &[Some("anna")], &|_, _| false).is_empty());
        // Kinderprofil: nicht für Anna
        assert!(
            scan(
                &st,
                &many("k1", "mixpanel.com", 5),
                &s,
                &[Some("anna")],
                &|_, _| false
            )
            .is_empty()
        );
        // Regel vorhanden (auch Allow = bewusst erlaubt)
        st.profile_mut("anna").rules.push(Rule {
            kind: RuleKind::Allow,
            pattern: "mixpanel.com".into(),
        });
        assert!(
            scan(
                &st,
                &many("a1", "mixpanel.com", 5),
                &s,
                &[Some("anna")],
                &|_, _| false
            )
            .is_empty()
        );
    }

    #[test]
    fn was_das_profil_heute_schon_regelt_wird_nicht_vorgeschlagen() {
        let st = state();
        let s = svc();
        let evs = many("a1", "api.mixpanel.com", 5);
        let only = |p: &'static str, d: &'static str| move |pid: &str, n: &str| pid == p && n == d;
        // Liste oder Kategorie blockt den Namen inzwischen (Anfragen im Log gingen früher durch)
        assert!(
            scan(
                &st,
                &evs,
                &s,
                &[Some("anna")],
                &only("anna", "api.mixpanel.com")
            )
            .is_empty()
        );
        assert!(
            scan(
                &st,
                &evs,
                &s,
                &[Some("anna")],
                &only("anna", "mixpanel.com")
            )
            .is_empty()
        );
        // Entscheidung in einem anderen Profil zählt nicht
        assert_eq!(
            scan(
                &st,
                &evs,
                &s,
                &[Some("anna")],
                &only("standard", "api.mixpanel.com")
            )
            .len(),
            1
        );
    }

    #[test]
    fn liste_statt_einzeldomains() {
        let rec = |d: &str| Rec {
            profile: "anna".into(),
            domain: d.into(),
            company: String::new(),
            purpose: String::new(),
            category: 4,
            hits: 5,
            devices: vec![],
        };
        let recs = [
            rec("a.example"),
            rec("b.example"),
            rec("c.example"),
            rec("d.example"),
        ];
        let refs: Vec<&Rec> = recs.iter().collect();
        let mut set = crate::filter::DomainSet::new();
        for d in ["a.example", "b.example", "c.example"] {
            set.insert(d);
        }
        set.finish();
        let url = crate::catalog::find("werbung").unwrap().url.to_string();
        let sets = HashMap::from([(url, std::sync::Arc::new(set))]);
        let mut p = crate::state::Profile::default();
        let l = best_list(&p, &refs, &sets).unwrap();
        assert_eq!((l.category, l.covered, l.total), ("werbung", 3, 4));
        // schon eingeschaltet: kein Vorschlag
        p.categories = vec!["werbung".into()];
        assert!(best_list(&p, &refs, &sets).is_none());
        // zu wenig abgedeckt
        p.categories.clear();
        assert!(
            best_list(&p, &refs[..2], &sets).is_none()
                || best_list(&p, &refs[..2], &sets).unwrap().covered >= LIST_MIN
        );
        // nicht geladen: nicht messbar
        assert!(best_list(&p, &refs, &HashMap::new()).is_none());
    }

    #[test]
    fn abgelehnte_bleiben_weg_und_der_vorrat_ist_begrenzt() {
        let mut st = state();
        let s = svc();
        st.dismissed.push(kept_id("anna", "mixpanel.com"));
        assert!(
            scan(
                &st,
                &many("a1", "mixpanel.com", 5),
                &s,
                &[Some("anna")],
                &|_, _| false
            )
            .is_empty()
        );
        let mut d = vec!["update-1.0.0".to_string()];
        for i in 0..(MAX_KEPT + 20) {
            remember_kept(&mut d, kept_id("p", &format!("d{i}.example")));
        }
        assert_eq!(d.iter().filter(|x| x.starts_with("blk:")).count(), MAX_KEPT);
        assert!(d.contains(&"update-1.0.0".to_string()));
        assert!(!d.contains(&kept_id("p", "d0.example")));
        assert!(d.contains(&kept_id("p", &format!("d{}.example", MAX_KEPT + 19))));
    }
}
