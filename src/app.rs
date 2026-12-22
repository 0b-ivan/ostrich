//! Gemeinsamer Laufzeitzustand: verbindet Store, Filter, Log und Listen-Updates.
use crate::auth::Sessions;
use crate::config::Config;
use crate::filter::{DomainSet, Filter, Kind, Timed, Window};
use crate::geo::GeoHandle;
use crate::live::Live;
use crate::profiles::{Compiled, Profiles};
use crate::querylog::QueryLog;
use crate::state::{ListSrc, Profile, RuleKind, State, Store, normalize_pattern};
use crate::stats::Stats;
use crate::upstream::HttpsClient;
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
pub struct ListStatus {
    pub name: String,
    pub entries: usize,
    pub error: Option<String>,
}

pub struct App {
    pub cfg: Config,
    pub store: Store,
    /// Übersetzte Profile (Filter, Sichere Suche, Antwortprüfung); der Resolver liest dieselbe Zelle.
    pub profiles: Arc<ArcSwap<Profiles>>,
    pub log: Arc<QueryLog>,
    pub live: Arc<Live>,
    pub stats: Arc<Stats>,
    pub geo: Arc<GeoHandle>,
    /// Dienste-Datenbank (Dienst, Firma, Zweck) und KI-Einordnung, nur für die Anzeige.
    pub svc: Arc<crate::services::Services>,
    pub client: HttpsClient,
    /// Derselbe Upstream wie im Resolver (Klon mit gemeinsamer Liste).
    pub upstream: crate::upstream::Upstream,
    /// Derselbe Cache wie im Resolver (für die Server-Infos auf der Karte).
    pub cache: Arc<crate::cache::Cache>,
    pub sessions: Sessions,
    pub list_status: Mutex<Vec<ListStatus>>,
    /// Geladene Domainmengen je Quell-URL. Jede Quelle liegt nur einmal im Speicher, egal wie viele Profile sie nutzen.
    pub sets: Mutex<SetCache>,
    /// Access-JWKS-Cache: (Zeitpunkt, JSON)
    /// Beobachter: neue Version, Vergleich mit dem lokalen Resolver.
    pub watch: crate::watch::Watch,
    /// Benachrichtigungen: Verlauf der Zustellungen.
    pub notify: crate::notify::Notifier,
    pub oidc: crate::oidc::Oidc,
}

pub type SetCache = HashMap<String, Arc<DomainSet>>;

/// Zeitfenster zu einer Kennung (Kategorie oder Dienst) im Profil, falls ein Zeitplan gesetzt ist.
/// Ein Zeitplan, den es nicht mehr gibt, sperrt vorsichtshalber immer.
pub fn window_for(st: &State, p: &Profile, id: &str) -> (Option<Window>, bool) {
    let Some(t) = p.timings.iter().find(|t| t.id == id) else {
        return (None, false);
    };
    let w = st
        .schedules
        .iter()
        .find(|s| s.id == t.schedule)
        .map(|s| Window {
            days: s.days,
            from: s.from,
            to: s.to,
        });
    (w, t.invert)
}

/// Filter eines Profils aus Regeln und den bereits geladenen Mengen (billig, ohne Download).
pub fn build_filter(st: &State, p: &Profile, sets: &SetCache) -> Filter {
    let mut f = Filter::default();
    for r in &p.rules {
        if let Some(pat) = normalize_pattern(&r.pattern) {
            match r.kind {
                RuleKind::Allow => f.allow.insert(&pat),
                RuleKind::Deny => f.deny.insert(&pat),
            }
        }
    }
    f.allow.finish();
    f.deny.finish();
    for l in p.lists.iter().filter(|l| l.enabled) {
        if let Some(set) = sets.get(&l.url) {
            f.add_shared(set.clone(), &l.name);
        }
    }
    if let Some(g) = st.geo_blocks.iter().find(|g| g.profile == p.id) {
        // Endungen sind ein Namenstreffer wie jede Liste: Allow-Regeln gewinnen, das Log nennt „Land: .ru“.
        for t in &g.tlds {
            let mut set = DomainSet::new();
            set.insert(t);
            set.finish();
            f.timed.push(Timed {
                label: format!("Land: .{t}").into(),
                set: Arc::new(set),
                kind: Kind::Sonstige,
                window: None,
                invert: false,
            });
        }
    }
    for id in &p.services {
        if let Some(sv) = crate::catalog::service(id) {
            let (window, invert) = window_for(st, p, id);
            f.timed.push(Timed {
                label: format!("Dienst: {}", sv.name).into(),
                set: Arc::new(crate::catalog::service_set(sv)),
                kind: Kind::Sonstige,
                window,
                invert,
            });
        }
    }
    for c in crate::catalog::CATEGORIES
        .iter()
        .filter(|c| p.categories.iter().any(|e| e == c.id))
    {
        if let Some(set) = sets.get(c.url) {
            let (window, invert) = window_for(st, p, c.id);
            f.timed.push(Timed {
                label: format!("Kategorie: {}", c.name).into(),
                set: set.clone(),
                kind: if c.id == "werbung" {
                    Kind::Werbung
                } else {
                    Kind::Sonstige
                },
                window,
                invert,
            });
        }
        if let Some(a) = c.allow_url.and_then(|u| sets.get(u)) {
            f.allow_lists.push(a.clone());
        }
    }
    f
}

/// Alle Profile übersetzen. Der Rebinding-Schutz kommt aus dem Profil, sonst aus der Config.
pub fn compile_profiles(
    st: &State,
    sets: &SetCache,
    rebinding_default: bool,
    zones: &[String],
) -> Profiles {
    let mut by_id = HashMap::new();
    for p in &st.profiles {
        let policy = crate::inspect::Policy {
            rebinding: p.rebinding.unwrap_or(rebinding_default),
            cname: p.cname_guard.unwrap_or(true),
            idn: p.idn_guard.unwrap_or(true),
            zones: zones.to_vec(),
        };
        let mut c = Compiled::new(build_filter(st, p, sets), p.safesearch, policy);
        c.id = p.id.clone();
        c.geo = st
            .geo_blocks
            .iter()
            .find(|g| g.profile == p.id)
            .map(|g| {
                g.countries
                    .iter()
                    .filter_map(|c| <[u8; 2]>::try_from(c.as_bytes()).ok())
                    .collect()
            })
            .unwrap_or_default();
        c.upstream = p.upstream.as_deref().and_then(crate::views::preset_choice);
        c.fallback = p
            .upstream_fallback
            .as_deref()
            .and_then(crate::views::preset_choice)
            .map(|(_, u)| u);
        by_id.insert(p.id.clone(), Arc::new(c));
    }
    let default = by_id
        .get(crate::state::STANDARD)
        .cloned()
        .unwrap_or_else(|| {
            Arc::new(Compiled::new(
                Filter::default(),
                Default::default(),
                Default::default(),
            ))
        });
    let devices = st
        .devices
        .iter()
        .filter(|d| by_id.contains_key(&d.profile))
        .map(|d| (d.name.clone(), d.profile.clone()))
        .collect();
    Profiles::new(by_id, devices, default)
}

impl App {
    fn compile(&self, sets: &SetCache) -> Profiles {
        let zones = self.cfg.local_zones.clone();
        compile_profiles(
            &self.store.snapshot(),
            sets,
            self.cfg.rebinding_protection,
            &zones,
        )
    }

    /// Regeln, Schalter oder Gerätezuordnung haben sich geändert: Profile neu übersetzen (ohne Download).
    pub fn apply_rules(&self) {
        let sets = self.sets.lock().unwrap().clone();
        self.profiles.store(Arc::new(self.compile(&sets)));
    }

    /// Listen neu laden (Download), dann Profile atomar tauschen. Jede Quelle wird einmal geladen,
    /// auch wenn mehrere Profile sie nutzen.
    pub async fn reload_lists(&self) {
        let st = self.store.snapshot();
        // Adressen, die nur Mitglieder eingetragen haben (frei wählbar, also nicht vertrauenswürdig). Alles, was
        // auch der Admin oder die Kategorien-Datenbank nennt, gilt als vertrauenswürdig.
        let mut trusted: std::collections::HashSet<String> = Default::default();
        for p in &st.profiles {
            if p.owner.is_none() {
                trusted.extend(p.lists.iter().map(|l| l.url.clone()));
            }
            trusted.extend(
                crate::catalog::as_lists(&p.categories)
                    .into_iter()
                    .map(|l| l.url),
            );
        }
        let public = crate::upstream::public_client();
        let mut wanted: Vec<ListSrc> = Vec::new();
        let mut add = |l: ListSrc| {
            if !wanted.iter().any(|w| w.url == l.url) {
                wanted.push(l);
            }
        };
        for p in &st.profiles {
            for l in p.lists.iter().filter(|l| l.enabled) {
                add(l.clone());
            }
            for l in crate::catalog::as_lists(&p.categories) {
                add(l);
            }
            for c in crate::catalog::CATEGORIES
                .iter()
                .filter(|c| p.categories.iter().any(|e| e == c.id))
            {
                if let Some(u) = c.allow_url {
                    add(ListSrc {
                        name: format!("Ausnahmen: {}", c.name),
                        url: u.to_string(),
                        enabled: true,
                    });
                }
            }
        }
        let mut sets = SetCache::new();
        let mut report = Vec::new();
        for l in wanted {
            let (set, r) = crate::lists::load_set(
                &self.cfg.data_dir,
                &self.client,
                (!trusted.contains(&l.url)
                    && st
                        .profiles
                        .iter()
                        .any(|p| p.owner.is_some() && p.lists.iter().any(|x| x.url == l.url)))
                .then_some(&public),
                std::slice::from_ref(&l),
            )
            .await;
            // Ausnahmelisten tauchen nicht als eigene Zeile in der Listenübersicht auf (wie bisher).
            if !l.name.starts_with("Ausnahmen: ") {
                report.extend(r);
            }
            sets.insert(l.url.clone(), Arc::new(set));
        }
        *self.sets.lock().unwrap() = sets.clone();
        *self.list_status.lock().unwrap() = report
            .into_iter()
            .map(|(name, entries, error)| ListStatus {
                name,
                entries,
                error,
            })
            .collect();
        // Regeln erneut lesen, falls sich während des Downloads etwas geändert hat.
        self.profiles.store(Arc::new(self.compile(&sets)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::Verdict;
    use crate::state::{Rule, Schedule, Timing};

    #[test]
    fn endungssperre_mit_allow_vorrang() {
        let mut st = State::default();
        st.profile_mut("standard").rules.push(Rule {
            kind: RuleKind::Allow,
            pattern: "gut.ru".into(),
        });
        st.geo_blocks.push(crate::state::GeoBlock {
            profile: "standard".into(),
            tlds: vec!["ru".into()],
            countries: vec!["RU".into()],
        });
        let p = st.profile("standard").clone();
        let f = build_filter(&st, &p, &SetCache::new());
        assert_eq!(f.check("shop.ru"), Verdict::Listed);
        assert_eq!(f.block_label("shop.ru").as_deref(), Some("Land: .ru"));
        assert_eq!(f.check("gut.ru"), Verdict::Allowed);
        assert_eq!(f.check("shop.ruhr.de"), Verdict::Pass);
        assert_eq!(f.check("example.com"), Verdict::Pass);
        let c = compile_profiles(&st, &SetCache::new(), true, &[]);
        assert_eq!(c.get("standard").geo, vec![*b"RU"]);
    }

    #[test]
    fn kategorie_ueber_den_wochenwechsel() {
        let mut set = DomainSet::new();
        set.insert("ads.test");
        set.finish();
        let url = crate::catalog::find("werbung").unwrap().url;
        let sets = SetCache::from([(url.to_string(), Arc::new(set))]);
        let mut st = State {
            schedules: vec![Schedule {
                id: "nacht".into(),
                name: "Sonntagnacht".into(),
                days: 1 << 6,
                from: 22 * 60,
                to: 6 * 60,
            }],
            ..State::default()
        };
        let p = st.std_mut();
        p.categories = vec!["werbung".into()];
        p.timings = vec![Timing {
            id: "werbung".into(),
            schedule: "nacht".into(),
            invert: true,
        }];
        p.rules = vec![
            Rule {
                kind: RuleKind::Deny,
                pattern: "ok.ads.test".into(),
            },
            Rule {
                kind: RuleKind::Allow,
                pattern: "ok.ads.test".into(),
            },
        ];
        let build = |st: &State| build_filter(st, st.std(), &sets);
        let f = build(&st);
        let montag = 4 * 86400;
        assert_eq!(f.check_at("X.Ads.Test.", montag - 7201), Verdict::Listed);
        assert_eq!(f.check_at("x.ads.test", montag - 7200), Verdict::Pass);
        assert_eq!(
            f.check_at("x.ads.test", montag + 6 * 3600 - 1),
            Verdict::Pass
        );
        assert_eq!(f.check_at("x.ads.test", montag + 6 * 3600), Verdict::Listed);
        assert_eq!(
            f.check_at("OK.Ads.Test.", montag + 6 * 3600),
            Verdict::Allowed
        );

        st.schedules.clear();
        assert_eq!(build(&st).check_at("x.ads.test", montag), Verdict::Listed);
        st.std_mut().categories.clear();
        assert_eq!(build(&st).check_at("x.ads.test", montag), Verdict::Pass);
    }

    #[test]
    fn profile_gelten_je_geraet_und_teilen_die_listen() {
        use crate::state::{DeviceKey, Profile};
        let mut set = DomainSet::new();
        set.insert("ads.test");
        set.finish();
        let set = Arc::new(set);
        let url = crate::catalog::find("werbung").unwrap().url;
        let sets = SetCache::from([(url.to_string(), set.clone())]);
        let deny = |d: &str| Rule {
            kind: RuleKind::Deny,
            pattern: d.into(),
        };
        let mut st = State::default();
        st.std_mut().rules = vec![deny("a.test")];
        st.std_mut().categories = vec!["werbung".into()];
        st.profiles.push(Profile {
            id: "kind".into(),
            name: "Kinder".into(),
            rules: vec![deny("b.test")],
            categories: vec!["werbung".into()],
            ..Default::default()
        });
        let dev = |n: &str, p: &str| DeviceKey {
            label: String::new(),
            name: n.into(),
            hash: n.into(),
            created: 0,
            profile: p.into(),
        };
        st.devices = vec![
            dev("tablet", "kind"),
            dev("handy", "standard"),
            dev("alt", "weg"),
        ];
        let ps = crate::app::compile_profiles(&st, &sets, true, &[]);
        let v = |d: Option<&str>, n: &str| ps.for_device(d).filter.check_at(n, 0);
        assert_eq!(v(Some("tablet"), "b.test"), Verdict::Denied);
        assert_eq!(v(Some("tablet"), "a.test"), Verdict::Pass);
        assert_eq!(v(Some("handy"), "a.test"), Verdict::Denied);
        assert_eq!(v(Some("handy"), "b.test"), Verdict::Pass);
        // Unbekanntes Gerät, Gerät mit gelöschtem Profil und Anfragen ohne Gerät: Standard.
        for d in [Some("unbekannt"), Some("alt"), None] {
            assert_eq!(v(d, "a.test"), Verdict::Denied);
            assert_eq!(v(d, "b.test"), Verdict::Pass);
        }
        // Altschlüssel: Der Name aus der Adresse ist nur ein Etikett und wählt nie das Profil des Geräts.
        let lg = crate::live::legacy_label(Some("tablet".into()));
        assert_eq!(v(lg.as_deref(), "a.test"), Verdict::Denied);
        assert_eq!(v(lg.as_deref(), "b.test"), Verdict::Pass);
        // Beide Profile blocken die Kategorie, aber die Menge liegt nur einmal im Speicher.
        assert_eq!(v(Some("tablet"), "x.ads.test"), Verdict::Listed);
        assert_eq!(v(Some("handy"), "x.ads.test"), Verdict::Listed);
        assert!(Arc::strong_count(&set) >= 4);
    }
}
