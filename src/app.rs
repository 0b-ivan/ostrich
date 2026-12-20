//! Gemeinsamer Laufzeitzustand: verbindet Store, Filter, Log und Listen-Updates.
use crate::auth::Sessions;
use crate::config::Config;
use crate::filter::{DomainSet, Filter, Timed, Window};
use crate::geo::GeoHandle;
use crate::live::Live;
use crate::querylog::QueryLog;
use crate::state::{normalize_pattern, RuleKind, State, Store};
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
    pub filter: Arc<ArcSwap<Filter>>,
    pub log: Arc<QueryLog>,
    pub live: Arc<Live>,
    pub stats: Arc<Stats>,
    pub geo: Arc<GeoHandle>,
    pub client: HttpsClient,
    /// Derselbe Upstream wie im Resolver (Klon mit gemeinsamer Liste).
    pub upstream: crate::upstream::Upstream,
    /// Derselbe Cache wie im Resolver (für die Server-Infos auf der Karte).
    pub cache: Arc<crate::cache::Cache>,
    pub sessions: Sessions,
    pub list_status: Mutex<Vec<ListStatus>>,
    /// Mengen der Kategorien mit Zeitplan (eigene Menge je Kategorie, damit der Zeitplan ohne Download wechseln kann).
    pub cat_sets: Mutex<CatSets>,
    /// Ausnahmen der eingeschalteten Kategorien (siehe `Filter::allow_lists`).
    pub cat_allow: Mutex<Arc<DomainSet>>,
    /// Access-JWKS-Cache: (Zeitpunkt, JSON)
    pub jwks: Mutex<(u64, String)>,
}

pub type CatSets = HashMap<String, Arc<DomainSet>>;

/// Zeitfenster zu einer Kennung (Kategorie oder Dienst), falls ein Zeitplan gesetzt ist.
/// Ein Zeitplan, den es nicht mehr gibt, sperrt vorsichtshalber immer.
pub fn window_for(st: &State, id: &str) -> (Option<Window>, bool) {
    let Some(t) = st.std().timings.iter().find(|t| t.id == id) else {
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

/// Aus Regeln + vorhandener Listenmenge einen Filter bauen (billig, ohne Download).
pub fn build_filter(
    st: &State,
    list: Arc<DomainSet>,
    cats: &CatSets,
    allow_lists: Arc<DomainSet>,
) -> Filter {
    let mut f = Filter {
        list,
        allow_lists,
        ..Default::default()
    };
    for r in &st.std().rules {
        if let Some(p) = normalize_pattern(&r.pattern) {
            match r.kind {
                RuleKind::Allow => f.allow.insert(&p),
                RuleKind::Deny => f.deny.insert(&p),
            }
        }
    }
    f.allow.finish();
    f.deny.finish();
    for id in &st.std().services {
        if let Some(sv) = crate::catalog::service(id) {
            let (window, invert) = window_for(st, id);
            f.timed.push(Timed {
                set: Arc::new(crate::catalog::service_set(sv)),
                window,
                invert,
            });
        }
    }
    for (id, set) in cats {
        if st.std().categories.contains(id) {
            let (window, invert) = window_for(st, id);
            f.timed.push(Timed {
                set: set.clone(),
                window,
                invert,
            });
        }
    }
    f
}

impl App {
    pub fn apply_rules(&self) {
        let list = self.filter.load().list.clone();
        let cats = self.cat_sets.lock().unwrap().clone();
        let allow = self.cat_allow.lock().unwrap().clone();
        self.filter.store(Arc::new(build_filter(
            &self.store.snapshot(),
            list,
            &cats,
            allow,
        )));
    }

    /// Listen neu laden (Download), dann Filter atomar tauschen.
    pub async fn reload_lists(&self) {
        let st = self.store.snapshot();
        // Kategorien mit Zeitplan bekommen eine eigene Menge, die übrigen gehen in die gemeinsame.
        let (timed, plain): (Vec<_>, Vec<_>) = crate::catalog::as_lists(&st.std().categories)
            .into_iter()
            .partition(|l| {
                crate::catalog::CATEGORIES
                    .iter()
                    .any(|c| c.url == l.url && st.std().timings.iter().any(|t| t.id == c.id))
            });
        let mut all = st.std().lists.clone();
        all.extend(plain);
        let (set, mut report) =
            crate::lists::load_set(&self.cfg.data_dir, &self.client, &all).await;
        let mut cats = CatSets::new();
        for l in timed {
            let (one, r) =
                crate::lists::load_set(&self.cfg.data_dir, &self.client, std::slice::from_ref(&l))
                    .await;
            report.extend(r);
            if let Some(c) = crate::catalog::CATEGORIES.iter().find(|c| c.url == l.url) {
                cats.insert(c.id.to_string(), Arc::new(one));
            }
        }
        *self.cat_sets.lock().unwrap() = cats.clone();
        let allow_srcs: Vec<_> = crate::catalog::CATEGORIES
            .iter()
            .filter(|c| st.std().categories.iter().any(|e| e == c.id))
            .filter_map(|c| {
                c.allow_url.map(|u| crate::state::ListSrc {
                    name: format!("Ausnahmen: {}", c.name),
                    url: u.to_string(),
                    enabled: true,
                })
            })
            .collect();
        let (allow_set, _) =
            crate::lists::load_set(&self.cfg.data_dir, &self.client, &allow_srcs).await;
        let allow_set = Arc::new(allow_set);
        *self.cat_allow.lock().unwrap() = allow_set.clone();
        *self.list_status.lock().unwrap() = report
            .into_iter()
            .map(|(name, entries, error)| ListStatus {
                name,
                entries,
                error,
            })
            .collect();
        // Regeln erneut lesen, falls sich während des Downloads etwas geändert hat.
        self.filter.store(Arc::new(build_filter(
            &self.store.snapshot(),
            Arc::new(set),
            &cats,
            allow_set,
        )));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::Verdict;
    use crate::state::{Rule, Schedule, Timing};

    #[test]
    fn kategorie_ueber_den_wochenwechsel() {
        let mut set = DomainSet::new();
        set.insert("ads.test");
        set.finish();
        let cats = CatSets::from([("werbung".into(), Arc::new(set))]);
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
        let build = |st: &State| build_filter(st, Arc::default(), &cats, Arc::default());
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
}
