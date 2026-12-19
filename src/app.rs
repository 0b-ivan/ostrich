//! Gemeinsamer Laufzeitzustand: verbindet Store, Filter, Log und Listen-Updates.
use crate::auth::Sessions;
use crate::config::Config;
use crate::filter::{DomainSet, Filter};
use crate::geo::GeoHandle;
use crate::live::Live;
use crate::querylog::QueryLog;
use crate::state::{normalize_pattern, RuleKind, State, Store};
use crate::stats::Stats;
use crate::upstream::HttpsClient;
use arc_swap::ArcSwap;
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
    /// Access-JWKS-Cache: (Zeitpunkt, JSON)
    pub jwks: Mutex<(u64, String)>,
}

/// Aus Regeln + vorhandener Listenmenge einen Filter bauen (billig, ohne Download).
pub fn build_filter(st: &State, list: Arc<DomainSet>) -> Filter {
    let mut f = Filter {
        list,
        ..Default::default()
    };
    for r in &st.rules {
        if let Some(p) = normalize_pattern(&r.pattern) {
            match r.kind {
                RuleKind::Allow => f.allow.insert(&p),
                RuleKind::Deny => f.deny.insert(&p),
            }
        }
    }
    f.allow.finish();
    f.deny.finish();
    f
}

impl App {
    pub fn apply_rules(&self) {
        let list = self.filter.load().list.clone();
        self.filter
            .store(Arc::new(build_filter(&self.store.snapshot(), list)));
    }

    /// Listen neu laden (Download), dann Filter atomar tauschen.
    pub async fn reload_lists(&self) {
        let st = self.store.snapshot();
        let mut all = st.lists.clone();
        all.extend(crate::catalog::as_lists(&st.categories));
        let (set, report) = crate::lists::load_set(&self.cfg.data_dir, &self.client, &all).await;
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
        )));
    }
}
