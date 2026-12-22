//! Fertig übersetzte Profile: je Profil ein Filter, die Sichere-Suche-Einstellung und die Antwortprüfung.
//! Die großen Domainmengen gehören nicht dem Profil, sondern werden je Quelle einmal geladen und von allen
//! Profilen gemeinsam genutzt. Das Profil kommt aus dem Gerätenamen (Schlüssel), ohne zusätzliche Suche im
//! Hot Path außer einem Nachschlagen in einer kleinen Tabelle.
use crate::filter::Filter;
use crate::inspect::Policy;
use crate::safesearch::SafeSearch;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug)]
pub struct Compiled {
    pub id: String,
    pub filter: Filter,
    pub safe: SafeSearch,
    pub policy: Policy,
    /// Eigener Upstream des Profils: (Nummer für den Cache-Schlüssel, Adresse). `None` = Vorgabe des Servers.
    pub upstream: Option<(u8, String)>,
    /// Eigener Ausweich-Upstream (Adresse), danach folgt die Kette des Servers.
    pub fallback: Option<String>,
    /// Gesperrte Serverstandorte (Ländercodes). Wird bei jeder Auslieferung geprüft, nie im gemeinsamen Cache.
    pub geo: Vec<crate::geo::Cc>,
}

impl Compiled {
    pub fn new(filter: Filter, safe: SafeSearch, policy: Policy) -> Self {
        Self {
            id: crate::state::STANDARD.into(),
            filter,
            safe,
            policy,
            upstream: None,
            fallback: None,
            geo: vec![],
        }
    }
}

#[derive(Debug)]
pub struct Profiles {
    by_id: HashMap<String, Arc<Compiled>>,
    /// Gerätename -> Profilkennung.
    devices: HashMap<String, String>,
    default: Arc<Compiled>,
}

impl Profiles {
    pub fn new(
        by_id: HashMap<String, Arc<Compiled>>,
        devices: HashMap<String, String>,
        default: Arc<Compiled>,
    ) -> Self {
        Self {
            by_id,
            devices,
            default,
        }
    }

    /// Ein einziges Profil für alle Geräte (Tests, Start vor dem ersten Laden).
    pub fn single(filter: Filter) -> Self {
        Self::single_with(filter, SafeSearch::default(), Policy::default())
    }

    pub fn single_with(filter: Filter, safe: SafeSearch, policy: Policy) -> Self {
        let c = Arc::new(Compiled::new(filter, safe, policy));
        Self::new(
            HashMap::from([(c.id.clone(), c.clone())]),
            HashMap::new(),
            c,
        )
    }

    /// Profil eines Geräts. Unbekannte Geräte und Anfragen ohne Gerät (Port 53, alter Schlüssel) bekommen „Standard“.
    pub fn for_device(&self, device: Option<&str>) -> &Arc<Compiled> {
        device
            .and_then(|d| self.devices.get(d))
            .and_then(|p| self.by_id.get(p))
            .unwrap_or(&self.default)
    }

    pub fn get(&self, id: &str) -> &Arc<Compiled> {
        self.by_id.get(id).unwrap_or(&self.default)
    }

    pub fn default_profile(&self) -> &Arc<Compiled> {
        &self.default
    }
}
