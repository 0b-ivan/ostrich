//! Live-Kennzahlen: Anfragen pro Minute, aktive Geräte und Nutzer, Blockquote und 24-Stunden-Verlauf.
//! Ein Nutzer sieht nur die Zahlen seiner eigenen Geräte. Der Admin sieht zusätzlich alle (`Scope::All`).
//! Die Auswahl steht an genau einer Stelle (`Scope::has`), damit keine Ansicht mehr zeigt als erlaubt.
use crate::state::State;
use crate::stats::{Live, Point, Stats};
use std::collections::HashSet;

/// Welche Geräte zählen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Alle Geräte (nur für den Admin).
    All,
    /// Geräte eines Nutzers; `None` = die des Admins (auch Geräte des Altzugangs).
    Owner(Option<String>),
}

impl Scope {
    /// Der Ausschnitt für den Anfragenden: `who` = Nutzer, `None` = Admin.
    pub fn of(who: Option<&str>) -> Self {
        Scope::Owner(who.map(str::to_string))
    }

    pub fn has(&self, st: &State, device: &str) -> bool {
        match self {
            Scope::All => true,
            Scope::Owner(o) => st.device_owner(device) == o.as_deref(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Numbers {
    pub per_min: f64,
    pub active_devices: usize,
    /// Geräte mit Profil im Ausschnitt.
    pub devices_total: usize,
    pub active_users: usize,
    pub users_total: usize,
    pub queries_24h: u64,
    pub blocked_24h: u64,
}

impl Numbers {
    /// Blockquote der letzten 24 Stunden in Prozent.
    pub fn block_pct(&self) -> f64 {
        if self.queries_24h == 0 {
            0.0
        } else {
            self.blocked_24h as f64 * 100.0 / self.queries_24h as f64
        }
    }
}

pub fn series(st: &State, stats: &Stats, now: u64, scope: &Scope) -> Vec<Point> {
    stats.series_scoped(now, &|d| scope.has(st, d))
}

pub fn numbers(st: &State, stats: &Stats, now: u64, scope: &Scope) -> Numbers {
    let live: Live = stats.live(now, &|d| scope.has(st, d));
    let pts = series(st, stats, now, scope);
    let owners: HashSet<Option<&str>> = live.active.iter().map(|d| st.device_owner(d)).collect();
    let devices_total = st.devices.iter().filter(|d| scope.has(st, &d.name)).count();
    let users_total = match scope {
        Scope::All => st.users.len() + 1,
        Scope::Owner(_) => 1,
    };
    Numbers {
        per_min: live.per_min,
        active_devices: live.active.len(),
        devices_total,
        active_users: owners.len(),
        users_total,
        queries_24h: pts.iter().map(|p| p.q).sum(),
        blocked_24h: pts.iter().map(|p| p.blocked).sum(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{DeviceKey, Profile};

    /// Zustand: Standard (Admin), Profil „anna“ mit Gerät „a1“, Profil „ben“ mit Gerät „b1“.
    fn state() -> State {
        let mut st = State::default();
        let mut prof = |id: &str, owner: Option<&str>| {
            st.profiles.push(Profile {
                id: id.into(),
                owner: owner.map(str::to_string),
                ..Default::default()
            });
        };
        prof("std", None);
        prof("pa", Some("anna"));
        prof("pb", Some("ben"));
        for (n, p) in [("adm", "std"), ("a1", "pa"), ("b1", "pb")] {
            st.devices.push(DeviceKey {
                name: n.into(),
                hash: String::new(),
                created: 0,
                profile: p.into(),
                label: String::new(),
            });
        }
        st
    }

    #[test]
    fn nutzer_sieht_nur_eigene_zahlen_admin_alle() {
        let st = state();
        let s = Stats::open(None);
        let now = 1_800_000_000;
        for (dev, n) in [("a1", 3), ("b1", 5), ("adm", 7)] {
            for _ in 0..n {
                s.record(now, Some(dev), "DoH", "x.de", dev == "b1", false);
            }
        }
        let anna = numbers(&st, &s, now, &Scope::of(Some("anna")));
        assert_eq!(anna.queries_24h, 3);
        assert_eq!(anna.blocked_24h, 0);
        assert_eq!(anna.active_devices, 1);
        assert_eq!(anna.devices_total, 1);
        assert_eq!(anna.active_users, 1);
        assert!((anna.per_min - 0.6).abs() < 1e-9);

        let ben = numbers(&st, &s, now, &Scope::of(Some("ben")));
        assert_eq!((ben.queries_24h, ben.blocked_24h), (5, 5));

        let admin_own = numbers(&st, &s, now, &Scope::of(None));
        assert_eq!(admin_own.queries_24h, 7);

        let all = numbers(&st, &s, now, &Scope::All);
        assert_eq!(all.queries_24h, 15);
        assert_eq!(all.active_devices, 3);
        assert_eq!(all.active_users, 3);
        assert_eq!(all.devices_total, 3);
    }

    #[test]
    fn unbekanntes_geraet_gehoert_dem_admin_nie_einem_nutzer() {
        let st = state();
        let s = Stats::open(None);
        let now = 1_800_000_000;
        s.record(now, Some("altzugang"), "DoH", "x.de", false, false);
        assert_eq!(
            numbers(&st, &s, now, &Scope::of(Some("anna"))).queries_24h,
            0
        );
        assert_eq!(numbers(&st, &s, now, &Scope::of(None)).queries_24h, 1);
    }

    #[test]
    fn inaktiv_nach_fuenf_minuten() {
        let st = state();
        let s = Stats::open(None);
        let now = 1_800_000_000;
        s.record(now, Some("a1"), "DoH", "x.de", false, false);
        let later = now + 6 * 60;
        let n = numbers(&st, &s, later, &Scope::of(Some("anna")));
        assert_eq!(n.active_devices, 0);
        assert_eq!(n.per_min, 0.0);
        assert_eq!(n.queries_24h, 1);
    }
}
