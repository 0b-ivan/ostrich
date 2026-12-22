//! Anomalie-Erkennung mit festen Regeln, ohne KI. Sie blockt nie, sie meldet nur (Glocke und ntfy).
//!
//! Gezählt wird pro Gerät in Fenstern von 10 Minuten, nur im Arbeitsspeicher (Gerätename, Zähler und gekürzte
//! Domain, nie die ganze Anfragefolge). Drei Regeln:
//! - viele NXDOMAIN (Gerät fragt massenhaft nach Namen, die es nicht gibt: Malware mit Domain-Generator, kaputte App),
//! - DNS-Tunnel (sehr viele verschiedene lange Subdomains unter einer Domain),
//! - Ausreißer (ein Vielfaches der eigenen üblichen Menge).
//!
//! Die ersten 14 Tage laufen still: Funde werden nur gezählt. Danach meldet Ostrich, und einmal steht da, wie viele
//! Funde es in der stillen Phase gab. So lässt sich vorher sehen, ob die Regeln zu empfindlich sind.
//! „Gerät fragt nach einer neuen Domain“ wird bewusst nicht gemeldet, das passiert ständig.
use crate::app::App;
use crate::state::Anomaly;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, LazyLock, Mutex};

pub const WINDOW: u64 = 600;
/// So lange läuft die Erkennung still.
pub const QUIET: u64 = 14 * 86_400;
/// So lange bleibt ein Fund als Meldung stehen.
pub const SHOW: u64 = 7 * 86_400;
/// Je Gerät und Art höchstens alle so viele Sekunden ein Fund.
pub const REPEAT: u64 = 6 * 3600;
const KEEP: usize = 100;

const NX_MIN: u32 = 80;
const TUNNEL_NAMES: usize = 30;
const TUNNEL_LABEL: usize = 20;
const OUTLIER_MIN: u32 = 1000;
const OUTLIER_FACTOR: f64 = 8.0;
/// So viele Fenster (ein Tag) muss ein Gerät schon beobachtet sein, bevor „Ausreißer“ gilt.
const OUTLIER_WARMUP: u32 = 144;
const DOMAINS_PER_DEVICE: usize = 300;

#[derive(Default)]
struct Dom {
    n: u32,
    long: HashSet<u64>,
}

#[derive(Default)]
struct Win {
    total: u32,
    nx: u32,
    doms: HashMap<String, Dom>,
}

#[derive(Default)]
struct Base {
    n: u32,
    mean: f64,
}

#[derive(Default)]
pub struct Detector {
    cur: Mutex<HashMap<String, Win>>,
    base: Mutex<HashMap<String, Base>>,
}

/// Der Detektor des Servers. Der Resolver meldet jede ausgelieferte Antwort hierher.
static GLOBAL: LazyLock<Detector> = LazyLock::new(Detector::default);

pub fn observe(device: Option<&str>, name: &str, rcode: &str, blocked: bool) {
    if blocked {
        return;
    }
    if let Some(d) = device {
        GLOBAL.observe(d, name, rcode);
    }
}

/// Registrierbare Domain, grob: die letzten zwei Labels, bei `co.uk` und ähnlich drei.
pub fn base_domain(name: &str) -> String {
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    let n = labels.len();
    let keep = if n >= 3 && labels[n - 1].len() == 2 && labels[n - 2].len() <= 3 {
        3
    } else {
        2
    };
    labels[n.saturating_sub(keep)..].join(".")
}

fn hash(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

/// Ist die erste Label dieses Namens lang genug, um nach Tunnel-Daten auszusehen?
fn long_sub(name: &str, base: &str) -> bool {
    name.strip_suffix(base)
        .and_then(|s| s.strip_suffix('.'))
        .is_some_and(|sub| sub.split('.').any(|l| l.len() >= TUNNEL_LABEL))
}

impl Detector {
    pub fn observe(&self, device: &str, name: &str, rcode: &str) {
        let mut cur = self.cur.lock().unwrap();
        let w = cur.entry(device.to_string()).or_default();
        w.total = w.total.saturating_add(1);
        if rcode.eq_ignore_ascii_case("nxdomain") {
            w.nx = w.nx.saturating_add(1);
        }
        let base = base_domain(name);
        if w.doms.len() >= DOMAINS_PER_DEVICE && !w.doms.contains_key(&base) {
            return;
        }
        let long = long_sub(name, &base);
        let d = w.doms.entry(base).or_default();
        d.n = d.n.saturating_add(1);
        if long && d.long.len() < TUNNEL_NAMES + 10 {
            d.long.insert(hash(name));
        }
    }

    /// Fenster abschließen und die Funde zurückgeben (Gerät, Art, Zahl, Domain).
    pub fn close_window(&self) -> Vec<(String, &'static str, u32, String)> {
        let cur = std::mem::take(&mut *self.cur.lock().unwrap());
        let mut base = self.base.lock().unwrap();
        let mut out = vec![];
        for (dev, w) in cur {
            let top = w
                .doms
                .iter()
                .max_by_key(|(_, d)| d.n)
                .map(|(k, _)| k.clone())
                .unwrap_or_default();
            if w.nx >= NX_MIN && w.nx * 2 >= w.total {
                out.push((dev.clone(), "nxdomain", w.nx, top.clone()));
            }
            if let Some((dom, d)) = w
                .doms
                .iter()
                .filter(|(_, d)| d.long.len() >= TUNNEL_NAMES)
                .max_by_key(|(_, d)| d.long.len())
            {
                out.push((dev.clone(), "tunnel", d.long.len() as u32, dom.clone()));
            }
            let b = base.entry(dev.clone()).or_default();
            if b.n >= OUTLIER_WARMUP
                && w.total >= OUTLIER_MIN
                && f64::from(w.total) > OUTLIER_FACTOR * b.mean.max(20.0)
            {
                out.push((dev.clone(), "outlier", w.total, String::new()));
            }
            // Ausreißer ziehen die Basislinie nur begrenzt mit, sonst gewöhnt sie sich an einen Dauerlauf.
            let v = f64::from(w.total).min(4.0 * b.mean.max(20.0));
            b.n = b.n.saturating_add(1);
            let a = 1.0 / f64::from(b.n.min(144));
            b.mean += a * (v - b.mean);
        }
        out
    }
}

pub fn active(st: &crate::state::State, now: u64) -> bool {
    st.anomaly_since != 0 && now >= st.anomaly_since + QUIET
}

/// Fund eintragen, wenn es für dasselbe Gerät und dieselbe Art keinen jüngeren gibt. `true` = neu.
pub fn record(st: &mut crate::state::State, now: u64, f: &Anomaly) -> bool {
    if st
        .anomalies
        .iter()
        .any(|a| a.device == f.device && a.kind == f.kind && now.saturating_sub(a.ts) < REPEAT)
    {
        return false;
    }
    if !active(st, now) {
        st.anomaly_quiet = st.anomaly_quiet.saturating_add(1);
    }
    st.anomalies.push(f.clone());
    if st.anomalies.len() > KEEP {
        let drop = st.anomalies.len() - KEEP;
        st.anomalies.drain(..drop);
    }
    true
}

/// Sichtbare Funde für Admin (`member` = `None`) oder Nutzer: Nutzer sehen nur eigene Geräte. Der Admin sieht bei
/// Nutzern, die ihr Log nicht freigeben, nur Gerät und Zähler, die Domain wird leer geliefert.
pub fn visible(st: &crate::state::State, member: Option<&str>, now: u64) -> Vec<Anomaly> {
    if !active(st, now) {
        return vec![];
    }
    let from = now.saturating_sub(SHOW).max(st.anomaly_since + QUIET);
    st.anomalies
        .iter()
        .filter(|a| a.ts >= from)
        .filter_map(|a| {
            let owner = st
                .devices
                .iter()
                .find(|d| d.name == a.device)
                .and_then(|d| st.find_profile(&d.profile))
                .and_then(|p| p.owner.clone());
            match member {
                Some(u) => (owner.as_deref() == Some(u)).then(|| a.clone()),
                None => {
                    let mut c = a.clone();
                    if !st.admin_sees_device(&a.device) {
                        c.domain.clear();
                    }
                    Some(c)
                }
            }
        })
        .collect()
}

fn msg(st: &crate::state::State, a: &Anomaly) -> crate::notify::Msg {
    use crate::i18n::{tx, txf};
    let who = st.device_label(&a.device);
    let body = match (a.kind.as_str(), a.domain.is_empty()) {
        ("nxdomain", true) => txf(
            "{1}: {0} Anfragen in 10 Minuten bekamen „gibt es nicht“.",
            &[&a.count, &who],
        ),
        ("nxdomain", false) => txf(
            "{1}: {0} Anfragen in 10 Minuten bekamen „gibt es nicht“, die meisten unter {2}.",
            &[&a.count, &who, &a.domain],
        ),
        ("tunnel", true) => txf(
            "{1}: {0} verschiedene lange Namen unter einer Domain in 10 Minuten.",
            &[&a.count, &who],
        ),
        ("tunnel", false) => txf(
            "{1}: {0} verschiedene lange Namen unter {2} in 10 Minuten.",
            &[&a.count, &who, &a.domain],
        ),
        _ => txf(
            "{1}: {0} Anfragen in 10 Minuten, ein Vielfaches des Üblichen.",
            &[&a.count, &who],
        ),
    };
    crate::notify::Msg {
        kind: "anomaly",
        event: "anomaly",
        level: crate::notify::Level::Warn,
        title: tx("Auffälliges DNS-Verhalten").to_string(),
        body,
        link: String::new(),
        notes: String::new(),
    }
}

/// Minutenlauf: alle 10 Minuten ein Fenster auswerten.
pub async fn run(app: Arc<App>) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(WINDOW)).await;
        let now = crate::querylog::now_secs();
        let found = GLOBAL.close_window();
        let _ = app.store.update(|s| {
            if s.anomaly_since == 0 {
                s.anomaly_since = now;
            }
        });
        for (device, kind, count, domain) in found {
            let a = Anomaly {
                ts: now,
                device,
                kind: kind.into(),
                count,
                domain,
            };
            let mut fresh = false;
            let _ = app.store.update(|s| fresh = record(s, now, &a));
            let st = app.store.snapshot();
            if !fresh || !active(&st, now) {
                continue;
            }
            // ntfy geht an den Admin: ohne Domain, wenn er die Domains dieses Geräts nicht sehen darf.
            let mut shown = a.clone();
            if !st.admin_sees_device(&a.device) {
                shown.domain.clear();
            }
            if let Some(cfg) = st.notify.clone() {
                let m = crate::i18n::with_lang(crate::notify::lang_of(&cfg), async {
                    msg(&st, &shown)
                })
                .await;
                crate::notify::deliver(&app, &m, false).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::State;

    #[test]
    fn registrierbare_domain() {
        assert_eq!(base_domain("a.b.example.com"), "example.com");
        assert_eq!(base_domain("example.com"), "example.com");
        assert_eq!(base_domain("a.shop.co.uk"), "shop.co.uk");
        assert_eq!(base_domain("localhost"), "localhost");
    }

    #[test]
    fn nxdomain_flut() {
        let d = Detector::default();
        for i in 0..100 {
            d.observe("pc", &format!("x{i}.dga.example"), "NXDomain");
        }
        let f = d.close_window();
        assert!(
            f.iter()
                .any(|x| x.1 == "nxdomain" && x.2 == 100 && x.3 == "dga.example")
        );
        // Wenige Fehlschläge in viel normalem Verkehr: nichts.
        for i in 0..400 {
            d.observe("pc", &format!("h{i}.ok.example"), "NoError");
        }
        for i in 0..90 {
            d.observe("pc", &format!("x{i}.ok.example"), "NXDomain");
        }
        assert!(d.close_window().is_empty());
    }

    #[test]
    fn dns_tunnel() {
        let d = Detector::default();
        for i in 0..40 {
            d.observe("pc", &format!("{i:0>30}.t.example.net"), "NoError");
        }
        let f = d.close_window();
        assert!(f.iter().any(|x| x.1 == "tunnel" && x.3 == "example.net"));
        // Viele kurze Namen sind kein Tunnel.
        for i in 0..200 {
            d.observe("pc", &format!("h{i}.example.net"), "NoError");
        }
        assert!(d.close_window().iter().all(|x| x.1 != "tunnel"));
    }

    #[test]
    fn ausreisser_erst_nach_einem_tag() {
        let d = Detector::default();
        for _ in 0..OUTLIER_WARMUP {
            for i in 0..50 {
                d.observe("pc", &format!("h{}.example.com", i % 5), "NoError");
            }
            assert!(d.close_window().is_empty());
        }
        for i in 0..2000 {
            d.observe("pc", &format!("h{}.example.com", i % 5), "NoError");
        }
        let f = d.close_window();
        assert!(f.iter().any(|x| x.1 == "outlier" && x.2 == 2000), "{f:?}");
        // Frisches Gerät: gleiche Menge, aber keine Basislinie.
        for i in 0..2000 {
            d.observe("neu", &format!("h{}.example.com", i % 5), "NoError");
        }
        assert!(d.close_window().is_empty());
    }

    fn a(ts: u64, dev: &str) -> Anomaly {
        Anomaly {
            ts,
            device: dev.into(),
            kind: "nxdomain".into(),
            count: 90,
            domain: "dga.example".into(),
        }
    }

    #[test]
    fn stille_phase_und_wiederholung() {
        let mut st = State {
            anomaly_since: 1000,
            ..Default::default()
        };
        assert!(record(&mut st, 2000, &a(2000, "pc")));
        assert!(
            !record(&mut st, 2100, &a(2100, "pc")),
            "gleiche Art, zu früh"
        );
        assert!(record(&mut st, 2100, &a(2100, "tv")));
        assert_eq!(st.anomaly_quiet, 2);
        assert!(visible(&st, None, 2200).is_empty(), "still");
        let later = 1000 + QUIET + 10;
        assert!(record(&mut st, later, &a(later, "pc")));
        assert_eq!(st.anomaly_quiet, 2, "nur die stille Phase zählt");
        let v = visible(&st, None, later + 1);
        assert_eq!(
            v.len(),
            1,
            "Funde aus der stillen Phase werden nicht gezeigt"
        );
    }

    #[test]
    fn nutzer_sehen_nur_eigene_geraete_admin_keine_fremden_domains() {
        use crate::state::{DeviceKey, Profile, User};
        let mut st = State {
            anomaly_since: 1,
            ..Default::default()
        };
        st.users.push(User {
            id: "anna".into(),
            ..Default::default()
        });
        st.profiles.push(Profile {
            id: "anna-p".into(),
            owner: Some("anna".into()),
            ..Default::default()
        });
        st.devices.push(DeviceKey {
            name: "annas-handy".into(),
            profile: "anna-p".into(),
            hash: String::new(),
            created: 0,
            label: String::new(),
        });
        let t = 1 + QUIET + 5;
        st.anomalies.push(a(t, "annas-handy"));
        st.anomalies.push(a(t, "ivans-pc"));
        let admin = visible(&st, None, t + 1);
        let anna = admin.iter().find(|x| x.device == "annas-handy").unwrap();
        assert!(anna.domain.is_empty(), "Annas Domains bleiben privat");
        let ivan = admin.iter().find(|x| x.device == "ivans-pc").unwrap();
        assert_eq!(ivan.domain, "dga.example");
        let own = visible(&st, Some("anna"), t + 1);
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].domain, "dga.example");
        assert!(visible(&st, Some("bob"), t + 1).is_empty());
    }
}
