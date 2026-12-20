//! Gemeinsamer Antwort-Cache mit fester Obergrenze. Der Filter läuft davor: Geblocktes erreicht den Cache nie.
//! Serve-Stale (RFC 8767): abgelaufene Antworten werden noch eine Weile ausgeliefert (TTL 30 s) und im
//! Hintergrund erneuert. Prefetch: oft gefragte Einträge werden im letzten Zehntel ihrer Lebenszeit erneuert.
use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MIN_TTL: u32 = 20;
const MAX_TTL: u32 = 6 * 3600;
/// Negative und leere Antworten leben höchstens so lange.
const NEG_TTL: u32 = 60;
/// TTL der Antworten, die aus dem Stale-Bereich kommen (RFC 8767 empfiehlt 30 s).
const STALE_TTL: u32 = 30;
/// Pause zwischen zwei Erneuerungsversuchen desselben Eintrags.
const REFRESH_GAP: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// DO-Bit der Anfrage: DNSSEC-Antworten sind andere Antworten.
    pub dnssec: bool,
    /// Gewählter Upstream des Profils (Nummer in `views::UPSTREAM_PRESETS` plus 1, 0 = Vorgabe des Servers).
    /// Verschiedene Upstreams liefern verschiedene Antworten (Filter, Standort), also getrennte Einträge.
    pub up: u8,
}

struct Entry {
    wire: Vec<u8>,
    stored: Instant,
    ttl: u32,
    /// Anfragen in dieser Lebenszeit (die, die den Eintrag gefüllt hat, zählt mit).
    hits: u32,
    last_used: Instant,
    /// Solange gesetzt und in der Zukunft läuft schon eine Erneuerung.
    refresh_until: Option<Instant>,
}

/// Ein Eintrag auf der Platte. Die Zeit ist Unix-Zeit, damit sie einen Neustart überlebt.
#[derive(Serialize, Deserialize)]
pub struct Saved {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub dnssec: bool,
    /// Antwort (Wire-Format), base64.
    pub wire: String,
    /// Zeitpunkt des Speicherns (Unix-Sekunden).
    pub at: u64,
    pub ttl: u32,
}

/// Ergebnis einer Suche.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    Miss,
    /// Frische Antwort; `prefetch` = jetzt im Hintergrund erneuern.
    Fresh {
        wire: Vec<u8>,
        prefetch: bool,
    },
    /// Abgelaufen, aber noch im Stale-Fenster; `refresh` = jetzt im Hintergrund erneuern.
    Stale {
        wire: Vec<u8>,
        refresh: bool,
    },
}

pub struct Cache {
    cap: usize,
    stale: Duration,
    map: Mutex<HashMap<Key, Entry>>,
    /// Letztes Vorwärmen: (angestoßene Anfragen, Domains).
    preheated: Mutex<Option<(usize, usize)>>,
}

impl Cache {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            stale: Duration::ZERO,
            map: Mutex::new(HashMap::new()),
            preheated: Mutex::new(None),
        }
    }

    /// Alle Einträge verwerfen.
    pub fn clear(&self) {
        self.map.lock().unwrap().clear();
        *self.preheated.lock().unwrap() = None;
    }

    pub fn capacity(&self) -> usize {
        self.cap
    }

    pub fn note_preheat(&self, queries: usize, domains: usize) {
        *self.preheated.lock().unwrap() = Some((queries, domains));
    }

    /// (angestoßene Anfragen, Domains) des Vorwärmens nach dem Start, falls es schon lief.
    pub fn preheated(&self) -> Option<(usize, usize)> {
        *self.preheated.lock().unwrap()
    }

    /// Wie lange abgelaufene Einträge noch ausgeliefert werden dürfen (0 = nie).
    pub fn with_stale(mut self, stale: Duration) -> Self {
        self.stale = stale;
        self
    }

    /// Alle noch nutzbaren Einträge (frisch oder im Stale-Fenster) zum Sichern.
    pub fn export(&self, now: Instant, now_unix: u64) -> Vec<Saved> {
        let g = self.map.lock().unwrap();
        g.iter()
            .filter_map(|(k, e)| {
                // Nur die Einträge des Server-Upstreams werden gesichert.
                if k.up != 0 {
                    return None;
                }
                let age = now.saturating_duration_since(e.stored);
                if age >= Duration::from_secs(e.ttl as u64) + self.stale {
                    return None;
                }
                Some(Saved {
                    name: k.name.clone(),
                    qtype: k.qtype,
                    qclass: k.qclass,
                    dnssec: k.dnssec,
                    wire: STANDARD.encode(&e.wire),
                    at: now_unix.saturating_sub(age.as_secs()),
                    ttl: e.ttl,
                })
            })
            .collect()
    }

    /// Gesicherte Einträge laden. Abgelaufene dienen nur noch als Stale. Gibt die Zahl der geladenen zurück.
    pub fn import(&self, items: Vec<Saved>, now: Instant, now_unix: u64) -> usize {
        let mut g = self.map.lock().unwrap();
        let mut n = 0;
        for s in items {
            if g.len() >= self.cap {
                break;
            }
            let age = Duration::from_secs(now_unix.saturating_sub(s.at));
            if age >= Duration::from_secs(s.ttl as u64) + self.stale {
                continue;
            }
            let (Some(stored), Ok(wire)) = (now.checked_sub(age), STANDARD.decode(&s.wire)) else {
                continue;
            };
            if Message::from_bytes(&wire).is_err() {
                continue;
            }
            g.insert(
                Key {
                    name: s.name,
                    qtype: s.qtype,
                    qclass: s.qclass,
                    dnssec: s.dnssec,
                    up: 0,
                },
                Entry {
                    wire,
                    stored,
                    ttl: s.ttl,
                    hits: 1,
                    last_used: stored,
                    refresh_until: None,
                },
            );
            n += 1;
        }
        n
    }

    /// Fehlt der Eintrag, ist er abgelaufen oder zur Hälfte verbraucht? Dann lohnt sich Vorwärmen.
    pub fn needs_warm(&self, key: &Key, now: Instant) -> bool {
        match self.map.lock().unwrap().get(key) {
            None => true,
            Some(e) => {
                now.saturating_duration_since(e.stored) * 2 >= Duration::from_secs(e.ttl as u64)
            }
        }
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, key: &Key) -> bool {
        self.map.lock().unwrap().contains_key(key)
    }

    /// Eine laufende Erneuerung ohne Ergebnis freigeben (z. B. kein Prefetch-Platz frei).
    pub fn cancel_refresh(&self, key: &Key) {
        if let Some(e) = self.map.lock().unwrap().get_mut(key) {
            e.refresh_until = None;
        }
    }

    /// Antwort mit der ID der Anfrage. Frisch: TTLs um die Standzeit verringert. Stale: alle TTLs 30 s.
    pub fn get(&self, key: &Key, id: u16, now: Instant) -> Lookup {
        let (wire, age, stale, flag) = {
            let mut g = self.map.lock().unwrap();
            let Some(e) = g.get_mut(key) else {
                return Lookup::Miss;
            };
            let ttl = Duration::from_secs(e.ttl as u64);
            let age = now.saturating_duration_since(e.stored);
            let free = e.refresh_until.is_none_or(|t| now >= t);
            if age < ttl {
                let before = e.hits;
                e.hits = e.hits.saturating_add(1);
                e.last_used = now;
                // Letztes Zehntel der Lebenszeit und schon mindestens zweimal gefragt.
                let last_tenth = (ttl - age) * 10 < ttl;
                let flag = last_tenth && before >= 2 && free;
                if flag {
                    e.refresh_until = Some(now + REFRESH_GAP);
                }
                (e.wire.clone(), age.as_secs() as u32, false, flag)
            } else if age < ttl + self.stale {
                e.last_used = now;
                if free {
                    e.refresh_until = Some(now + REFRESH_GAP);
                }
                (e.wire.clone(), 0, true, free)
            } else {
                g.remove(key);
                return Lookup::Miss;
            }
        };
        let Ok(mut m) = Message::from_bytes(&wire) else {
            return Lookup::Miss;
        };
        m.metadata.id = id;
        set_ttls(&mut m.answers, age, stale);
        set_ttls(&mut m.authorities, age, stale);
        set_ttls(&mut m.additionals, age, stale);
        let Ok(wire) = m.to_bytes() else {
            return Lookup::Miss;
        };
        if stale {
            Lookup::Stale {
                wire,
                refresh: flag,
            }
        } else {
            Lookup::Fresh {
                wire,
                prefetch: flag,
            }
        }
    }

    /// Nur NOERROR und NXDOMAIN werden gespeichert. TTL = kleinste Record-TTL, 20 s bis 6 Std.;
    /// NXDOMAIN und leere Antworten höchstens 60 s.
    pub fn put(&self, key: Key, wire: &[u8], now: Instant) {
        if self.cap == 0 {
            return;
        }
        let Ok(m) = Message::from_bytes(wire) else {
            return;
        };
        if !matches!(
            m.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ) || m.metadata.truncation
        {
            return;
        }
        let min = m
            .answers
            .iter()
            .chain(&m.authorities)
            .filter(|r| r.record_type() != RecordType::OPT)
            .map(|r| r.ttl)
            .min();
        let negative = m.metadata.response_code == ResponseCode::NXDomain || m.answers.is_empty();
        let ttl = if negative {
            min.unwrap_or(NEG_TTL).clamp(MIN_TTL, NEG_TTL)
        } else {
            min.unwrap_or(NEG_TTL).clamp(MIN_TTL, MAX_TTL)
        };
        let mut g = self.map.lock().unwrap();
        if g.len() >= self.cap && !g.contains_key(&key) {
            // 1. Alles, was auch im Stale-Fenster nicht mehr nutzbar ist.
            g.retain(|_, e| {
                now.saturating_duration_since(e.stored)
                    < Duration::from_secs(e.ttl as u64) + self.stale
            });
            if g.len() >= self.cap {
                // 2. Abgelaufene (Stale) Einträge zuerst, dann der am längsten unbenutzte.
                let victim = g
                    .iter()
                    .min_by_key(|(_, e)| {
                        let expired = now.saturating_duration_since(e.stored)
                            >= Duration::from_secs(e.ttl as u64);
                        (!expired, e.last_used)
                    })
                    .map(|(k, _)| k.clone());
                if let Some(v) = victim {
                    g.remove(&v);
                }
            }
        }
        g.insert(
            key,
            Entry {
                wire: wire.to_vec(),
                stored: now,
                ttl,
                hits: 1,
                last_used: now,
                refresh_until: None,
            },
        );
    }
}

/// TTLs setzen: frisch um die Standzeit verringern (mindestens 1), stale auf 30 s.
/// OPT-Pseudo-Records tragen Flags statt TTL und bleiben unberührt.
fn set_ttls(rs: &mut [hickory_proto::rr::Record], age: u32, stale: bool) {
    for r in rs.iter_mut().filter(|r| r.record_type() != RecordType::OPT) {
        let t = if stale {
            STALE_TTL
        } else {
            r.ttl.saturating_sub(age).max(1)
        };
        r.ttl = t;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
    use std::str::FromStr;

    fn answer(ttl: u32, rcode: ResponseCode) -> Vec<u8> {
        let name = Name::from_str("a.example.com.").unwrap();
        let mut m = Message::error_msg(7, hickory_proto::op::OpCode::Query, rcode);
        m.add_query(Query::query(name.clone(), RecordType::A));
        if rcode == ResponseCode::NoError {
            m.add_answer(Record::from_rdata(name, ttl, RData::A(A::new(1, 2, 3, 4))));
        }
        m.to_bytes().unwrap()
    }

    fn key() -> Key {
        Key {
            name: "a.example.com".into(),
            qtype: 1,
            qclass: 1,
            dnssec: false,
            up: 0,
        }
    }

    fn fresh(l: Lookup) -> (Vec<u8>, bool) {
        match l {
            Lookup::Fresh { wire, prefetch } => (wire, prefetch),
            other => panic!("erwartet Fresh, bekam {other:?}"),
        }
    }

    fn k(i: u64) -> Key {
        Key {
            name: format!("n{i}.example.com"),
            qtype: 1,
            qclass: 1,
            dnssec: false,
            up: 0,
        }
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn hit_sets_id_and_ages_ttl_then_expires() {
        let c = Cache::new(10);
        let t0 = Instant::now();
        c.put(key(), &answer(100, ResponseCode::NoError), t0);
        let (r, _) = fresh(c.get(&key(), 0xBEEF, t0 + secs(30)));
        let m = Message::from_bytes(&r).unwrap();
        assert_eq!(m.metadata.id, 0xBEEF);
        assert_eq!(m.answers[0].ttl, 70);
        assert_eq!(c.get(&key(), 1, t0 + secs(100)), Lookup::Miss);
        assert!(c.is_empty());
    }

    #[test]
    fn ttl_bounds() {
        let c = Cache::new(10);
        let t0 = Instant::now();
        // zu kleine TTL wird auf 20 s angehoben
        c.put(key(), &answer(1, ResponseCode::NoError), t0);
        assert!(matches!(
            c.get(&key(), 1, t0 + secs(19)),
            Lookup::Fresh { .. }
        ));
        assert_eq!(c.get(&key(), 1, t0 + secs(20)), Lookup::Miss);
        // zu große auf 6 Std.
        c.put(key(), &answer(999_999, ResponseCode::NoError), t0);
        assert!(matches!(
            c.get(&key(), 1, t0 + secs(6 * 3600 - 1)),
            Lookup::Fresh { .. }
        ));
        assert_eq!(c.get(&key(), 1, t0 + secs(6 * 3600)), Lookup::Miss);
        // NXDOMAIN höchstens 60 s
        let nx = {
            let mut m =
                Message::error_msg(1, hickory_proto::op::OpCode::Query, ResponseCode::NXDomain);
            m.add_query(Query::query(
                Name::from_str("x.example.com.").unwrap(),
                RecordType::A,
            ));
            m.add_authority(Record::from_rdata(
                Name::from_str("example.com.").unwrap(),
                3600,
                RData::SOA(hickory_proto::rr::rdata::SOA::new(
                    Name::from_str("ns.example.com.").unwrap(),
                    Name::from_str("h.example.com.").unwrap(),
                    1,
                    1,
                    1,
                    1,
                    3600,
                )),
            ));
            m.to_bytes().unwrap()
        };
        c.put(k(1), &nx, t0);
        assert!(matches!(
            c.get(&k(1), 1, t0 + secs(59)),
            Lookup::Fresh { .. }
        ));
        assert_eq!(c.get(&k(1), 1, t0 + secs(60)), Lookup::Miss);
    }

    #[test]
    fn skips_servfail_and_bounds_size() {
        let c = Cache::new(2);
        let t0 = Instant::now();
        c.put(key(), &answer(0, ResponseCode::ServFail), t0);
        assert!(c.is_empty());
        for i in 0..5 {
            c.put(k(i), &answer(60, ResponseCode::NoError), t0 + secs(i));
        }
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn stale_is_served_with_30s_and_refreshes_once() {
        let c = Cache::new(10).with_stale(secs(24 * 3600));
        let t0 = Instant::now();
        c.put(key(), &answer(100, ResponseCode::NoError), t0);
        let Lookup::Stale { wire, refresh } = c.get(&key(), 5, t0 + secs(500)) else {
            panic!("stale erwartet")
        };
        assert!(refresh);
        let m = Message::from_bytes(&wire).unwrap();
        assert_eq!((m.metadata.id, m.answers[0].ttl), (5, 30));
        // zweite Anfrage direkt danach: kein zweiter Refresh
        let Lookup::Stale { refresh, .. } = c.get(&key(), 5, t0 + secs(501)) else {
            panic!()
        };
        assert!(!refresh);
        // nach der Pause darf es erneut versucht werden
        let Lookup::Stale { refresh, .. } = c.get(&key(), 5, t0 + secs(540)) else {
            panic!()
        };
        assert!(refresh);
        // Frisch ersetzt den Eintrag
        c.put(key(), &answer(100, ResponseCode::NoError), t0 + secs(541));
        assert!(matches!(
            c.get(&key(), 5, t0 + secs(542)),
            Lookup::Fresh { .. }
        ));
        // jenseits des Fensters weg
        assert_eq!(
            c.get(&key(), 5, t0 + secs(541 + 100 + 24 * 3600)),
            Lookup::Miss
        );
        // ohne Stale-Fenster gibt es nichts Abgelaufenes
        let off = Cache::new(10);
        off.put(key(), &answer(100, ResponseCode::NoError), t0);
        assert_eq!(off.get(&key(), 5, t0 + secs(101)), Lookup::Miss);
    }

    #[test]
    fn prefetch_needs_last_tenth_and_two_prior_queries() {
        let c = Cache::new(10);
        let t0 = Instant::now();
        c.put(key(), &answer(100, ResponseCode::NoError), t0);
        // Letztes Zehntel, aber erst eine frühere Anfrage (die füllende) -> kein Prefetch
        let (_, p) = fresh(c.get(&key(), 1, t0 + secs(95)));
        assert!(!p);
        // Mitte der Lebenszeit: kein Prefetch, zählt aber als Anfrage
        let (_, p) = fresh(c.get(&key(), 1, t0 + secs(50)));
        assert!(!p);
        // jetzt: letztes Zehntel und zwei frühere Treffer
        let (_, p) = fresh(c.get(&key(), 1, t0 + secs(92)));
        assert!(p);
        // nur einmal gleichzeitig
        let (_, p) = fresh(c.get(&key(), 1, t0 + secs(93)));
        assert!(!p);
        c.cancel_refresh(&key());
        let (_, p) = fresh(c.get(&key(), 1, t0 + secs(94)));
        assert!(p);
    }

    #[test]
    fn evicts_stale_first_then_lru() {
        let c = Cache::new(3).with_stale(secs(1000));
        let t0 = Instant::now();
        c.put(k(0), &answer(30, ResponseCode::NoError), t0); // läuft bei 30 ab
        c.put(k(1), &answer(3000, ResponseCode::NoError), t0);
        c.put(k(2), &answer(3000, ResponseCode::NoError), t0);
        // k(1) benutzt, k(2) länger nicht -> k(2) wäre LRU; k(0) ist aber stale und geht zuerst
        let _ = c.get(&k(1), 1, t0 + secs(40));
        c.put(k(3), &answer(3000, ResponseCode::NoError), t0 + secs(41));
        assert!(!c.contains(&k(0)));
        assert!(c.contains(&k(1)) && c.contains(&k(2)) && c.contains(&k(3)));
        // jetzt nichts Abgelaufenes: LRU fliegt raus (k(2) ist seit t0 unbenutzt)
        let _ = c.get(&k(1), 1, t0 + secs(50));
        let _ = c.get(&k(3), 1, t0 + secs(51));
        c.put(k(4), &answer(3000, ResponseCode::NoError), t0 + secs(52));
        assert!(!c.contains(&k(2)));
        assert_eq!(c.len(), 3);
    }

    #[test]
    fn sichern_und_laden_mit_stale() {
        let a = Cache::new(10).with_stale(Duration::from_secs(3600));
        let t0 = Instant::now();
        a.put(key(), &answer(300, ResponseCode::NoError), t0);
        let saved = a.export(t0, 1_000);
        assert_eq!(saved.len(), 1);
        // Neustart 100 s später: noch frisch, TTL entsprechend kleiner.
        let b = Cache::new(10).with_stale(Duration::from_secs(3600));
        let t1 = Instant::now() + Duration::from_secs(1000);
        let json = serde_json::to_string(&saved).unwrap();
        let again: Vec<Saved> = serde_json::from_str(&json).unwrap();
        assert_eq!(b.import(again, t1, 1_100), 1);
        assert!(matches!(b.get(&key(), 1, t1), Lookup::Fresh { .. }));
        // Neustart 1000 s später: abgelaufen, aber Stale.
        let c2 = Cache::new(10).with_stale(Duration::from_secs(3600));
        let saved = a.export(t0, 1_000);
        assert_eq!(c2.import(saved, t1, 2_000), 1);
        assert!(matches!(c2.get(&key(), 1, t1), Lookup::Stale { .. }));
        // Zu alt: nicht geladen.
        let d = Cache::new(10).with_stale(Duration::from_secs(3600));
        let saved = a.export(t0, 1_000);
        assert_eq!(d.import(saved, t1, 1_000 + 300 + 3600 + 1), 0);
        assert!(a.needs_warm(
            &Key {
                name: "x.example".into(),
                ..key()
            },
            t0
        ));
    }

    #[test]
    fn erneuerung_an_den_zeitgrenzen() {
        let c = Cache::new(1).with_stale(secs(60));
        let t = Instant::now();
        c.put(key(), &answer(100, ResponseCode::NoError), t);
        let get = |s| c.get(&key(), 1, t + secs(s));
        assert!(!fresh(get(1)).1);
        assert!(!fresh(get(90)).1);
        assert!(fresh(get(91)).1);
        assert!(matches!(get(100), Lookup::Stale { refresh: false, .. }));
        assert!(matches!(get(121), Lookup::Stale { refresh: true, .. }));
        assert_eq!(get(160), Lookup::Miss);
    }

    #[test]
    fn typ_klasse_und_do_bit_trennen_eintraege() {
        let c = Cache::new(4);
        let t = Instant::now();
        c.put(key(), &answer(300, ResponseCode::NoError), t);
        for other in [
            Key { qtype: 28, ..key() },
            Key { qclass: 3, ..key() },
            Key {
                dnssec: true,
                ..key()
            },
        ] {
            assert_eq!(c.get(&other, 1, t), Lookup::Miss);
        }
        assert!(matches!(c.get(&key(), 1, t), Lookup::Fresh { .. }));
    }
}
