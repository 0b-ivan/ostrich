//! Gemeinsamer Antwort-Cache mit fester Obergrenze. Der Filter läuft davor: Geblocktes erreicht den Cache nie.
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MIN_TTL: u32 = 10;
const MAX_TTL: u32 = 6 * 3600;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

struct Entry {
    wire: Vec<u8>,
    stored: Instant,
    ttl: u32,
}

pub struct Cache {
    cap: usize,
    map: Mutex<HashMap<Key, Entry>>,
}

impl Cache {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            map: Mutex::new(HashMap::new()),
        }
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Treffer: Antwort mit der ID der Anfrage und um die Standzeit verringerten TTLs.
    pub fn get(&self, key: &Key, id: u16, now: Instant) -> Option<Vec<u8>> {
        let (wire, age) = {
            let mut g = self.map.lock().unwrap();
            let e = g.get(key)?;
            let age = now.saturating_duration_since(e.stored);
            if age >= Duration::from_secs(e.ttl as u64) {
                g.remove(key);
                return None;
            }
            (e.wire.clone(), age.as_secs() as u32)
        };
        let mut m = Message::from_bytes(&wire).ok()?;
        m.set_id(id);
        age_records(m.answers_mut(), age);
        age_records(m.name_servers_mut(), age);
        age_records(m.additionals_mut(), age);
        m.to_bytes().ok()
    }

    /// Nur NOERROR und NXDOMAIN werden gespeichert; TTL = kleinste Record-TTL, begrenzt auf 10 s bis 6 Std.
    pub fn put(&self, key: Key, wire: &[u8], now: Instant) {
        let Ok(m) = Message::from_bytes(wire) else {
            return;
        };
        if !matches!(
            m.response_code(),
            ResponseCode::NoError | ResponseCode::NXDomain
        ) || m.truncated()
        {
            return;
        }
        let ttl = m
            .answers()
            .iter()
            .chain(m.name_servers())
            .filter(|r| r.record_type() != hickory_proto::rr::RecordType::OPT)
            .map(|r| r.ttl())
            .min();
        let Some(ttl) = ttl else { return };
        let ttl = ttl.clamp(MIN_TTL, MAX_TTL);
        let mut g = self.map.lock().unwrap();
        if g.len() >= self.cap && !g.contains_key(&key) {
            g.retain(|_, e| {
                now.saturating_duration_since(e.stored) < Duration::from_secs(e.ttl as u64)
            });
            if g.len() >= self.cap {
                // Ältesten Eintrag verdrängen.
                if let Some(old) = g
                    .iter()
                    .min_by_key(|(_, e)| e.stored)
                    .map(|(k, _)| k.clone())
                {
                    g.remove(&old);
                }
            }
        }
        g.insert(
            key,
            Entry {
                wire: wire.to_vec(),
                stored: now,
                ttl,
            },
        );
    }
}

/// TTLs um die Standzeit verringern. OPT-Pseudo-Records tragen Flags statt TTL und bleiben unberührt.
fn age_records(rs: &mut [hickory_proto::rr::Record], age: u32) {
    for r in rs
        .iter_mut()
        .filter(|r| r.record_type() != hickory_proto::rr::RecordType::OPT)
    {
        r.set_ttl(r.ttl().saturating_sub(age));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::{rdata::A, Name, RData, Record, RecordType};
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
        }
    }

    #[test]
    fn hit_sets_id_and_ages_ttl_then_expires() {
        let c = Cache::new(10);
        let t0 = Instant::now();
        c.put(key(), &answer(100, ResponseCode::NoError), t0);
        let r = c.get(&key(), 0xBEEF, t0 + Duration::from_secs(30)).unwrap();
        let m = Message::from_bytes(&r).unwrap();
        assert_eq!(m.id(), 0xBEEF);
        assert_eq!(m.answers()[0].ttl(), 70);
        assert!(c.get(&key(), 1, t0 + Duration::from_secs(100)).is_none());
        assert!(c.is_empty());
    }

    #[test]
    fn skips_servfail_and_bounds_size() {
        let c = Cache::new(2);
        let t0 = Instant::now();
        c.put(key(), &answer(0, ResponseCode::ServFail), t0);
        assert!(c.is_empty());
        for i in 0..5 {
            let k = Key {
                name: format!("n{i}.example.com"),
                qtype: 1,
                qclass: 1,
            };
            c.put(
                k,
                &answer(60, ResponseCode::NoError),
                t0 + Duration::from_secs(i),
            );
        }
        assert_eq!(c.len(), 2);
        // zu kleine TTL wird auf 10 s angehoben
        c.put(key(), &answer(1, ResponseCode::NoError), t0);
        assert!(c.get(&key(), 1, t0 + Duration::from_secs(9)).is_some());
    }
}
