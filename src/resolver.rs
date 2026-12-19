//! Pipeline: parsen -> filtern -> Cache -> Upstream. Kennt kein HTTP.
use crate::cache::{Cache, Key};
use crate::filter::{Filter, Verdict};
use crate::geo::GeoHandle;
use crate::live::{BlockResponse, Live};
use crate::querylog::{now_secs, Event, QueryLog};
use crate::stats::Stats;
use crate::upstream::Upstream;
use arc_swap::ArcSwap;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub struct Resolver {
    pub filter: Arc<ArcSwap<Filter>>,
    pub upstream: Upstream,
    pub log: Arc<QueryLog>,
    pub cache: Arc<Cache>,
    pub live: Arc<Live>,
    pub stats: Arc<Stats>,
    pub geo: Arc<GeoHandle>,
}

/// Antwort auf eine geblockte Anfrage.
pub fn block_message(msg: &Message, q: &Query, mode: BlockResponse) -> Result<Vec<u8>, String> {
    let rcode = if mode == BlockResponse::Refused {
        ResponseCode::Refused
    } else if mode == BlockResponse::NxDomain {
        ResponseCode::NXDomain
    } else {
        ResponseCode::NoError
    };
    let mut resp = Message::error_msg(msg.id(), msg.op_code(), rcode);
    resp.set_recursion_desired(msg.recursion_desired());
    resp.set_recursion_available(true);
    resp.add_query(q.clone());
    if mode == BlockResponse::Null {
        // A -> 0.0.0.0, AAAA -> ::, alles andere: leere Antwort (NODATA)
        match q.query_type() {
            RecordType::A => {
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::UNSPECIFIED)),
                ));
            }
            RecordType::AAAA => {
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                ));
            }
            _ => {}
        }
    }
    resp.to_bytes().map_err(|e| e.to_string())
}

/// Erste A/AAAA-Adresse einer Antwort (für den Standort des Zielservers).
fn first_ip(wire: &[u8]) -> Option<IpAddr> {
    let m = Message::from_bytes(wire).ok()?;
    m.answers().iter().find_map(|r| match r.data() {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
        _ => None,
    })
}

impl Resolver {
    fn geo_record(&self, now: u64, answer: &[u8], name: &str, device: Option<&str>) {
        if self.geo.enabled() {
            if let Some(loc) = first_ip(answer).and_then(|ip| self.geo.lookup(ip)) {
                self.geo.record(now, loc, device, name);
            }
        }
    }

    /// Wire-Bytes rein, Wire-Bytes raus. `Err` = Anfrage unbrauchbar (-> HTTP 400/502).
    pub async fn handle(&self, wire: &[u8], device: Option<&str>) -> Result<Vec<u8>, String> {
        self.handle_from(wire, device, None).await
    }

    /// Wie `handle`, mit der Adresse des Clients. Sie wird nie gespeichert, nur für den Standort des Geräts
    /// nachgeschlagen, und nur wenn das Log an ist.
    pub async fn handle_from(
        &self,
        wire: &[u8],
        device: Option<&str>,
        client: Option<IpAddr>,
    ) -> Result<Vec<u8>, String> {
        let msg = Message::from_bytes(wire).map_err(|e| format!("bad query: {e}"))?;
        if msg.message_type() != MessageType::Query || msg.op_code() != OpCode::Query {
            return Err("not a query".into());
        }
        let Some(q) = msg.queries().first() else {
            return Err("no question".into());
        };
        let name = q
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if self.geo.enabled() && self.log.mode() != crate::querylog::LogMode::Aus {
            self.geo.note_client(now_secs(), device, client);
        }
        let verdict = self.filter.load().check(&name);
        let blocked = matches!(verdict, Verdict::Denied | Verdict::Listed);
        let now = now_secs();
        self.log.record(Event {
            ts: now,
            device: device.map(str::to_string),
            qname: name.clone(),
            qtype: q.query_type().to_string(),
            blocked,
            reason: match verdict {
                Verdict::Allowed => "regel-allow",
                Verdict::Denied => "regel-deny",
                Verdict::Listed => "liste",
                Verdict::Pass => "",
            },
        });
        if blocked {
            self.stats.record(now, device, &name, true, false);
            return block_message(&msg, q, self.live.block_response());
        }
        let key = Key {
            name: name.clone(),
            qtype: u16::from(q.query_type()),
            qclass: u16::from(q.query_class()),
        };
        if let Some(hit) = self.cache.get(&key, msg.id(), std::time::Instant::now()) {
            self.stats.record(now, device, &name, false, true);
            self.geo_record(now, &hit, &name, device);
            return Ok(hit);
        }
        match self.upstream.query(wire.to_vec()).await {
            Ok(out) => {
                self.stats.record(now, device, &name, false, false);
                self.geo_record(now, &out, &name, device);
                self.cache.put(key, &out, std::time::Instant::now());
                Ok(out)
            }
            Err(e) => {
                self.stats.record(now, device, &name, false, false);
                self.stats.record_upstream_error(now);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::Name;
    use std::str::FromStr;

    fn query(t: RecordType) -> (Message, Query) {
        let q = Query::query(Name::from_str("ads.example.com.").unwrap(), t);
        let mut m = Message::new();
        m.set_id(9);
        m.add_query(q.clone());
        (m, q)
    }

    #[test]
    fn block_responses() {
        let (m, q) = query(RecordType::A);
        let r =
            Message::from_bytes(&block_message(&m, &q, BlockResponse::NxDomain).unwrap()).unwrap();
        assert_eq!(
            (r.id(), r.response_code(), r.answers().len()),
            (9, ResponseCode::NXDomain, 0)
        );
        let r =
            Message::from_bytes(&block_message(&m, &q, BlockResponse::Refused).unwrap()).unwrap();
        assert_eq!(r.response_code(), ResponseCode::Refused);
        let r = Message::from_bytes(&block_message(&m, &q, BlockResponse::Null).unwrap()).unwrap();
        assert_eq!(r.response_code(), ResponseCode::NoError);
        assert_eq!(
            first_ip(&r.to_bytes().unwrap()),
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        let (m6, q6) = query(RecordType::AAAA);
        let r =
            Message::from_bytes(&block_message(&m6, &q6, BlockResponse::Null).unwrap()).unwrap();
        assert_eq!(
            first_ip(&r.to_bytes().unwrap()),
            Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        );
        let (mt, qt) = query(RecordType::TXT);
        let r =
            Message::from_bytes(&block_message(&mt, &qt, BlockResponse::Null).unwrap()).unwrap();
        assert!(r.answers().is_empty());
    }
}
