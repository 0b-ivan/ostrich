//! Pipeline: parsen -> filtern -> Upstream. Kennt kein HTTP.
use crate::cache::{Cache, Key};
use crate::filter::{Filter, Verdict};
use crate::querylog::{now_secs, Event, QueryLog};
use crate::upstream::Upstream;
use arc_swap::ArcSwap;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use std::sync::Arc;

pub struct Resolver {
    pub filter: Arc<ArcSwap<Filter>>,
    pub upstream: Upstream,
    pub log: Arc<QueryLog>,
    pub cache: Arc<Cache>,
}

impl Resolver {
    /// Wire-Bytes rein, Wire-Bytes raus. `Err` = Anfrage unbrauchbar (-> HTTP 400/502).
    pub async fn handle(&self, wire: &[u8], device: Option<&str>) -> Result<Vec<u8>, String> {
        let msg = Message::from_bytes(wire).map_err(|e| format!("bad query: {e}"))?;
        if msg.message_type() != MessageType::Query || msg.op_code() != OpCode::Query {
            return Err("not a query".into());
        }
        let Some(q) = msg.queries().first() else {
            return Err("no question".into());
        };
        let name = q.name().to_ascii();
        let verdict = self.filter.load().check(&name);
        let blocked = matches!(verdict, Verdict::Denied | Verdict::Listed);
        self.log.record(Event {
            ts: now_secs(),
            device: device.map(str::to_string),
            qname: name.trim_end_matches('.').to_ascii_lowercase(),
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
            let mut resp = Message::error_msg(msg.id(), msg.op_code(), ResponseCode::NXDomain);
            resp.set_recursion_desired(msg.recursion_desired());
            resp.set_recursion_available(true);
            resp.add_query(q.clone());
            return resp.to_bytes().map_err(|e| e.to_string());
        }
        let key = Key {
            name: name.trim_end_matches('.').to_ascii_lowercase(),
            qtype: u16::from(q.query_type()),
            qclass: u16::from(q.query_class()),
        };
        if let Some(hit) = self.cache.get(&key, msg.id(), std::time::Instant::now()) {
            return Ok(hit);
        }
        let out = self.upstream.query(wire.to_vec()).await?;
        self.cache.put(key, &out, std::time::Instant::now());
        // Upstream sieht ID und Flags des Clients; die Antwort trägt dieselbe ID.
        Ok(out)
    }
}
