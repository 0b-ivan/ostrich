//! Pipeline: parsen -> filtern -> Cache -> Upstream. Kennt kein HTTP.
use crate::cache::{Cache, Key, Lookup};
use crate::filter::Verdict;
use crate::geo::GeoHandle;
use crate::inspect::check_answer;
use crate::live::{BlockResponse, Live};
use crate::profiles::{Compiled, Profiles};
use crate::querylog::{Detail, Event, QueryLog, now_secs};
use crate::stats::Stats;
use crate::upstream::Upstream;
use arc_swap::ArcSwap;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub struct Resolver {
    pub profiles: Arc<ArcSwap<Profiles>>,
    pub upstream: Upstream,
    pub log: Arc<QueryLog>,
    pub cache: Arc<Cache>,
    pub live: Arc<Live>,
    pub stats: Arc<Stats>,
    pub geo: Arc<GeoHandle>,
    /// Proxys, deren X-Forwarded-For gilt.
    pub trusted_proxies: crate::acl::Acl,
    /// Begrenzt gleichzeitige Erneuerungen im Hintergrund.
    pub prefetch: Arc<tokio::sync::Semaphore>,
    pub rate: crate::ratelimit::RateLimit,
    /// Letztes Ergebnis der Ende-zu-Ende-Prüfung (`check`).
    pub check_memo: CheckMemo,
}

/// So lange gilt ein Ergebnis von `Resolver::check`.
pub const CHECK_KEEP: std::time::Duration = std::time::Duration::from_secs(10);

/// Merkt das letzte Ergebnis der Ende-zu-Ende-Prüfung kurz, damit häufiges Abfragen nichts kostet.
#[derive(Default)]
pub struct CheckMemo(std::sync::Mutex<Option<(std::time::Instant, Result<u32, String>)>>);

impl CheckMemo {
    fn fresh(&self, now: std::time::Instant) -> Option<Result<u32, String>> {
        let g = self.0.lock().unwrap();
        g.as_ref()
            .filter(|(at, _)| now.saturating_duration_since(*at) < CHECK_KEEP)
            .map(|(_, r)| r.clone())
    }

    fn put(&self, now: std::time::Instant, r: Result<u32, String>) {
        *self.0.lock().unwrap() = Some((now, r));
    }
}

fn refused(msg: &Message, q: &Query) -> Result<Vec<u8>, String> {
    block_message(msg, q, BlockResponse::Refused)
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
    let mut resp = Message::error_msg(msg.metadata.id, msg.metadata.op_code, rcode);
    resp.metadata.recursion_desired = msg.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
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

/// Anfrage an den Upstream: Frage, ID, RD und das DO-Bit des Clients, sonst nichts. Alle EDNS-Optionen des
/// Clients (Client-Subnetz, Cookie, Padding, Keepalive …) werden nicht weitergegeben: Sie würden Angaben über den
/// Client an den Upstream tragen und ihre Antwort stünde danach im gemeinsamen Cache.
fn upstream_query(msg: &Message, q: &Query) -> Result<Vec<u8>, String> {
    let mut out = Message::new(msg.metadata.id, MessageType::Query, OpCode::Query);
    out.metadata.recursion_desired = msg.metadata.recursion_desired;
    out.add_query(q.clone());
    if let Some(e) = &msg.edns {
        let mut n = hickory_proto::op::Edns::new();
        n.set_dnssec_ok(e.flags().dnssec_ok);
        n.set_max_payload(1232);
        out.edns = Some(n);
    }
    out.to_bytes().map_err(|e| e.to_string())
}

/// Erste A/AAAA-Adresse einer Antwort (für den Standort des Zielservers).
fn first_ip(wire: &[u8]) -> Option<IpAddr> {
    let m = Message::from_bytes(wire).ok()?;
    m.answers.iter().find_map(|r| match &r.data {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
        _ => None,
    })
}

/// Alle Adressen einer Antwort (A und AAAA).
fn answer_ips(wire: &[u8]) -> Vec<IpAddr> {
    let Ok(m) = Message::from_bytes(wire) else {
        return vec![];
    };
    m.answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })
        .collect()
}

/// Land der ersten Adresse einer Antwort, die in `blocked` liegt. `Allowed` (Allow-Regel) sperrt nie.
fn geo_country(
    geo: &GeoHandle,
    blocked: &[crate::geo::Cc],
    verdict: Verdict,
    wire: &[u8],
) -> Option<String> {
    if blocked.is_empty() || verdict == Verdict::Allowed || !geo.enabled() {
        return None;
    }
    answer_ips(wire)
        .into_iter()
        .filter(|ip| crate::geo::is_public(*ip))
        .find_map(|ip| {
            let loc = geo.lookup(ip)?;
            blocked.contains(&loc.cc).then(|| loc.cc_str().to_string())
        })
}

/// Kurzfassung einer Antwort für die Detailansicht: Antwortcode, kleinste TTL, Adressen und CNAMEs.
fn describe(wire: &[u8]) -> (&'static str, u32, String) {
    let Ok(m) = Message::from_bytes(wire) else {
        return ("", 0, String::new());
    };
    let mut parts: Vec<String> = vec![];
    let mut ttl = u32::MAX;
    for r in m.answers {
        let s = match &r.data {
            RData::A(a) => a.0.to_string(),
            RData::AAAA(a) => a.0.to_string(),
            RData::CNAME(c) => format!("CNAME {}", c.0.to_ascii().trim_end_matches('.')),
            _ => continue,
        };
        ttl = ttl.min(r.ttl);
        if parts.len() < 6 {
            parts.push(s);
        }
    }
    let mut answer = parts.join(", ");
    if answer.len() > 200 {
        answer.truncate(200);
    }
    (
        m.metadata.response_code.to_str(),
        if ttl == u32::MAX { 0 } else { ttl },
        answer,
    )
}

impl Resolver {
    fn geo_record(&self, now: u64, answer: &[u8], name: &str, device: Option<&str>, cached: bool) {
        if self.geo.enabled()
            && let Some(loc) = first_ip(answer).and_then(|ip| self.geo.lookup(ip))
        {
            self.geo.record(now, loc, device, name, cached);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn log_event(
        &self,
        ts: u64,
        device: Option<&str>,
        name: &str,
        qtype: RecordType,
        blocked: bool,
        reason: &'static str,
        detail: Detail,
    ) {
        crate::anomaly::observe(device, name, detail.rcode, blocked);
        self.log.record(Event {
            ts,
            device: device.map(str::to_string),
            qname: name.to_string(),
            qtype: qtype.to_string(),
            blocked,
            reason,
            detail,
        });
    }

    /// Detail für eine gelieferte Antwort (Quelle, Dauer, Antwortinhalt, Ort der ersten Adresse).
    fn answer_detail(
        &self,
        proto: &'static str,
        src: &'static str,
        ms: u32,
        wire: &[u8],
    ) -> Detail {
        let (rcode, ttl, answer) = describe(wire);
        let place = if self.geo.enabled() {
            first_ip(wire)
                .and_then(|ip| self.geo.lookup(ip))
                .map(|l| format!("{}, {}", l.label(), l.cc_str()))
                .unwrap_or_default()
        } else {
            String::new()
        };
        Detail {
            proto,
            src,
            ms,
            ttl,
            rcode,
            answer,
            place,
            ..Default::default()
        }
    }

    /// Antwort prüfen (CNAME-Kette, HTTPS/SVCB-Ziele, Rebinding). `Some(Grund)` = verwerfen.
    fn inspect(wire: &[u8], name: &str, prof: &Compiled) -> Option<&'static str> {
        let m = Message::from_bytes(wire).ok()?;
        check_answer(&m, name, &prof.filter, &prof.policy)
    }

    /// Frage an die Upstreams des Profils. Mit eigenem Upstream: er, dann der eigene Fallback, dann der Server.
    /// Ohne: der Server, dann der eigene Fallback.
    /// Ländersperre nach Serverstandort: Liegt eine Adresse der Antwort in einem gesperrten Land? Das Profil prüft
    /// bei jeder Auslieferung selbst, auch bei Cache-Treffern. Der Cache bleibt für alle gleich. Ohne geladene
    /// Standort-Datenbank gibt es keinen Treffer (die Sperre nach Endung wirkt trotzdem).
    fn geo_hit(&self, prof: &Compiled, verdict: Verdict, wire: &[u8]) -> Option<String> {
        geo_country(&self.geo, &prof.geo, verdict, wire)
    }

    async fn ask_upstream(&self, prof: &Compiled, wire: Vec<u8>) -> Result<Vec<u8>, String> {
        let own: Vec<&str> = prof.upstream.iter().map(|(_, u)| u.as_str()).collect();
        let fb: Vec<&str> = prof.fallback.as_deref().into_iter().collect();
        if own.is_empty() {
            self.upstream.query_via(&[], &fb, wire).await
        } else {
            let chain: Vec<&str> = own.into_iter().chain(fb).collect();
            self.upstream.query_via(&chain, &[], wire).await
        }
    }

    /// Ende-zu-Ende-Prüfung für die Überwachung: löst `example.com` über die Upstream-Kette des Standardprofils
    /// auf (am Cache vorbei, ohne Log und Statistik) und prüft die Antwort wie jede andere. Das Ergebnis gilt
    /// kurz (`CHECK_KEEP`), damit ein Dauerabfrager den Upstream nicht belastet. `Ok` = Dauer in ms.
    pub async fn check(&self) -> Result<u32, String> {
        if let Some(r) = self.check_memo.fresh(std::time::Instant::now()) {
            return r;
        }
        let r = self.check_now().await;
        self.check_memo.put(std::time::Instant::now(), r.clone());
        r
    }

    async fn check_now(&self) -> Result<u32, String> {
        const NAME: &str = "example.com";
        let prof = self.profiles.load().default_profile().clone();
        let wire = crate::upstream::name_query(NAME).ok_or("ungültiger Name")?;
        let id = [wire[0], wire[1]];
        let t0 = std::time::Instant::now();
        let out = self.ask_upstream(&prof, wire).await?;
        let ms = t0.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
        let m = Message::from_bytes(&out).map_err(|e| format!("Antwort unlesbar: {e}"))?;
        if m.metadata.id.to_be_bytes() != id || m.metadata.message_type != MessageType::Response {
            return Err("Antwort passt nicht zur Frage".into());
        }
        if m.metadata.response_code != ResponseCode::NoError || m.answers.is_empty() {
            return Err(format!(
                "Antwort ohne Adresse ({})",
                m.metadata.response_code
            ));
        }
        if let Some(why) = Self::inspect(&out, NAME, &prof) {
            return Err(format!("Antwortprüfung verwirft die Antwort ({why})"));
        }
        Ok(ms)
    }

    /// Wire-Bytes rein, Wire-Bytes raus. `Err` = Anfrage unbrauchbar (-> HTTP 400/502).
    pub async fn handle(
        self: &Arc<Self>,
        wire: &[u8],
        device: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        self.handle_from(wire, device, None, "").await
    }

    /// Wie `handle`, mit der Adresse des Clients. Sie wird nie gespeichert, nur für den Standort des Geräts
    /// nachgeschlagen, und nur wenn das Log an ist.
    pub async fn handle_from(
        self: &Arc<Self>,
        wire: &[u8],
        device: Option<&str>,
        client: Option<IpAddr>,
        proto: &'static str,
    ) -> Result<Vec<u8>, String> {
        let t0 = std::time::Instant::now();
        let msg = Message::from_bytes(wire).map_err(|e| format!("bad query: {e}"))?;
        if msg.metadata.message_type != MessageType::Query || msg.metadata.op_code != OpCode::Query
        {
            return Err("not a query".into());
        }
        let Some(q) = msg.queries.first() else {
            return Err("no question".into());
        };
        let name = q
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if let Err(n) = self.rate.check(client, device, std::time::Instant::now()) {
            // Nur gelegentlich ins Log, sonst füllt ein Flut-Client das Log.
            if n % 1000 == 1 {
                let detail = Detail {
                    proto,
                    src: "grenze",
                    ..Default::default()
                };
                self.log_event(
                    now_secs(),
                    device,
                    &name,
                    q.query_type(),
                    true,
                    "rate-limit",
                    detail,
                );
            }
            return refused(&msg, q);
        }
        if self.geo.enabled() && self.log.mode() != crate::querylog::LogMode::Aus {
            self.geo.note_client(now_secs(), device, client);
        }
        let profiles = self.profiles.load();
        let prof = profiles.for_device(device).clone();
        let verdict = prof.filter.check(&name);
        let now = now_secs();
        let qt = q.query_type();
        if matches!(verdict, Verdict::Denied | Verdict::Listed) {
            let why = if verdict == Verdict::Denied {
                "regel-deny"
            } else {
                "liste"
            };
            let list = if verdict == Verdict::Listed {
                prof.filter
                    .block_label(&name)
                    .map(|l| l.to_string())
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let detail = Detail {
                proto,
                src: "filter",
                list,
                ..Default::default()
            };
            self.log_event(now, device, &name, qt, true, why, detail);
            self.stats.record(now, device, proto, &name, true, false);
            if verdict == Verdict::Listed
                && prof.filter.block_kind(&name) == crate::filter::Kind::Werbung
            {
                self.stats.note_ads(now, device, &prof.id);
            }
            return block_message(&msg, q, self.live.block_response());
        }
        if matches!(qt, RecordType::A | RecordType::AAAA | RecordType::HTTPS)
            && let Some(target) = crate::safesearch::target(&name, &prof.safe)
        {
            let out = self.safe_answer(&msg, q, target, qt).await;
            let detail = Detail {
                proto,
                src: "sichere suche",
                answer: format!("→ {target}"),
                ..Default::default()
            };
            self.log_event(now, device, &name, qt, false, "sichere-suche", detail);
            self.stats.record(now, device, proto, &name, false, true);
            return out;
        }
        if prof.policy.idn && verdict != Verdict::Allowed && crate::inspect::idn_homograph(&name) {
            let detail = Detail {
                proto,
                src: "idn-prüfung",
                ..Default::default()
            };
            self.log_event(now, device, &name, qt, true, "idn-homograph", detail);
            self.stats.record(now, device, proto, &name, true, false);
            return block_message(&msg, q, self.live.block_response());
        }
        let ok_reason = if verdict == Verdict::Allowed {
            "regel-allow"
        } else {
            ""
        };
        let key = Key {
            name: name.clone(),
            qtype: u16::from(qt),
            qclass: u16::from(q.query_class()),
            dnssec: msg.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
            up: prof.upstream.as_ref().map_or(0, |(n, _)| *n),
        };
        let looked = self
            .cache
            .get(&key, msg.metadata.id, std::time::Instant::now());
        let (hit, bg, stale) = match looked {
            Lookup::Fresh { wire, prefetch } => (Some(wire), prefetch, false),
            Lookup::Stale { wire, refresh } => (Some(wire), refresh, true),
            Lookup::Miss => (None, false, false),
        };
        if let Some(hit) = hit {
            if let Some(cc) = self.geo_hit(&prof, verdict, &hit) {
                return self.geo_block(&msg, q, now, device, &name, proto, &cc);
            }
            if let Some(why) = Self::inspect(&hit, &name, &prof) {
                let detail = Detail {
                    proto,
                    src: "antwortprüfung",
                    ..Default::default()
                };
                self.log_event(now, device, &name, qt, true, why, detail);
                self.stats.record(now, device, proto, &name, true, false);
                return block_message(&msg, q, self.live.block_response());
            }
            let detail = self.answer_detail(
                proto,
                if stale { "cache-veraltet" } else { "cache" },
                0,
                &hit,
            );
            self.log_event(now, device, &name, qt, false, ok_reason, detail);
            self.stats.record(now, device, proto, &name, false, true);
            if stale {
                self.stats.record_stale(now);
            }
            self.geo_record(now, &hit, &name, device, true);
            if bg {
                self.spawn_refresh(key, !stale);
            }
            self.stats
                .record_time(now, device, true, t0.elapsed().as_micros() as u64);
            return Ok(hit);
        }
        let started = std::time::Instant::now();
        let upstream = match upstream_query(&msg, q) {
            Ok(bytes) => self.ask_upstream(&prof, bytes).await,
            Err(e) => Err(e),
        };
        let ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        match upstream {
            Ok(out) => {
                if let Some(why) = Self::inspect(&out, &name, &prof) {
                    let detail = Detail {
                        proto,
                        src: "antwortprüfung",
                        ms,
                        ..Default::default()
                    };
                    self.log_event(now, device, &name, qt, true, why, detail);
                    self.stats.record(now, device, proto, &name, true, false);
                    return block_message(&msg, q, self.live.block_response());
                }
                if let Some(cc) = self.geo_hit(&prof, verdict, &out) {
                    // Die Antwort selbst ist gut und bleibt für alle im Cache, nur dieses Profil bekommt sie nicht.
                    self.cache.put(key, &out, std::time::Instant::now());
                    return self.geo_block(&msg, q, now, device, &name, proto, &cc);
                }
                let detail = self.answer_detail(proto, "upstream", ms, &out);
                self.log_event(now, device, &name, qt, false, ok_reason, detail);
                self.stats.record(now, device, proto, &name, false, false);
                self.stats
                    .record_time(now, device, false, started.elapsed().as_micros() as u64);
                self.geo_record(now, &out, &name, device, false);
                self.cache.put(key, &out, std::time::Instant::now());
                Ok(out)
            }
            Err(e) => {
                let detail = Detail {
                    proto,
                    src: "upstream-fehler",
                    ms,
                    ..Default::default()
                };
                self.log_event(now, device, &name, qt, false, ok_reason, detail);
                self.stats.record(now, device, proto, &name, false, false);
                self.stats.record_upstream_error(now);
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn geo_block(
        &self,
        msg: &Message,
        q: &hickory_proto::op::Query,
        now: u64,
        device: Option<&str>,
        name: &str,
        proto: &'static str,
        cc: &str,
    ) -> Result<Vec<u8>, String> {
        let detail = Detail {
            proto,
            src: "länder-sperre",
            list: format!("Land: {cc}"),
            ..Default::default()
        };
        self.log_event(now, device, name, q.query_type(), true, "land", detail);
        self.stats.record(now, device, proto, name, true, false);
        block_message(msg, q, self.live.block_response())
    }

    /// Sichere Suche: Antwort mit CNAME auf `target` und dessen Adressen. HTTPS-Anfragen bekommen eine leere
    /// Antwort, damit der Client die Adressen aus der CNAME-Kette nimmt.
    async fn safe_answer(
        &self,
        msg: &Message,
        q: &Query,
        target: &str,
        qt: RecordType,
    ) -> Result<Vec<u8>, String> {
        let mut resp =
            Message::error_msg(msg.metadata.id, msg.metadata.op_code, ResponseCode::NoError);
        resp.metadata.recursion_desired = msg.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.add_query(q.clone());
        if qt != RecordType::HTTPS {
            let tname = Name::from_ascii(target).map_err(|e| e.to_string())?;
            let key = Key {
                name: target.to_string(),
                qtype: u16::from(qt),
                qclass: 1,
                dnssec: false,
                up: 0,
            };
            let wire = match self
                .cache
                .get(&key, msg.metadata.id, std::time::Instant::now())
            {
                Lookup::Fresh { wire, .. } | Lookup::Stale { wire, .. } => wire,
                Lookup::Miss => {
                    let mut tq = Message::new(0, MessageType::Query, OpCode::Query);
                    tq.metadata.id = msg.metadata.id;
                    tq.metadata.recursion_desired = true;
                    tq.add_query(Query::query(tname.clone(), qt));
                    let bytes = tq.to_bytes().map_err(|e| e.to_string())?;
                    let out = self.upstream.query(bytes).await?;
                    self.cache.put(key, &out, std::time::Instant::now());
                    out
                }
            };
            let t = Message::from_bytes(&wire).map_err(|e| e.to_string())?;
            resp.metadata.response_code = t.metadata.response_code;
            resp.add_answer(Record::from_rdata(
                q.name().clone(),
                300,
                RData::CNAME(hickory_proto::rr::rdata::CNAME(tname)),
            ));
            for r in t.answers {
                resp.add_answer(r.clone());
            }
        }
        resp.to_bytes().map_err(|e| e.to_string())
    }

    /// Beliebte Namen vorab auflösen (A, AAAA, HTTPS), gedrosselt: höchstens 4 Anfragen gleichzeitig und
    /// eine neue alle 25 ms. Geblocktes wird übersprungen, Frisches auch. Es wird nichts geloggt oder gezählt.
    pub async fn preheat(self: &Arc<Self>, names: Vec<String>) -> usize {
        let limit = Arc::new(tokio::sync::Semaphore::new(4));
        let mut started = 0;
        for name in names {
            if matches!(
                self.profiles.load().default_profile().filter.check(&name),
                Verdict::Denied | Verdict::Listed
            ) {
                continue;
            }
            for qtype in [1u16, 28, 65] {
                let key = Key {
                    name: name.clone(),
                    qtype,
                    qclass: 1,
                    dnssec: false,
                    up: 0,
                };
                if !self.cache.needs_warm(&key, std::time::Instant::now()) {
                    continue;
                }
                let Ok(permit) = limit.clone().acquire_owned().await else {
                    return started;
                };
                let me = self.clone();
                started += 1;
                tokio::spawn(async move {
                    let _permit = permit;
                    me.refresh(key, false).await;
                });
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        }
        started
    }

    /// Eintrag im Hintergrund erneuern. Höchstens `prefetch_max` gleichzeitig; ist kein Platz frei,
    /// wird die Markierung gelöscht und der nächste Treffer versucht es erneut.
    fn spawn_refresh(self: &Arc<Self>, key: Key, count_prefetch: bool) {
        let Ok(permit) = self.prefetch.clone().try_acquire_owned() else {
            self.cache.cancel_refresh(&key);
            return;
        };
        let me = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            me.refresh(key, count_prefetch).await;
        });
    }

    async fn refresh(&self, key: Key, count_prefetch: bool) {
        let Ok(name) = Name::from_ascii(format!("{}.", key.name)) else {
            return;
        };
        let mut q = Message::new(0, MessageType::Query, OpCode::Query);
        q.metadata.id = (now_secs() as u16) ^ (std::process::id() as u16);
        q.metadata.message_type = MessageType::Query;
        q.metadata.op_code = OpCode::Query;
        q.metadata.recursion_desired = true;
        let mut query = Query::query(name, RecordType::from(key.qtype));
        query.set_query_class(DNSClass::from(key.qclass));
        q.add_query(query);
        if key.dnssec {
            let e = q.edns.get_or_insert_with(hickory_proto::op::Edns::new);
            e.set_dnssec_ok(true);
            e.set_max_payload(1232);
        }
        let Ok(wire) = q.to_bytes() else { return };
        let now = now_secs();
        let via = key
            .up
            .checked_sub(1)
            .and_then(|i| crate::views::UPSTREAM_PRESETS.get(i as usize))
            .map(|(_, u)| *u);
        let chain: Vec<&str> = via.into_iter().collect();
        match self.upstream.query_via(&chain, &[], wire).await {
            Ok(out) => {
                let prof = self.profiles.load().default_profile().clone();
                if Self::inspect(&out, &key.name, &prof).is_none() {
                    self.cache.put(key, &out, std::time::Instant::now());
                    if count_prefetch {
                        self.stats.record_prefetch(now);
                    }
                }
            }
            Err(_) => self.stats.record_refresh_error(now),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pruefergebnis_gilt_kurz() {
        let m = CheckMemo::default();
        let t = std::time::Instant::now();
        assert!(m.fresh(t).is_none());
        m.put(t, Ok(12));
        assert_eq!(m.fresh(t + std::time::Duration::from_secs(9)), Some(Ok(12)));
        assert!(m.fresh(t + CHECK_KEEP).is_none());
        m.put(t, Err("x".into()));
        assert_eq!(m.fresh(t), Some(Err("x".into())));
    }
    use hickory_proto::rr::Name;
    use std::str::FromStr;

    fn query(t: RecordType) -> (Message, Query) {
        let q = Query::query(Name::from_str("ads.example.com.").unwrap(), t);
        let mut m = Message::new(0, MessageType::Query, OpCode::Query);
        m.metadata.id = 9;
        m.add_query(q.clone());
        (m, q)
    }

    fn answer_with(ip: Ipv4Addr) -> Vec<u8> {
        use hickory_proto::rr::{Record, rdata::A};
        let (m, q) = query(RecordType::A);
        let mut r = Message::response(m.metadata.id, OpCode::Query);
        r.add_query(q.clone());
        r.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(ip))));
        r.to_bytes().unwrap()
    }

    #[test]
    fn laendersperre_nach_standort() {
        let geo = GeoHandle::new(true);
        geo.install(crate::geo::db::GeoDb::parse(
            "1.2.3.0,1.2.3.255,AS,RU,Moskau,Moskau,55.7,37.6\n5.6.7.0,5.6.7.255,EU,DE,Hessen,Frankfurt,50.1,8.6\n"
                .as_bytes(),
        ));
        let ru = answer_with(Ipv4Addr::new(1, 2, 3, 4));
        let de = answer_with(Ipv4Addr::new(5, 6, 7, 8));
        let block = [*b"RU"];
        assert_eq!(
            geo_country(&geo, &block, Verdict::Pass, &ru).as_deref(),
            Some("RU")
        );
        assert_eq!(geo_country(&geo, &block, Verdict::Pass, &de), None);
        // Allow-Regel gewinnt, ohne Sperrliste und ohne Standort-Datenbank gibt es keinen Treffer.
        assert_eq!(geo_country(&geo, &block, Verdict::Allowed, &ru), None);
        assert_eq!(geo_country(&geo, &[], Verdict::Pass, &ru), None);
        assert_eq!(
            geo_country(&GeoHandle::new(true), &block, Verdict::Pass, &ru),
            None
        );
    }

    #[test]
    fn block_responses() {
        let (m, q) = query(RecordType::A);
        let r =
            Message::from_bytes(&block_message(&m, &q, BlockResponse::NxDomain).unwrap()).unwrap();
        assert_eq!(
            (r.metadata.id, r.metadata.response_code, r.answers.len()),
            (9, ResponseCode::NXDomain, 0)
        );
        let r =
            Message::from_bytes(&block_message(&m, &q, BlockResponse::Refused).unwrap()).unwrap();
        assert_eq!(r.metadata.response_code, ResponseCode::Refused);
        let r = Message::from_bytes(&block_message(&m, &q, BlockResponse::Null).unwrap()).unwrap();
        assert_eq!(r.metadata.response_code, ResponseCode::NoError);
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
        assert!(r.answers.is_empty());
    }

    #[test]
    fn upstream_anfrage_ohne_edns_optionen_des_clients() {
        use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
        let (mut m, q) = query(RecordType::A);
        m.metadata.recursion_desired = true;
        let mut e = hickory_proto::op::Edns::new();
        e.set_dnssec_ok(true);
        e.set_max_payload(4096);
        // Client-Subnetz (Code 8) mit 192.0.2.0/24
        e.options_mut()
            .insert(EdnsOption::Unknown(8, vec![0, 1, 24, 0, 192, 0, 2]));
        m.edns = Some(e);
        let wire = upstream_query(&m, &q).unwrap();
        let r = Message::from_bytes(&wire).unwrap();
        assert_eq!(r.metadata.id, 9);
        assert!(r.metadata.recursion_desired);
        assert_eq!(r.queries.len(), 1);
        let e = r.edns.expect("EDNS bleibt für das DO-Bit");
        assert!(e.flags().dnssec_ok);
        assert_eq!(e.max_payload(), 1232);
        assert!(e.option(EdnsCode::Subnet).is_none());
        assert!(e.options().as_ref().is_empty(), "keine Optionen");
        // Ohne EDNS beim Client auch keins zum Upstream.
        let (m2, q2) = query(RecordType::A);
        assert!(
            Message::from_bytes(&upstream_query(&m2, &q2).unwrap())
                .unwrap()
                .edns
                .is_none()
        );
    }
}
