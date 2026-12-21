//! Antwortprüfung im Resolver: HTTPS/SVCB-Alias, TargetName und Hints, in jedem Blockmodus.
use arc_swap::ArcSwap;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::svcb::{IpHint, SVCB, SvcParamKey, SvcParamValue};
use hickory_proto::rr::rdata::{A, HTTPS};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use ostrich::filter::{DomainSet, Filter};
use ostrich::live::{BlockResponse, Live, Slugs};
use ostrich::profiles::Profiles;
use ostrich::querylog::{LogMode, QueryLog};
use ostrich::resolver::Resolver;
use ostrich::upstream;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;

fn n(s: &str) -> Name {
    Name::from_str(s).unwrap()
}

fn answer_for(q: &Message) -> Message {
    let qq = q.queries[0].clone();
    let mut r = Message::new(0, MessageType::Query, OpCode::Query);
    r.metadata.id = q.metadata.id;
    r.metadata.message_type = MessageType::Response;
    r.metadata.op_code = OpCode::Query;
    r.metadata.response_code = ResponseCode::NoError;
    r.add_query(qq.clone());
    let owner = qq.name().clone();
    let https = |prio: u16, target: &str, params| {
        Record::from_rdata(
            owner.clone(),
            300,
            RData::HTTPS(HTTPS(SVCB::new(prio, n(target), params))),
        )
    };
    match (owner.to_ascii().as_str(), qq.query_type()) {
        ("alias.org.", RecordType::HTTPS) => {
            r.add_answer(https(0, "edge.tracker.example.", vec![]))
        }
        ("target.org.", RecordType::HTTPS) => r.add_answer(https(1, "x.tracker.example.", vec![])),
        ("hint.org.", RecordType::HTTPS) => r.add_answer(https(
            1,
            ".",
            vec![(
                SvcParamKey::Ipv4Hint,
                SvcParamValue::Ipv4Hint(IpHint(vec![A::new(10, 0, 0, 7)])),
            )],
        )),
        ("fine.org.", RecordType::HTTPS) => r.add_answer(https(1, ".", vec![])),
        (_, RecordType::A) => {
            r.add_answer(Record::from_rdata(owner, 300, RData::A(A::new(8, 8, 8, 8))))
        }
        _ => {
            r.metadata.id = q.metadata.id;
            &mut r
        }
    };
    r
}

async fn upstream_url(calls: Arc<AtomicUsize>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let calls = calls.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |r: Request<Incoming>| {
                    let calls = calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        let body = r.into_body().collect().await.unwrap().to_bytes();
                        let q = Message::from_bytes(&body).unwrap();
                        let out = answer_for(&q).to_bytes().unwrap();
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                            out,
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}/dns-query")
}

async fn resolver(mode: BlockResponse, calls: Arc<AtomicUsize>) -> Arc<Resolver> {
    let mut f = Filter::default();
    let mut l = DomainSet::new();
    l.insert("tracker.example");
    f.add_list(l);
    let up = upstream_url(calls).await;
    Arc::new(Resolver {
        log: Arc::new(QueryLog::new(LogMode::Alles, 100, "/nonexistent".into())),
        cache: Arc::new(ostrich::cache::Cache::new(100)),
        prefetch: Arc::new(tokio::sync::Semaphore::new(0)),
        rate: Default::default(),
        check_memo: Default::default(),
        trusted_proxies: ostrich::acl::Acl::parse(&ostrich::acl::default_nets()).unwrap(),
        live: Live::new(
            mode,
            7,
            Slugs {
                current: "k".into(),
                old: None,
            },
        ),
        stats: Arc::new(ostrich::stats::Stats::open(None)),
        geo: Arc::new(ostrich::geo::GeoHandle::new(false)),
        profiles: Arc::new(ArcSwap::from_pointee(Profiles::single(f))),
        upstream: upstream::Upstream::new(upstream::https_client(), up),
    })
}

fn set_rebinding(r: &Resolver, on: bool) {
    let policy = ostrich::inspect::Policy {
        rebinding: on,
        ..Default::default()
    };
    r.profiles.store(Arc::new(Profiles::single_with(
        Filter::default(),
        Default::default(),
        policy,
    )));
}

async fn ask(r: &Arc<Resolver>, name: &str, t: RecordType) -> Message {
    ask_as(r, None, name, t).await
}

async fn ask_as(r: &Arc<Resolver>, device: Option<&str>, name: &str, t: RecordType) -> Message {
    let mut m = Message::new(0, MessageType::Query, OpCode::Query);
    m.metadata.id = 77;
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(n(name), t));
    Message::from_bytes(&r.handle(&m.to_bytes().unwrap(), device).await.unwrap()).unwrap()
}

#[tokio::test]
async fn blocked_https_answers_in_every_mode() {
    for (mode, rcode, answers) in [
        (BlockResponse::NxDomain, ResponseCode::NXDomain, 0),
        (BlockResponse::Refused, ResponseCode::Refused, 0),
        (BlockResponse::Null, ResponseCode::NoError, 0), // HTTPS bekommt NODATA
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let r = resolver(mode, calls.clone()).await;
        for bad in ["alias.org.", "target.org.", "hint.org."] {
            let m = ask(&r, bad, RecordType::HTTPS).await;
            assert_eq!(
                (m.metadata.id, m.metadata.response_code, m.answers.len()),
                (77, rcode, answers),
                "{bad} {mode:?}"
            );
        }
        // Sauberes geht durch
        let m = ask(&r, "fine.org.", RecordType::HTTPS).await;
        assert_eq!(
            (m.metadata.response_code, m.answers.len()),
            (ResponseCode::NoError, 1)
        );
        // Geblocktes wird nie gecacht: jede Anfrage geht erneut zum Upstream, Sauberes nicht
        let before = calls.load(Ordering::SeqCst);
        let _ = ask(&r, "alias.org.", RecordType::HTTPS).await;
        let _ = ask(&r, "fine.org.", RecordType::HTTPS).await;
        assert_eq!(calls.load(Ordering::SeqCst), before + 1);
        // Log führt den Grund der Antwortprüfung
        let rec = r.log.recent(50);
        assert!(
            rec.iter()
                .any(|e| e.qname == "alias.org" && e.blocked && e.reason == "https-ziel")
        );
        assert!(
            rec.iter()
                .any(|e| e.qname == "hint.org" && e.blocked && e.reason == "rebinding")
        );
    }
}

#[tokio::test]
async fn allow_beats_rebinding_and_plain_a_passes() {
    let calls = Arc::new(AtomicUsize::new(0));
    let r = resolver(BlockResponse::NxDomain, calls).await;
    let m = ask(&r, "plain.org.", RecordType::A).await;
    assert_eq!(m.answers.len(), 1);
    // hint.org mit Allow: Antwort darf durch
    let mut f = Filter::default();
    let mut l = DomainSet::new();
    l.insert("tracker.example");
    f.add_list(l);
    f.allow.insert("hint.org");
    r.profiles.store(Arc::new(Profiles::single(f)));
    let m = ask(&r, "hint.org.", RecordType::HTTPS).await;
    assert_eq!(m.answers.len(), 1);
}

#[tokio::test]
async fn rebinding_schalter_gilt_auch_fuer_cache_treffer() {
    let calls = Arc::new(AtomicUsize::new(0));
    let r = resolver(BlockResponse::NxDomain, calls.clone()).await;
    set_rebinding(&r, false);
    let erlaubte = ask(&r, "hint.org.", RecordType::HTTPS).await;
    assert_eq!(erlaubte.answers.len(), 1);

    set_rebinding(&r, true);
    let gesperrte = ask(&r, "hint.org.", RecordType::HTTPS).await;
    assert_eq!(gesperrte.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(r.log.recent(1)[0].reason, "rebinding");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stats_count_cache_hits_and_times() {
    let calls = Arc::new(AtomicUsize::new(0));
    let r = resolver(BlockResponse::NxDomain, calls.clone()).await;
    for _ in 0..4 {
        ask(&r, "fine.org.", RecordType::A).await;
    }
    ask(&r, "ads.tracker.example.", RecordType::A).await;
    let now = ostrich::querylog::now_secs();
    let d = r.stats.summary(now, 1);
    assert_eq!((d.total, d.blocked, d.cache_hits), (5, 1, 3));
    let pts = r.stats.series(now, 1);
    let cache: u32 = pts.iter().flat_map(|p| p.cache.iter()).sum();
    let up: u32 = pts.iter().flat_map(|p| p.up.iter()).sum();
    assert_eq!((cache, up), (3, 1));
}

#[tokio::test]
#[ignore = "Laufzeit im Release-Build messen"]
async fn cache_treffer_messen() {
    use std::time::Instant;

    let calls = Arc::new(AtomicUsize::new(0));
    let res = resolver(BlockResponse::NxDomain, calls.clone()).await;
    res.log.set_mode(LogMode::Aus);
    let mut m = Message::new(0, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(n("cache.test."), RecordType::A));
    let wire = m.to_bytes().unwrap();
    let mut samples = Vec::with_capacity(10_000);
    for _ in 0..100 {
        res.handle(&wire, None).await.unwrap();
    }
    for _ in 0..10_000 {
        let start = Instant::now();
        let reply = res.handle(&wire, None).await.unwrap();
        samples.push(start.elapsed());
        std::hint::black_box(reply);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    samples.sort_unstable();
    println!("Cache p50 {:?}, p95 {:?}", samples[4_999], samples[9_499]);
}

#[tokio::test]
async fn profil_wirkt_im_resolver_je_geraet() {
    use ostrich::state::{DeviceKey, Profile, Rule, RuleKind, State};
    let calls = Arc::new(AtomicUsize::new(0));
    let r = resolver(BlockResponse::NxDomain, calls.clone()).await;
    let mut st = State::default();
    st.std_mut().safesearch.google = false;
    st.profiles.push(Profile {
        id: "kind".into(),
        name: "Kinder".into(),
        rules: vec![Rule {
            kind: RuleKind::Deny,
            pattern: "target.org".into(),
        }],
        safesearch: ostrich::safesearch::SafeSearch {
            google: true,
            ..Default::default()
        },
        ..Default::default()
    });
    st.devices = vec![DeviceKey {
        label: String::new(),
        name: "tablet".into(),
        hash: "x".into(),
        created: 0,
        profile: "kind".into(),
    }];
    r.profiles.store(Arc::new(ostrich::app::compile_profiles(
        &st,
        &Default::default(),
        false,
        &[],
    )));
    // Das Kinderprofil sperrt target.org und schreibt Google um, das Standardprofil tut beides nicht.
    let kind = ask_as(&r, Some("tablet"), "target.org.", RecordType::A).await;
    assert_eq!(kind.metadata.response_code, ResponseCode::NXDomain);
    let andere = ask_as(&r, Some("handy"), "target.org.", RecordType::A).await;
    assert_eq!(andere.metadata.response_code, ResponseCode::NoError);
    let ohne = ask(&r, "target.org.", RecordType::A).await;
    assert_eq!(ohne.metadata.response_code, ResponseCode::NoError);
    let g = ask_as(&r, Some("tablet"), "www.google.com.", RecordType::A).await;
    assert!(matches!(
        &g.answers[0].data,
        hickory_proto::rr::RData::CNAME(c) if c.0.to_ascii() == "forcesafesearch.google.com."
    ));
    let g2 = ask_as(&r, Some("handy"), "www.google.com.", RecordType::A).await;
    assert!(
        g2.answers
            .iter()
            .all(|a| !matches!(&a.data, hickory_proto::rr::RData::CNAME(_)))
    );
}

#[tokio::test]
async fn eingesparte_daten_zaehlen_nur_werbe_blocks_je_geraet_und_profil() {
    use ostrich::filter::DomainSet;
    use ostrich::state::{DeviceKey, ListSrc, Profile, State};
    let r = resolver(BlockResponse::NxDomain, Arc::new(AtomicUsize::new(0))).await;
    let mut ads = DomainSet::new();
    ads.insert("tracker.example");
    ads.finish();
    let mut sets = ostrich::app::SetCache::new();
    sets.insert("mem://ads".into(), Arc::new(ads));
    let mut st = State::default();
    st.profiles.push(Profile {
        id: "kind".into(),
        name: "Kinder".into(),
        lists: vec![ListSrc {
            name: "ads".into(),
            url: "mem://ads".into(),
            enabled: true,
        }],
        services: vec!["tiktok".into()],
        ..Default::default()
    });
    st.devices = vec![DeviceKey {
        label: String::new(),
        name: "tablet".into(),
        hash: "x".into(),
        created: 0,
        profile: "kind".into(),
    }];
    r.profiles.store(Arc::new(ostrich::app::compile_profiles(
        &st,
        &sets,
        false,
        &[],
    )));
    let now = ostrich::querylog::now_secs();
    for _ in 0..3 {
        ask_as(&r, Some("tablet"), "tracker.example.", RecordType::A).await;
    }
    // Ein gesperrter Dienst spart keine geschätzten Daten, zählt aber als Block.
    ask_as(&r, Some("tablet"), "www.tiktok.com.", RecordType::A).await;
    let d = r.stats.summary(now, 1);
    assert_eq!(d.blocked, 4);
    assert_eq!(d.ads, 3);
    assert_eq!(d.ads_prof.get("kind"), Some(&3));
    assert_eq!(r.stats.devices(now, 1)["tablet"].ads, 3);
}

#[tokio::test]
async fn idn_homograph_wird_geblockt_ohne_upstream() {
    let calls = Arc::new(AtomicUsize::new(0));
    let r = resolver(BlockResponse::NxDomain, calls.clone()).await;
    let m = ask(&r, "xn--80ak6aa92e.com.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(
        r.log
            .recent(10)
            .iter()
            .any(|e| e.blocked && e.reason == "idn-homograph")
    );
    // ehrlicher Umlautname geht zum Upstream
    let _ = ask(&r, "xn--bcher-kva.de.", RecordType::A).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // abgeschaltet im Profil: durch
    let policy = ostrich::inspect::Policy {
        idn: false,
        ..Default::default()
    };
    r.profiles.store(Arc::new(Profiles::single_with(
        Filter::default(),
        Default::default(),
        policy,
    )));
    let _ = ask(&r, "xn--80ak6aa92e.com.", RecordType::A).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn gerät_über_der_grenze_bekommt_refused() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut r = resolver(BlockResponse::NxDomain, calls.clone()).await;
    Arc::get_mut(&mut r).unwrap().rate = ostrich::ratelimit::RateLimit::new(0, 5);
    let mut refused = 0;
    for _ in 0..30 {
        let m = ask_as(&r, Some("d1"), "plain.org.", RecordType::A).await;
        if m.metadata.response_code == ResponseCode::Refused {
            refused += 1;
        }
    }
    assert!((19..=20).contains(&refused), "{refused}");
    // anderes Gerät ist nicht betroffen
    let m = ask_as(&r, Some("d2"), "plain.org.", RecordType::A).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
}
