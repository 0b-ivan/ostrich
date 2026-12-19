//! Ende-zu-Ende: DoH-Listener + Fake-Upstream (Klartext-HTTP) auf localhost.
use arc_swap::ArcSwap;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use ostrich::{
    filter::Filter,
    net,
    querylog::{LogMode, QueryLog},
    resolver::Resolver,
    upstream,
};
use std::sync::Arc;
use tokio::net::TcpListener;

fn query(name: &str) -> Vec<u8> {
    let mut v = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        v.push(l.len() as u8);
        v.extend(l.bytes());
    }
    v.extend([0, 0, 1, 0, 1]);
    v
}

async fn spawn_fake_upstream() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|r: Request<Incoming>| async move {
                    let body = r.into_body().collect().await.unwrap().to_bytes();
                    let mut out = body.to_vec();
                    out[2] |= 0x80; // QR=1, Antwort = Echo der Frage
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(out))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}/dns-query")
}

async fn start(filter: Filter) -> (String, reqwest_free::Client, Arc<QueryLog>) {
    let up = spawn_fake_upstream().await;
    let client = upstream::https_client();
    let log = Arc::new(QueryLog::new(LogMode::Alles, 100, "/nonexistent".into()));
    let res = Arc::new(Resolver {
        log: log.clone(),
        cache: Arc::new(ostrich::cache::Cache::new(100)),
        policy: ostrich::inspect::Policy::default(),
        prefetch: Arc::new(tokio::sync::Semaphore::new(0)),
        trusted_proxies: ostrich::acl::Acl::parse(&ostrich::acl::default_nets()).unwrap(),
        live: ostrich::live::Live::new(
            ostrich::live::BlockResponse::NxDomain,
            7,
            ostrich::live::Slugs {
                current: "k3y".into(),
                old: None,
            },
        ),
        stats: Arc::new(ostrich::stats::Stats::open(None)),
        geo: Arc::new(ostrich::geo::GeoHandle::new(false)),
        filter: Arc::new(ArcSwap::from_pointee(filter)),
        upstream: upstream::Upstream::new(client.clone(), up),
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(net::serve(l, None, res));
    (format!("http://{addr}"), reqwest_free::Client(client), log)
}

mod reqwest_free {
    use super::*;
    pub struct Client(pub upstream::HttpsClient);
    impl Client {
        pub async fn post(&self, url: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
            let req = Request::builder()
                .method("POST")
                .uri(url)
                .header("content-type", "application/dns-message")
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            let r = self.0.request(req).await.unwrap();
            let s = r.status().as_u16();
            (
                s,
                r.into_body().collect().await.unwrap().to_bytes().to_vec(),
            )
        }
        pub async fn get(&self, url: &str) -> (u16, Vec<u8>) {
            let req = Request::builder()
                .uri(url)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let r = self.0.request(req).await.unwrap();
            let s = r.status().as_u16();
            (
                s,
                r.into_body().collect().await.unwrap().to_bytes().to_vec(),
            )
        }
    }
}

#[tokio::test]
async fn blocks_and_passes() {
    let mut f = Filter::default();
    let mut l = ostrich::filter::DomainSet::new();
    l.insert("ads.example.com");
    f.list = Arc::new(l);
    let (base, c, log) = start(f).await;

    // geblockt -> NXDOMAIN (RCODE 3), ID bleibt
    let (s, b) = c
        .post(
            &format!("{base}/dns-query/k3y/pixel-8"),
            query("x.ads.example.com"),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(&b[..2], &[0x12, 0x34]);
    assert_eq!(b[3] & 0x0f, 3);

    // erlaubt -> Upstream-Antwort (Echo mit QR-Bit)
    let (s, b) = c
        .post(&format!("{base}/dns-query/k3y"), query("example.org"))
        .await;
    assert_eq!(s, 200);
    assert_eq!(b[2] & 0x80, 0x80);
    assert_eq!(b[3] & 0x0f, 0);

    // GET mit ?dns=
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let d = URL_SAFE_NO_PAD.encode(query("ads.example.com"));
    let (s, b) = c.get(&format!("{base}/dns-query/k3y/tv?dns={d}")).await;
    assert_eq!(s, 200);
    assert_eq!(b[3] & 0x0f, 3);

    // Fehlerfälle
    assert_eq!(c.get(&format!("{base}/nope")).await.0, 404);
    assert_eq!(c.get(&format!("{base}/dns-query/k3y")).await.0, 400);
    assert_eq!(c.get(&format!("{base}/healthz")).await.0, 200);

    // Log: 3 Anfragen, davon 2 geblockt
    let r = log.recent(10);
    assert_eq!(r.len(), 3);
    assert_eq!(r.iter().filter(|e| e.blocked).count(), 2);
    assert!(r
        .iter()
        .any(|e| e.device.as_deref() == Some("pixel-8") && e.blocked));
}
