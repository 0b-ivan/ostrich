//! DoH, DoT und DoQ mit einem lokalen HTTP-Upstream.
use arc_swap::ArcSwap;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::serialize::binary::BinDecodable;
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

async fn listener() -> TcpListener {
    TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap()
}

async fn spawn_fake_upstream() -> String {
    let l = listener().await;
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|r: Request<Incoming>| async move {
                    let down = r.uri().path() == "/down";
                    let body = r.into_body().collect().await.unwrap().to_bytes();
                    if down || body == query("ausfall.test") {
                        return Ok(Response::builder()
                            .status(503)
                            .body(Full::new(Bytes::new()))
                            .unwrap());
                    }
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

async fn resolver(filter: Filter) -> Arc<Resolver> {
    let up = spawn_fake_upstream().await;
    resolver_with(filter, up).await
}

async fn resolver_with(filter: Filter, up: String) -> Arc<Resolver> {
    let client = upstream::https_client();
    let log = Arc::new(QueryLog::new(LogMode::Alles, 100, "/nonexistent".into()));
    Arc::new(Resolver {
        log,
        cache: Arc::new(ostrich::cache::Cache::new(100)),
        prefetch: Arc::new(tokio::sync::Semaphore::new(0)),
        rate: Default::default(),
        check_memo: Default::default(),
        trusted_proxies: ostrich::acl::Acl::parse(&ostrich::acl::default_nets()).unwrap(),
        live: ostrich::live::Live::new(
            ostrich::live::BlockResponse::NxDomain,
            7,
            ostrich::live::Slugs {
                current: ostrich::live::new_slug(),
                old: None,
            },
        ),
        stats: Arc::new(ostrich::stats::Stats::open(None)),
        geo: Arc::new(ostrich::geo::GeoHandle::new(false)),
        profiles: Arc::new(ArcSwap::from_pointee(ostrich::profiles::Profiles::single(
            filter,
        ))),
        upstream: upstream::Upstream::new(client, up),
    })
}

async fn start(filter: Filter) -> (String, String, reqwest_free::Client, Arc<QueryLog>) {
    let res = resolver(filter).await;
    let slug = res.live.slugs().current.clone();
    let log = res.log.clone();
    let client = upstream::https_client();
    let l = listener().await;
    let addr = l.local_addr().unwrap();
    tokio::spawn(net::serve(l, None, res));
    (
        format!("http://{addr}"),
        slug,
        reqwest_free::Client(client),
        log,
    )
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
    f.add_list(l);
    let (base, slug, c, log) = start(f).await;

    // geblockt -> NXDOMAIN (RCODE 3), ID bleibt
    let (s, b) = c
        .post(
            &format!("{base}/dns-query/{slug}/pixel-8"),
            query("x.ads.example.com"),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(&b[..2], &[0x12, 0x34]);
    assert_eq!(b[3] & 0x0f, 3);

    // erlaubt -> Upstream-Antwort (Echo mit QR-Bit)
    let (s, b) = c
        .post(&format!("{base}/dns-query/{slug}"), query("example.org"))
        .await;
    assert_eq!(s, 200);
    assert_eq!(b[2] & 0x80, 0x80);
    assert_eq!(b[3] & 0x0f, 0);

    // GET mit ?dns=
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let d = URL_SAFE_NO_PAD.encode(query("ads.example.com"));
    let (s, b) = c.get(&format!("{base}/dns-query/{slug}/tv?dns={d}")).await;
    assert_eq!(s, 200);
    assert_eq!(b[3] & 0x0f, 3);

    // Fehlerfälle
    assert_eq!(c.get(&format!("{base}/nope")).await.0, 404);
    assert_eq!(c.get(&format!("{base}/dns-query/{slug}")).await.0, 400);
    assert_eq!(c.get(&format!("{base}/healthz")).await.0, 200);

    // Log: 3 Anfragen, davon 2 geblockt
    let r = log.recent(10);
    assert_eq!(r.len(), 3);
    // Log: 3 Anfragen, davon 2 geblockt. Der Name beim Altschlüssel ist nur ein Etikett mit ~.
    assert!(
        r.iter()
            .any(|e| e.device.as_deref() == Some("~pixel-8") && e.blocked)
    );
}

fn tls() -> (Arc<ostrich::tls::TlsSet>, tokio_rustls::TlsConnector) {
    let (server, roots) = tls_parts();
    let client =
        rustls::ClientConfig::builder_with_provider(server.doh.load().crypto_provider().clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    (server, tokio_rustls::TlsConnector::from(Arc::new(client)))
}

fn tls_parts() -> (Arc<ostrich::tls::TlsSet>, rustls::RootCertStore) {
    use std::os::unix::fs::DirBuilderExt;

    let pair = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["dns.test".into(), "*.dns.test".into()])
        .unwrap()
        .self_signed(&pair)
        .unwrap();
    let dir = std::env::temp_dir().join(format!("ostrich-net-{}", ostrich::auth::random_hex(8)));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let pem = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&pem, cert.pem()).unwrap();
    std::fs::write(&key, pair.serialize_pem()).unwrap();
    let server = ostrich::tls::TlsSet::load(&pem, &key);
    std::fs::remove_dir_all(dir).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    (Arc::new(server.unwrap()), roots)
}

#[tokio::test]
async fn doh_und_dot_nutzen_denselben_geraetezugang() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use hickory_proto::rr::RData;
    use ostrich::live::{hash_key, new_device_key};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut f = Filter::default();
    f.deny.insert("block.test");
    f.allow.insert("frei.block.test");
    let res = resolver(f).await;
    let key = new_device_key();
    res.live.set_legacy(false);
    res.live.set_keys(vec![(hash_key(&key), "radio".into())]);
    let mut f2 = Filter::default();
    f2.deny.insert("block.test");
    f2.allow.insert("frei.block.test");
    res.profiles
        .store(Arc::new(ostrich::profiles::Profiles::single_with(
            f2,
            ostrich::safesearch::SafeSearch {
                google: true,
                ..Default::default()
            },
            Default::default(),
        )));
    let (server, client) = tls();
    let doh = listener().await;
    let dot = listener().await;
    let http_addr = doh.local_addr().unwrap();
    let dot_addr = dot.local_addr().unwrap();
    tokio::spawn(net::serve(doh, Some(server.clone()), res.clone()));
    tokio::spawn(net::serve_dot(dot, server, res.clone(), "dns.test".into()));

    let tcp = TcpStream::connect(http_addr).await.unwrap();
    let tls = client
        .connect("dns.test".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (mut http, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let path = format!("/dns-query/{key}/anderer-name");
    let get = |path: &str| {
        let dns = URL_SAFE_NO_PAD.encode(query("block.test"));
        Request::get(format!("{path}?dns={dns}"))
            .header("host", "dns.test")
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    let unknown = format!("/dns-query/{}", new_device_key());
    let r = http.send_request(get(&unknown)).await.unwrap();
    assert_eq!(r.status(), 404);
    r.into_body().collect().await.unwrap();
    assert!(res.log.recent(1).is_empty());

    let r = http.send_request(get(&path)).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "application/dns-message");
    let msg = Message::from_bytes(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        (msg.metadata.id, msg.metadata.response_code),
        (0x1234, ResponseCode::NXDomain)
    );

    let post = Request::post(&path)
        .header("host", "dns.test")
        .header("content-type", "application/dns-message")
        .body(Full::new(Bytes::from(query("frei.block.test"))))
        .unwrap();
    let r = http.send_request(post).await.unwrap();
    assert_eq!(r.status(), 200);
    let msg = Message::from_bytes(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
    assert_eq!(msg.queries[0].name().to_ascii(), "frei.block.test.");

    let sni = format!("tv--{key}.dns.test");
    let tcp = TcpStream::connect(dot_addr).await.unwrap();
    let mut dot = client.connect(sni.try_into().unwrap(), tcp).await.unwrap();
    for name in ["block.test", "www.google.com"] {
        let wire = query(name);
        dot.write_u16(wire.len() as u16).await.unwrap();
        dot.write_all(&wire).await.unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut reply = vec![0; dot.read_u16().await.unwrap() as usize];
            dot.read_exact(&mut reply).await.unwrap();
            reply
        })
        .await
        .expect("DoT-Antwort fehlt");
        let msg = Message::from_bytes(&reply).unwrap();
        assert_eq!(msg.metadata.id, 0x1234);
        if name == "block.test" {
            assert_eq!(msg.metadata.response_code, ResponseCode::NXDomain);
        } else {
            assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
            let RData::CNAME(target) = &msg.answers[0].data else {
                panic!("CNAME fehlt")
            };
            assert_eq!(target.0.to_ascii(), "forcesafesearch.google.com.");
        }
    }
    let log = res.log.recent(10);
    assert_eq!(log.len(), 4);
    assert!(log.iter().all(|e| e.device.as_deref() == Some("radio")));
    assert_eq!(log[0].detail.proto, "DoT");
    assert_eq!(log[2].reason, "regel-allow");

    // Entzug: dieselbe offene DoT-Verbindung wird vor der nächsten Nachricht geschlossen.
    res.live.set_keys(vec![]);
    let wire = query("block.test");
    dot.write_u16(wire.len() as u16).await.unwrap();
    dot.write_all(&wire).await.unwrap();
    let antwort = tokio::time::timeout(std::time::Duration::from_secs(5), dot.read_u16())
        .await
        .expect("Verbindung bleibt offen");
    assert!(
        antwort.is_err(),
        "entzogener Schlüssel bekommt noch Antworten"
    );
    assert_eq!(res.log.recent(10).len(), 4);
}

#[tokio::test]
async fn healthz_meldet_ausfall_erst_nach_anfrage() {
    let (base, slug, c, _) = start(Filter::default()).await;
    let health = format!("{base}/healthz");
    assert_eq!(c.get(&health).await.0, 200);
    let (status, _) = c
        .post(&format!("{base}/dns-query/{slug}"), query("ausfall.test"))
        .await;
    assert_eq!(status, 502);
    assert_eq!(c.get(&health).await.0, 503);
}

#[tokio::test]
async fn ausweichziel_uebernimmt_die_anfrage() {
    let res = resolver(Filter::default()).await;
    let url = res.upstream.status().remove(0).0;
    res.upstream
        .set(url.replace("/dns-query", "/down"), vec![url.clone()]);
    let wire = res.handle(&query("frei.test"), None).await.unwrap();
    let msg = Message::from_bytes(&wire).unwrap();
    assert_eq!(
        (msg.metadata.id, msg.metadata.response_code),
        (0x1234, ResponseCode::NoError)
    );
    let state = res.upstream.status_full();
    assert!(!state[0].ok);
    assert!(state[1].active);
    assert_eq!(state[1].url, url);
}

#[tokio::test]
async fn doh_prueft_parameter_und_groesse() {
    use base64::{Engine, engine::general_purpose::URL_SAFE};

    let mut f = Filter::default();
    f.deny.insert("block.test");
    let (base, slug, c, log) = start(f).await;
    let url = format!("{base}/dns-query/{slug}");
    let dns = URL_SAFE.encode(query("block.test"));
    let (status, reply) = c.get(&format!("{url}?x&dns={dns}&dns=invalid")).await;
    assert_eq!(status, 200);
    assert_eq!(reply[3] & 15, 3);

    for invalid in ["dns=%", "dns=&dns=AA", "dns=AA", "name=block.test"] {
        assert_eq!(c.get(&format!("{url}?{invalid}")).await.0, 400);
    }
    let large = vec![0; 4097];
    let encoded = URL_SAFE.encode(&large);
    assert_eq!(c.get(&format!("{url}?dns={encoded}")).await.0, 400);
    assert_eq!(c.post(&url, large).await.0, 413);
    assert_eq!(log.recent(10).len(), 1);
}

/// Upstream, der auf jede Frage mit einer A-Antwort (93.184.216.34) antwortet, oder mit 503 (`ok` = false).
async fn spawn_answering_upstream(ok: bool) -> String {
    let l = listener().await;
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |r: Request<Incoming>| async move {
                    let body = r.into_body().collect().await.unwrap().to_bytes();
                    if !ok {
                        return Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(503)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        );
                    }
                    let mut out = body.to_vec();
                    out[2] |= 0x80; // Antwort
                    out[7] = 1; // ANCOUNT = 1
                    out.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
                    Ok(Response::new(Full::new(Bytes::from(out))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}/dns-query")
}

async fn serve_check(ok: bool) -> (String, reqwest_free::Client, Arc<QueryLog>) {
    let up = spawn_answering_upstream(ok).await;
    let res = resolver_with(Filter::default(), up).await;
    let log = res.log.clone();
    let l = listener().await;
    let addr = l.local_addr().unwrap();
    tokio::spawn(net::serve(l, None, res));
    (
        format!("http://{addr}"),
        reqwest_free::Client(upstream::https_client()),
        log,
    )
}

#[tokio::test]
async fn ueberwachung_ende_zu_ende() {
    let (base, c, log) = serve_check(true).await;
    let (s, b) = c.get(&format!("{base}/dns-query/_check")).await;
    assert_eq!(s, 200);
    let t = String::from_utf8(b).unwrap();
    assert!(
        t.starts_with("dns ok ") && t.trim_end().ends_with(" ms"),
        "{t}"
    );
    // Die Prüfung steht weder im Log noch in der Statistik.
    assert!(log.recent(10).is_empty());
}

#[tokio::test]
async fn ueberwachung_meldet_ausfall_mit_503() {
    let (base, c, _) = serve_check(false).await;
    let (s, b) = c.get(&format!("{base}/dns-query/_check")).await;
    assert_eq!(s, 503);
    let t = String::from_utf8(b).unwrap();
    assert!(t.starts_with("dns fail: "), "{t}");
    assert!(!t.contains("dns ok"));
}

#[tokio::test]
async fn ueberwachung_antwort_ohne_adresse_ist_ein_fehler() {
    // Der einfache Test-Upstream spiegelt nur die Frage, ohne Antwortteil.
    let res = resolver(Filter::default()).await;
    assert!(res.check().await.unwrap_err().contains("ohne Adresse"));
}

/// Ein echter QUIC-Client (quinn) gegen den DoQ-Server: Gerät per SNI, Länge davor, Entzug, Fehlerfälle.
#[tokio::test]
async fn doq_mit_echtem_quic_client() {
    use ostrich::live::{hash_key, new_device_key};

    let mut f = Filter::default();
    f.deny.insert("block.test");
    let res = resolver(f).await;
    let key = new_device_key();
    res.live.set_legacy(false);
    res.live.set_keys(vec![(hash_key(&key), "radio".into())]);
    let (server, roots) = tls_parts();
    let endpoint = ostrich::doq::bind("127.0.0.1:0", &server).unwrap();
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(ostrich::doq::serve(
        endpoint,
        server.clone(),
        res.clone(),
        "dns.test".into(),
    ));

    let mut tls_cfg =
        rustls::ClientConfig::builder_with_provider(server.doh.load().crypto_provider().clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"doq".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));

    // Gültiger Schlüssel: geblockt und durchgelassen, mehrere Streams auf einer Verbindung.
    let conn = client
        .connect(addr, &format!("radio--{key}.dns.test"))
        .unwrap()
        .await
        .unwrap();
    for name in ["block.test", "example.org", "block.test"] {
        let wire = query(name);
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&(wire.len() as u16).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&wire).await.unwrap();
        send.finish().unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_to_end(4096))
            .await
            .expect("DoQ-Antwort fehlt")
            .unwrap();
        assert_eq!(
            usize::from(u16::from_be_bytes([reply[0], reply[1]])),
            reply.len() - 2
        );
        let msg = Message::from_bytes(&reply[2..]).unwrap();
        let rcode = if name == "block.test" {
            ResponseCode::NXDomain
        } else {
            ResponseCode::NoError
        };
        assert_eq!(msg.metadata.response_code, rcode, "{name}");
    }
    let log = res.log.recent(10);
    assert_eq!(log.len(), 3);
    assert!(log.iter().all(|e| e.device.as_deref() == Some("radio")));
    assert_eq!(log[0].detail.proto, "DoQ");

    // Falsche Länge ist ein Protokollverstoß: Verbindung wird geschlossen.
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(&[0, 99, 1, 2, 3]).await.unwrap();
    send.finish().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), conn.closed())
        .await
        .expect("Verbindung bleibt offen");

    // Falscher Schlüssel: Verbindung kommt zustande, wird aber sofort geschlossen, keine Antwort.
    let bad = client
        .connect(addr, "radio--falsch.dns.test")
        .unwrap()
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), bad.closed())
        .await
        .expect("falscher Schlüssel bleibt verbunden");

    // Entzug: eine offene Verbindung bekommt keine Antworten mehr.
    let conn = client
        .connect(addr, &format!("radio--{key}.dns.test"))
        .unwrap()
        .await
        .unwrap();
    res.live.set_keys(vec![]);
    let wire = query("block.test");
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&(wire.len() as u16).to_be_bytes())
        .await
        .unwrap();
    send.write_all(&wire).await.unwrap();
    send.finish().unwrap();
    assert!(
        recv.read_to_end(4096).await.is_err(),
        "entzogener Schlüssel bekommt noch Antworten"
    );
    assert_eq!(res.log.recent(10).len(), 3);
}
