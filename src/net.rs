//! DoH-Listener (RFC 8484, GET + POST). Liefert Wire-Bytes an den Resolver, sonst nichts.
use crate::ident::parse_doh_path;
use crate::resolver::Resolver;
use crate::tls::TlsSet;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub(crate) const MAX_QUERY: usize = 4096;

pub fn decode_doh_query(query: &str) -> Option<Vec<u8>> {
    let dns = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("dns="))?
        .trim_end_matches('=');
    if dns.len() > (MAX_QUERY * 4).div_ceil(3) {
        return None;
    }
    URL_SAFE_NO_PAD.decode(dns).ok()
}

fn reply(status: StatusCode, ctype: &str, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", ctype)
        .header("cache-control", "no-store")
        .body(Full::new(body.into()))
        .unwrap()
}

pub async fn handle(
    req: Request<Incoming>,
    res: Arc<Resolver>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    handle_from(req, res, None).await
}

/// Mit der Adresse des Clients (für den Standort des Geräts auf der Karte; wird nie gespeichert).
pub async fn handle_from(
    req: Request<Incoming>,
    res: Arc<Resolver>,
    peer: Option<std::net::IpAddr>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let path = req.uri().path();
    if path == "/healthz" {
        // 503, wenn kein Upstream erreichbar ist (damit eine Überwachung anschlägt).
        return Ok(if res.upstream.status().iter().any(|(_, ok)| *ok) {
            reply(StatusCode::OK, "text/plain", "ok\n")
        } else {
            reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "text/plain",
                "upstream down\n",
            )
        });
    }
    if path == "/dns-query/_check" {
        // Für die Überwachung (Uptime Kuma o. Ä.): echte Anfrage durch die Upstream-Kette, kein Schlüssel nötig.
        // Liegt unter /dns-query, damit ein Reverse-Proxy, der nur diesen Pfad weitergibt, ihn mitnimmt.
        if req.method() != Method::GET {
            return Ok(reply(
                StatusCode::METHOD_NOT_ALLOWED,
                "text/plain",
                "method\n",
            ));
        }
        return Ok(match res.check().await {
            Ok(ms) => reply(StatusCode::OK, "text/plain", format!("dns ok {ms} ms\n")),
            Err(e) => {
                let e: String = e.chars().filter(|c| !c.is_control()).take(120).collect();
                reply(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain",
                    format!("dns fail: {e}\n"),
                )
            }
        });
    }
    let peer = real_client(
        peer,
        req.headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok()),
        &res.trusted_proxies,
    );
    // Ungültiger Pfad und falscher Schlüssel sehen gleich aus (404), damit nichts verrät, ob es einen Schlüssel gibt.
    let Some((slug, device)) = parse_doh_path(path) else {
        return Ok(reply(StatusCode::NOT_FOUND, "text/plain", "not found\n"));
    };
    // Eigener Gerätschlüssel: der Name gehört zum Schlüssel. Alter gemeinsamer Schlüssel: Name aus der Adresse.
    let device = match res.live.authorize(slug, crate::querylog::now_secs()) {
        Some(crate::live::Access::Device(n)) => Some(n),
        Some(crate::live::Access::Legacy) => crate::live::legacy_label(device),
        None => return Ok(reply(StatusCode::NOT_FOUND, "text/plain", "not found\n")),
    };
    let wire: Vec<u8> = match *req.method() {
        Method::GET => match req.uri().query().and_then(decode_doh_query) {
            Some(wire) => wire,
            None => {
                return Ok(reply(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    "bad dns param\n",
                ));
            }
        },
        Method::POST => {
            let ct = req
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if ct != "application/dns-message" {
                return Ok(reply(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "text/plain",
                    "need application/dns-message\n",
                ));
            }
            match Limited::new(req.into_body(), MAX_QUERY).collect().await {
                Ok(b) => b.to_bytes().to_vec(),
                Err(_) => {
                    return Ok(reply(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "text/plain",
                        "too large\n",
                    ));
                }
            }
        }
        _ => {
            return Ok(reply(
                StatusCode::METHOD_NOT_ALLOWED,
                "text/plain",
                "method\n",
            ));
        }
    };
    Ok(
        match res.handle_from(&wire, device.as_deref(), peer, "DoH").await {
            Ok(out) => reply(StatusCode::OK, "application/dns-message", out),
            Err(e)
                if e.starts_with("bad query") || e.starts_with("no ") || e.starts_with("not a") =>
            {
                reply(StatusCode::BAD_REQUEST, "text/plain", "bad query\n")
            }
            Err(e) => {
                eprintln!("fehler: {e}");
                reply(StatusCode::BAD_GATEWAY, "text/plain", "upstream error\n")
            }
        },
    )
}

/// Hinter einem Reverse-Proxy steht die echte Adresse im letzten Eintrag von X-Forwarded-For. Das gilt nur,
/// wenn die Verbindung von einem vertrauten Proxy kommt (`trusted_proxies`); sonst zählt die Verbindungsadresse.
fn real_client(
    peer: Option<std::net::IpAddr>,
    xff: Option<&str>,
    trusted: &crate::acl::Acl,
) -> Option<std::net::IpAddr> {
    let p = peer?;
    if !trusted.allows(p) {
        return Some(p);
    }
    xff.and_then(|v| v.rsplit(',').next())
        .and_then(|v| v.trim().parse().ok())
        .or(Some(p))
}

/// Gleichzeitige DoH-Verbindungen insgesamt. Darüber wird die Verbindung ohne Antwort geschlossen.
const DOH_MAX_CONNS: usize = 2048;
/// Zeit für TLS-Aufbau und für die Kopfzeilen einer Anfrage (gegen Slowloris).
const DOH_SETUP_SECS: u64 = 10;

pub async fn serve(listener: TcpListener, tls: Option<Arc<TlsSet>>, res: Arc<Resolver>) {
    let limit = Arc::new(tokio::sync::Semaphore::new(DOH_MAX_CONNS));
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let res = res.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let ip = Some(peer.ip());
            let svc = hyper::service::service_fn(move |r| handle_from(r, res.clone(), ip));
            let mut builder = Builder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(std::time::Duration::from_secs(DOH_SETUP_SECS));
            match tls {
                Some(set) => {
                    let accepted = tokio::time::timeout(
                        std::time::Duration::from_secs(DOH_SETUP_SECS),
                        TlsAcceptor::from(set.doh.load_full()).accept(tcp),
                    )
                    .await;
                    if let Ok(Ok(s)) = accepted {
                        let _ = builder.serve_connection(TokioIo::new(s), svc).await;
                    }
                }
                None => {
                    let _ = builder.serve_connection(TokioIo::new(tcp), svc).await;
                }
            }
        });
    }
}

/// Gleichzeitige DoT-Verbindungen je Adresse. Ein einzelner Client belegt so nicht alle Plätze.
pub(crate) const DOT_MAX_PER_IP: u32 = 16;

/// Zählt offene Verbindungen je Adresse. `enter` gibt eine Marke zurück, die beim Verlassen zählt und freigibt.
#[derive(Default)]
pub(crate) struct PerIp(std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, u32>>);

pub(crate) struct PerIpGuard {
    map: Arc<PerIp>,
    ip: std::net::IpAddr,
}

impl PerIp {
    pub(crate) fn enter(self: &Arc<Self>, ip: std::net::IpAddr, max: u32) -> Option<PerIpGuard> {
        let mut g = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = g.entry(ip).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(PerIpGuard {
            map: self.clone(),
            ip,
        })
    }
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let mut g = self
            .map
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = g.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                g.remove(&self.ip);
            }
        }
    }
}

// ---- DoT (RFC 7858): TCP+TLS, jede Nachricht mit 2-Byte-Länge davor ----

pub(crate) fn servfail(query: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; 12];
    if query.len() >= 2 {
        r[..2].copy_from_slice(&query[..2]);
    }
    r[2] = 0x81; // QR, RD
    r[3] = 0x82; // RA, RCODE=2
    r
}

pub(crate) async fn framed_conn<S>(
    mut s: S,
    res: Arc<Resolver>,
    device: Option<String>,
    peer: Option<std::net::IpAddr>,
    // Schlüssel und Zugang, mit denen die Verbindung aufgebaut wurde. Vor jeder Nachricht wird erneut geprüft,
    // damit ein entzogener Schlüssel nicht über eine offene Verbindung weiter funktioniert.
    grant: Option<(String, crate::live::Access)>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let idle = std::time::Duration::from_secs(30);
    loop {
        let mut len = [0u8; 2];
        match tokio::time::timeout(idle, s.read_exact(&mut len)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let n = u16::from_be_bytes(len) as usize;
        if n == 0 || n > MAX_QUERY {
            return;
        }
        let mut buf = vec![0u8; n];
        if tokio::time::timeout(idle, s.read_exact(&mut buf))
            .await
            .map_or(true, |r| r.is_err())
        {
            return;
        }
        if let Some((key, access)) = &grant
            && res
                .live
                .authorize(key, crate::querylog::now_secs())
                .as_ref()
                != Some(access)
        {
            return;
        }
        let out = match res.handle_from(&buf, device.as_deref(), peer, "DoT").await {
            Ok(o) => o,
            Err(e)
                if e.starts_with("bad query") || e.starts_with("no ") || e.starts_with("not a") =>
            {
                return;
            }
            Err(e) => {
                eprintln!("fehler: {e}");
                servfail(&buf)
            }
        };
        let mut frame = Vec::with_capacity(out.len() + 2);
        frame.extend((out.len() as u16).to_be_bytes());
        frame.extend(out);
        if s.write_all(&frame).await.is_err() {
            return;
        }
    }
}

pub async fn serve_dot(
    listener: TcpListener,
    tls: Arc<TlsSet>,
    res: Arc<Resolver>,
    domain: String,
) {
    let limit = Arc::new(tokio::sync::Semaphore::new(256));
    let per_ip = Arc::new(PerIp::default());
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let Some(slot) = per_ip.enter(peer.ip(), DOT_MAX_PER_IP) else {
            continue;
        };
        let (res, tls, domain) = (res.clone(), tls.clone(), domain.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _slot = slot;
            let acceptor = TlsAcceptor::from(tls.dot.load_full());
            let Ok(Ok(stream)) =
                tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(tcp))
                    .await
            else {
                return;
            };
            // Ohne gültigen Schlüssel im Hostnamen wird die Verbindung ohne Antwort geschlossen.
            let Some((slug, device)) =
                crate::ident::parse_sni(stream.get_ref().1.server_name(), &domain)
            else {
                return;
            };
            let Some(access) = res.live.authorize(&slug, crate::querylog::now_secs()) else {
                return;
            };
            let device = match &access {
                crate::live::Access::Device(n) => Some(n.clone()),
                crate::live::Access::Legacy => crate::live::legacy_label(device),
            };
            framed_conn(stream, res, device, Some(peer.ip()), Some((slug, access))).await;
        });
    }
}

#[cfg(test)]
mod limit_tests {
    use super::PerIp;
    use std::sync::Arc;

    #[test]
    fn verbindungen_je_adresse_begrenzt_und_freigegeben() {
        let m = Arc::new(PerIp::default());
        let a: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        let b: std::net::IpAddr = "203.0.113.6".parse().unwrap();
        let g1 = m.enter(a, 2).unwrap();
        let _g2 = m.enter(a, 2).unwrap();
        assert!(
            m.enter(a, 2).is_none(),
            "dritte Verbindung derselben Adresse"
        );
        assert!(m.enter(b, 2).is_some(), "andere Adresse bleibt frei");
        drop(g1);
        assert!(m.enter(a, 2).is_some(), "Platz wird frei");
    }
}

#[cfg(test)]
mod client_tests {
    use super::real_client;
    use crate::acl::{Acl, default_nets};

    #[test]
    fn xff_nur_von_vertrauten_proxys() {
        let ip = |s: &str| Some(s.parse().unwrap());
        let t = Acl::parse(&default_nets()).unwrap();
        assert_eq!(
            real_client(ip("172.27.0.2"), Some("1.2.3.4"), &t),
            ip("1.2.3.4")
        );
        assert_eq!(
            real_client(ip("172.27.0.2"), Some("9.9.9.9, 1.2.3.4"), &t),
            ip("1.2.3.4")
        );
        assert_eq!(
            real_client(ip("8.8.8.8"), Some("1.2.3.4"), &t),
            ip("8.8.8.8")
        );
        assert_eq!(real_client(ip("172.27.0.2"), None, &t), ip("172.27.0.2"));
        let only = Acl::parse(&["203.0.113.0/24".to_string()]).unwrap();
        assert_eq!(
            real_client(ip("172.27.0.2"), Some("1.2.3.4"), &only),
            ip("172.27.0.2")
        );
    }
}
