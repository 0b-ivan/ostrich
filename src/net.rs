//! DoH-Listener (RFC 8484, GET + POST). Liefert Wire-Bytes an den Resolver, sonst nichts.
use crate::ident::device_from_path;
use crate::resolver::Resolver;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const MAX_QUERY: usize = 4096;

fn reply(status: StatusCode, ctype: &str, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", ctype)
        .header("cache-control", "no-store")
        .body(Full::new(body.into()))
        .unwrap()
}

pub async fn handle(req: Request<Incoming>, res: Arc<Resolver>) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let path = req.uri().path().to_string();
    if path == "/healthz" {
        return Ok(reply(StatusCode::OK, "text/plain", "ok\n"));
    }
    let Some(device) = device_from_path(&path) else {
        return Ok(reply(StatusCode::NOT_FOUND, "text/plain", "not found\n"));
    };
    let wire: Vec<u8> = match *req.method() {
        Method::GET => {
            let q = req.uri().query().unwrap_or("");
            let dns = q.split('&').find_map(|kv| kv.strip_prefix("dns="));
            match dns.and_then(|d| URL_SAFE_NO_PAD.decode(d.trim_end_matches('=')).ok()) {
                Some(w) if w.len() <= MAX_QUERY => w,
                _ => return Ok(reply(StatusCode::BAD_REQUEST, "text/plain", "bad dns param\n")),
            }
        }
        Method::POST => {
            let ct = req.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
            if ct != "application/dns-message" {
                return Ok(reply(StatusCode::UNSUPPORTED_MEDIA_TYPE, "text/plain", "need application/dns-message\n"));
            }
            match Limited::new(req.into_body(), MAX_QUERY).collect().await {
                Ok(b) => b.to_bytes().to_vec(),
                Err(_) => return Ok(reply(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", "too large\n")),
            }
        }
        _ => return Ok(reply(StatusCode::METHOD_NOT_ALLOWED, "text/plain", "method\n")),
    };
    Ok(match res.handle(&wire, device.as_deref()).await {
        Ok(out) => reply(StatusCode::OK, "application/dns-message", out),
        Err(e) if e.starts_with("bad query") || e.starts_with("no ") || e.starts_with("not a") => {
            reply(StatusCode::BAD_REQUEST, "text/plain", "bad query\n")
        }
        Err(e) => {
            eprintln!("fehler: {e}");
            reply(StatusCode::BAD_GATEWAY, "text/plain", "upstream error\n")
        }
    })
}

#[allow(deprecated)]
pub fn tls_acceptor(cert: &std::path::Path, key: &std::path::Path, alpn: &[&str]) -> Result<TlsAcceptor, String> {
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(cert).map_err(|e| format!("{cert:?}: {e}"))?))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(key).map_err(|e| format!("{key:?}: {e}"))?))
        .map_err(|e| e.to_string())?
        .ok_or("kein privater Schlüssel gefunden")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub async fn serve(listener: TcpListener, tls: Option<TlsAcceptor>, res: Arc<Resolver>) {
    loop {
        let Ok((tcp, _peer)) = listener.accept().await else { continue };
        let res = res.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |r| handle(r, res.clone()));
            let builder = Builder::new(TokioExecutor::new());
            match tls {
                Some(acc) => match acc.accept(tcp).await {
                    Ok(s) => {
                        let _ = builder.serve_connection(TokioIo::new(s), svc).await;
                    }
                    Err(_) => {}
                },
                None => {
                    let _ = builder.serve_connection(TokioIo::new(tcp), svc).await;
                }
            }
        });
    }
}

// ---- DoT (RFC 7858): TCP+TLS, jede Nachricht mit 2-Byte-Länge davor ----

fn servfail(query: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; 12];
    if query.len() >= 2 {
        r[..2].copy_from_slice(&query[..2]);
    }
    r[2] = 0x81; // QR, RD
    r[3] = 0x82; // RA, RCODE=2
    r
}

async fn dot_conn<S>(mut s: S, res: Arc<Resolver>, device: Option<String>)
where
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
        if tokio::time::timeout(idle, s.read_exact(&mut buf)).await.map_or(true, |r| r.is_err()) {
            return;
        }
        let out = match res.handle(&buf, device.as_deref()).await {
            Ok(o) => o,
            Err(e) if e.starts_with("bad query") || e.starts_with("no ") || e.starts_with("not a") => return,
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

pub async fn serve_dot(listener: TcpListener, tls: TlsAcceptor, res: Arc<Resolver>, domain: String) {
    let limit = Arc::new(tokio::sync::Semaphore::new(256));
    loop {
        let Ok((tcp, _)) = listener.accept().await else { continue };
        let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
        let (res, tls, domain) = (res.clone(), tls.clone(), domain.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = tokio::time::timeout(std::time::Duration::from_secs(10), tls.accept(tcp)).await else { return };
            let device = crate::ident::device_from_sni(stream.get_ref().1.server_name(), &domain);
            dot_conn(stream, res, device).await;
        });
    }
}
