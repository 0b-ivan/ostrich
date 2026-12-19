//! DoH-Upstream (RFC 8484, POST) mit offener Verbindung (Keep-Alive).
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;

pub type HttpsClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

#[allow(deprecated)]
pub fn https_client() -> HttpsClient {
    let https = HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(rustls::crypto::ring::default_provider())
        .expect("tls provider")
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();
    Client::builder(TokioExecutor::new()).build(https)
}

pub struct Upstream {
    client: HttpsClient,
    url: String,
}

impl Upstream {
    pub fn new(client: HttpsClient, url: String) -> Self {
        Self { client, url }
    }

    pub async fn query(&self, wire: Vec<u8>) -> Result<Vec<u8>, String> {
        let req = Request::builder()
            .method(Method::POST)
            .uri(&self.url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(Full::new(Bytes::from(wire)))
            .map_err(|e| e.to_string())?;
        let fut = self.client.request(req);
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), fut)
            .await
            .map_err(|_| "upstream timeout".to_string())?
            .map_err(|e| format!("upstream: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("upstream status {}", resp.status()));
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?;
        Ok(body.to_bytes().to_vec())
    }
}

/// Einfaches Laden einer URL (Listen-Download).
pub async fn fetch_text(client: &HttpsClient, url: &str) -> Result<String, String> {
    let req = Request::builder()
        .uri(url)
        .header("user-agent", "ostrich/0.0.1")
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    let resp = tokio::time::timeout(std::time::Duration::from_secs(60), client.request(req))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("status {}", resp.status()));
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&body.to_bytes()).into_owned())
}

/// Allgemeiner Aufruf (Cloudflare-API, DoH-JSON). Gibt (Status, Body) zurück, auch bei 4xx/5xx.
pub async fn request(
    client: &HttpsClient,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<String>,
) -> Result<(u16, String), String> {
    let mut b = Request::builder()
        .method(method)
        .uri(url)
        .header("user-agent", "ostrich/0.0.1");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = b
        .body(Full::new(Bytes::from(body.unwrap_or_default())))
        .map_err(|e| e.to_string())?;
    let resp = tokio::time::timeout(std::time::Duration::from_secs(30), client.request(req))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?;
    Ok((
        status,
        String::from_utf8_lossy(&body.to_bytes()).into_owned(),
    ))
}

/// Binärdatei laden (z. B. Standort-Datenbank), mit Größenlimit.
pub async fn fetch_bytes(client: &HttpsClient, url: &str, max: usize) -> Result<Vec<u8>, String> {
    let req = Request::builder()
        .uri(url)
        .header("user-agent", "ostrich/0.0.1")
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    let resp = tokio::time::timeout(std::time::Duration::from_secs(300), client.request(req))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("status {}", resp.status()));
    }
    let body = http_body_util::Limited::new(resp.into_body(), max)
        .collect()
        .await
        .map_err(|e| e.to_string())?;
    Ok(body.to_bytes().to_vec())
}

/// Antwort stückweise in eine Datei schreiben (für große Downloads). Gibt die Größe zurück.
pub async fn fetch_to_file(
    client: &HttpsClient,
    url: &str,
    max: usize,
    path: &std::path::Path,
) -> Result<usize, String> {
    use http_body_util::BodyExt;
    use std::io::Write;
    let req = Request::builder()
        .uri(url)
        .header("user-agent", "ostrich/0.0.1")
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    let resp = tokio::time::timeout(std::time::Duration::from_secs(300), client.request(req))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("status {}", resp.status()));
    }
    let mut body = resp.into_body();
    let mut f = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let mut n = 0usize;
    while let Some(frame) = tokio::time::timeout(std::time::Duration::from_secs(60), body.frame())
        .await
        .map_err(|_| "timeout".to_string())?
    {
        let frame = frame.map_err(|e| e.to_string())?;
        if let Some(d) = frame.data_ref() {
            n += d.len();
            if n > max {
                return Err("Antwort zu groß".into());
            }
            f.write_all(d).map_err(|e| e.to_string())?;
        }
    }
    Ok(n)
}
