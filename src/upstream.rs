//! DoH-Upstream (RFC 8484, POST) mit offener Verbindung (Keep-Alive).
use arc_swap::ArcSwap;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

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

pub struct TargetStatus {
    pub url: String,
    pub ok: bool,
    pub ms: Option<u32>,
    /// Wird gerade genutzt (der erste gesunde).
    pub active: bool,
}

/// Wie lange ein ausgefallener Upstream übersprungen wird.
const COOLDOWN: Duration = Duration::from_secs(30);

struct Target {
    url: String,
    /// Sekunden seit `born`, bis zu denen dieser Upstream als ausgefallen gilt (0 = gesund).
    bad_until: AtomicU64,
    /// Dauer der letzten erfolgreichen Antwort in ms (0 = noch keine gemessen).
    last_ms: AtomicU32,
}

/// Upstream-Liste mit Ausfallsicherung: der erste gesunde gewinnt, ein Fehler stellt ihn
/// `COOLDOWN` lang zurück, dann kommt der nächste an die Reihe. Sind alle zurückgestellt,
/// werden trotzdem alle der Reihe nach versucht.
#[derive(Clone)]
pub struct Upstream {
    client: HttpsClient,
    /// Geteilt zwischen allen Klonen: `set` wirkt sofort überall, ohne Neustart.
    targets: Arc<ArcSwap<Vec<Arc<Target>>>>,
    born: Instant,
}

impl Upstream {
    pub fn new(client: HttpsClient, url: String) -> Self {
        Self::with_fallbacks(client, url, vec![])
    }

    pub fn with_fallbacks(client: HttpsClient, url: String, fallbacks: Vec<String>) -> Self {
        let u = Self {
            client,
            targets: Arc::new(ArcSwap::from_pointee(vec![])),
            born: Instant::now(),
        };
        u.set(url, fallbacks);
        u
    }

    /// Upstream und Ausweichziele austauschen (gilt für die nächste Anfrage).
    pub fn set(&self, url: String, fallbacks: Vec<String>) {
        let t = std::iter::once(url)
            .chain(fallbacks)
            .map(|url| {
                Arc::new(Target {
                    url,
                    bad_until: AtomicU64::new(0),
                    last_ms: AtomicU32::new(0),
                })
            })
            .collect();
        self.targets.store(Arc::new(t));
    }

    /// Testanfrage (example.com A) an diese Adresse; die Antwort muss eine gültige DNS-Antwort sein.
    pub async fn probe(&self, url: &str) -> Result<u32, String> {
        let q = Bytes::from(probe_query());
        let t0 = Instant::now();
        let r = self.client.post(url, q.clone(), 4).await?;
        if r.len() < 12 || r[0..2] != q[0..2] || r[2] & 0x80 == 0 || r[3] & 0x0f != 0 {
            return Err("Antwort ist keine gültige DNS-Antwort".into());
        }
        Ok(t0.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32)
    }

    /// Gemessene Zeit (z. B. aus `probe`) für einen Upstream merken.
    pub fn note_ms(&self, url: &str, ms: u32) {
        if let Some(t) = self.targets.load().iter().find(|t| t.url == url) {
            t.last_ms.store(ms, Ordering::Relaxed);
        }
    }

    /// Zustand je Upstream für die Oberfläche.
    pub fn status_full(&self) -> Vec<TargetStatus> {
        let now = self.now();
        let t = self.targets.load();
        let active = t
            .iter()
            .position(|x| x.bad_until.load(Ordering::Relaxed) <= now);
        t.iter()
            .enumerate()
            .map(|(i, x)| TargetStatus {
                url: x.url.clone(),
                ok: x.bad_until.load(Ordering::Relaxed) <= now,
                ms: Some(x.last_ms.load(Ordering::Relaxed)).filter(|m| *m > 0),
                active: active == Some(i),
            })
            .collect()
    }

    fn now(&self) -> u64 {
        self.born.elapsed().as_secs() + 1
    }

    /// `(Adresse, gesund)` je Upstream, für Anzeige und Gesundheitsprüfung.
    pub fn status(&self) -> Vec<(String, bool)> {
        let now = self.now();
        self.targets
            .load()
            .iter()
            .map(|t| (t.url.clone(), t.bad_until.load(Ordering::Relaxed) <= now))
            .collect()
    }

    pub async fn query(&self, wire: Vec<u8>) -> Result<Vec<u8>, String> {
        self.query_with(&self.client, Bytes::from(wire)).await
    }

    async fn query_with(
        &self,
        transport: &impl DohTransport,
        mut wire: Bytes,
    ) -> Result<Vec<u8>, String> {
        let targets = self.targets.load_full();
        let now = self.now();
        // Zurückgestellte Ziele bleiben als letzte Möglichkeit in der Reihenfolge.
        let (ok, bad): (Vec<_>, Vec<_>) = targets
            .iter()
            .partition(|t| t.bad_until.load(Ordering::Relaxed) <= now);
        let timeout = if targets.len() > 1 { 2 } else { 5 };
        let mut last = None;
        for (i, t) in ok.into_iter().chain(bad).enumerate() {
            let body = if i + 1 == targets.len() {
                std::mem::take(&mut wire)
            } else {
                wire.clone()
            };
            let t0 = Instant::now();
            match transport.post(&t.url, body, timeout).await {
                Ok(r) => {
                    t.bad_until.store(0, Ordering::Relaxed);
                    t.last_ms.store(
                        t0.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32,
                        Ordering::Relaxed,
                    );
                    return Ok(r);
                }
                Err(e) => {
                    t.bad_until
                        .store(self.now() + COOLDOWN.as_secs(), Ordering::Relaxed);
                    last = Some(e);
                }
            }
        }
        Err(last.unwrap_or_else(|| "kein Upstream".into()))
    }
}

trait DohTransport {
    async fn post(&self, url: &str, wire: Bytes, secs: u64) -> Result<Vec<u8>, String>;
}

impl DohTransport for HttpsClient {
    async fn post(&self, url: &str, wire: Bytes, secs: u64) -> Result<Vec<u8>, String> {
        let req = Request::builder()
            .method(Method::POST)
            .uri(url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(Full::new(wire.clone()))
            .map_err(|e| e.to_string())?;
        let fut = self.request(req);
        let resp = tokio::time::timeout(Duration::from_secs(secs), fut)
            .await
            .map_err(|_| "upstream timeout".to_string())?
            .map_err(|e| format!("upstream: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("upstream status {}", resp.status()));
        }
        // Eine DNS-Nachricht ist höchstens 64 KiB groß; mehr ist kein DNS.
        let body = tokio::time::timeout(
            Duration::from_secs(secs),
            http_body_util::Limited::new(resp.into_body(), 65_535).collect(),
        )
        .await
        .map_err(|_| "upstream timeout".to_string())?
        .map_err(|e| format!("upstream: {e}"))?;
        let out = body.to_bytes().to_vec();
        check_response(&wire, &out)?;
        Ok(out)
    }
}

/// Länge des Fragenteils (Name, Typ, Klasse) einer Nachricht mit genau einer Frage ab Byte 12.
fn question_len(msg: &[u8]) -> Option<usize> {
    let mut i = 12;
    loop {
        let l = *msg.get(i)? as usize;
        if l == 0 {
            i += 1;
            break;
        }
        // Kompression ist im Fragenteil unzulässig.
        if l & 0xc0 != 0 {
            return None;
        }
        i += 1 + l;
    }
    let end = i + 4;
    (end <= msg.len()).then_some(end - 12)
}

/// Prüft, dass `resp` die Antwort auf `query` ist: Antwort-Bit, gleiche ID und Opcode, genau eine Frage, die der
/// gestellten entspricht (Groß-/Kleinschreibung egal). Sonst ist es keine verwertbare Antwort dieses Ziels.
pub(crate) fn check_response(query: &[u8], resp: &[u8]) -> Result<(), String> {
    let bad = |m: &str| Err(format!("upstream: {m}"));
    if resp.len() < 12 {
        return bad("Antwort zu kurz");
    }
    if resp[0..2] != query[..2.min(query.len())] {
        return bad("falsche ID");
    }
    if resp[2] & 0x80 == 0 {
        return bad("keine Antwort");
    }
    if (resp[2] ^ query[2]) & 0x78 != 0 {
        return bad("falscher Opcode");
    }
    if resp[4..6] != [0, 1] {
        return bad("falsche Zahl Fragen");
    }
    let (Some(ql), Some(rl)) = (question_len(query), question_len(resp)) else {
        return bad("Frage unlesbar");
    };
    if ql != rl || !query[12..12 + ql].eq_ignore_ascii_case(&resp[12..12 + rl]) {
        return bad("Frage passt nicht");
    }
    Ok(())
}

/// DNS-Anfrage „example.com A“ als Testanfrage.
fn probe_query() -> Vec<u8> {
    let mut q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in ["example", "com"] {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// Prüft eine Upstream-Adresse: nur `https://`, kein Benutzername, Host weder Loopback noch privat.
pub fn validate_url(s: &str) -> Result<String, String> {
    validate_with(s, 200)
}

fn private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => {
            v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || (v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64) // 100.64.0.0/10
        }
        std::net::IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return private_ip(std::net::IpAddr::V4(m));
            }
            v.is_loopback()
                || v.is_unspecified()
                || (v.segments()[0] & 0xfe00) == 0xfc00
                || (v.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Wie `validate_url`, aber zusätzlich muss der Name auf öffentliche Adressen zeigen (Schutz vor SSRF:
/// ein Name, der auf 127.0.0.1 oder 169.254.169.254 zeigt, wird abgelehnt). Ein Name, der sich zwischen
/// Prüfung und Abruf ändert (DNS-Rebinding), wird dadurch nicht erfasst.
pub async fn validate_public(s: &str, max_len: usize) -> Result<String, String> {
    let url = validate_with(s, max_len)?;
    let uri: hyper::Uri = url.parse().map_err(|_| "keine gültige URL".to_string())?;
    let host = uri
        .authority()
        .map(|a| a.host().trim_matches(['[', ']']).to_string())
        .unwrap_or_default();
    let port = uri.port_u16().unwrap_or(443);
    let addrs: Vec<_> = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| "Name nicht auflösbar (Zeitüberschreitung)".to_string())?
    .map_err(|_| "Name nicht auflösbar".to_string())?
    .collect();
    if addrs.is_empty() || addrs.iter().any(|a| private_ip(a.ip())) {
        return Err("zeigt auf eine private oder lokale Adresse".into());
    }
    Ok(url)
}

fn validate_with(s: &str, max_len: usize) -> Result<String, String> {
    let s = s.trim();
    let uri: hyper::Uri = s.parse().map_err(|_| "keine gültige URL".to_string())?;
    if uri.scheme_str() != Some("https") {
        return Err("nur https:// erlaubt".into());
    }
    let auth = uri.authority().ok_or("Host fehlt")?;
    if auth.as_str().contains('@') {
        return Err("Benutzername in der URL nicht erlaubt".into());
    }
    let host = auth.host().trim_matches(['[', ']']);
    if host.is_empty() || s.len() > max_len {
        return Err("Host fehlt oder URL zu lang".into());
    }
    if host == "localhost" || host.ends_with(".local") || host.ends_with(".internal") {
        return Err("lokaler Host nicht erlaubt".into());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if private_ip(ip) {
            return Err("private oder lokale Adresse nicht erlaubt".into());
        }
    }
    Ok(s.to_string())
}

/// Obergrenze für eine Blockliste (die größte gängige, neu registrierte Domains, hat rund 65 MB).
pub const LIST_MAX: usize = 256 << 20;

/// Einfaches Laden einer URL (Listen-Download) mit Größenlimit. Gesamtzeit höchstens 5 Minuten,
/// zwischen zwei Stücken höchstens 60 Sekunden.
pub async fn fetch_text(client: &HttpsClient, url: &str, max: usize) -> Result<String, String> {
    use http_body_util::BodyExt;
    let req = Request::builder()
        .uri(url)
        .header("user-agent", "ostrich/0.0.1")
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    let work = async {
        let resp = tokio::time::timeout(std::time::Duration::from_secs(60), client.request(req))
            .await
            .map_err(|_| "timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("status {}", resp.status()));
        }
        if resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            .is_some_and(|n| n > max)
        {
            return Err("Antwort zu groß".into());
        }
        let mut body = resp.into_body();
        let mut out: Vec<u8> = Vec::new();
        while let Some(frame) =
            tokio::time::timeout(std::time::Duration::from_secs(60), body.frame())
                .await
                .map_err(|_| "timeout".to_string())?
        {
            let frame = frame.map_err(|e| e.to_string())?;
            if let Some(d) = frame.data_ref() {
                if out.len() + d.len() > max {
                    return Err("Antwort zu groß".into());
                }
                out.extend_from_slice(d);
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    };
    tokio::time::timeout(std::time::Duration::from_secs(300), work)
        .await
        .map_err(|_| "timeout".to_string())?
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
    // Antworten der Cloudflare-API und des Haupt-Nodes sind klein; mehr als 16 MiB ist ein Fehler.
    let body = http_body_util::Limited::new(resp.into_body(), 16 << 20)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        erreichbar: Option<&'static str>,
        versuche: std::cell::RefCell<Vec<(String, u64)>>,
    }

    impl DohTransport for Fake {
        async fn post(&self, url: &str, wire: Bytes, secs: u64) -> Result<Vec<u8>, String> {
            self.versuche.borrow_mut().push((url.into(), secs));
            if Some(url) == self.erreichbar {
                Ok(wire.to_vec())
            } else {
                Err(url.into())
            }
        }
    }

    #[tokio::test]
    async fn ausfall_stellt_upstream_zurueck() {
        let u = Upstream::with_fallbacks(https_client(), "a".into(), vec!["b".into()]);
        let mut fake = Fake {
            erreichbar: Some("b"),
            ..Default::default()
        };
        let q = Bytes::from(probe_query());
        assert_eq!(u.query_with(&fake, q.clone()).await.unwrap(), q);
        assert_eq!(fake.versuche.take(), [("a".into(), 2), ("b".into(), 2)]);
        assert!(u.status_full()[1].active);

        u.query_with(&fake, q.clone()).await.unwrap();
        assert_eq!(fake.versuche.take(), [("b".into(), 2)]);

        fake.erreichbar = None;
        assert_eq!(u.query_with(&fake, q.clone()).await.unwrap_err(), "a");
        assert_eq!(fake.versuche.take(), [("b".into(), 2), ("a".into(), 2)]);
        assert!(u.status().iter().all(|(_, ok)| !*ok));

        fake.erreichbar = Some("a");
        u.query_with(&fake, q.clone()).await.unwrap();
        assert_eq!(fake.versuche.take(), [("a".into(), 2)]);
        assert!(u.status_full()[0].active);

        u.set("a".into(), vec![]);
        u.query_with(&fake, q).await.unwrap();
        assert_eq!(fake.versuche.take(), [("a".into(), 5)]);
    }

    #[test]
    fn url_pruefung() {
        assert!(validate_url("https://dns.quad9.net/dns-query").is_ok());
        assert!(validate_url("http://dns.quad9.net/dns-query").is_err());
        assert!(validate_url("https://u:p@x.net/").is_err());
        assert!(validate_url("https://127.0.0.1/dns-query").is_err());
        assert!(validate_url("https://192.168.1.1/dns-query").is_err());
        assert!(validate_url("https://localhost/dns-query").is_err());
        assert!(validate_url("https://1.1.1.1/dns-query").is_ok());
        assert!(validate_url("quatsch").is_err());
        assert!(validate_url("https://169.254.169.254/x").is_err());
        assert!(validate_url("https://100.64.0.1/x").is_err());
        assert!(validate_url("https://[::ffff:127.0.0.1]/x").is_err());
        assert!(validate_url("https://[fe80::1]/x").is_err());
    }

    #[tokio::test]
    async fn set_tauscht_sofort() {
        let u = Upstream::new(https_client(), "https://a.example/q".into());
        u.set(
            "https://b.example/q".into(),
            vec!["https://c.example/q".into()],
        );
        let s = u.status();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].0, "https://b.example/q");
    }

    fn frage(name: &[&str]) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend([0, 0, 1, 0, 1]);
        q
    }

    #[test]
    fn antwort_muss_zur_frage_passen() {
        let q = frage(&["Example", "com"]);
        let mut r = frage(&["example", "COM"]);
        r[2] = 0x81;
        assert!(check_response(&q, &r).is_ok());
        let mut r2 = r.clone();
        r2[2] = 0x01;
        assert!(check_response(&q, &r2).is_err(), "Antwort-Bit fehlt");
        let mut r3 = r.clone();
        r3[1] = 0;
        assert!(check_response(&q, &r3).is_err(), "andere ID");
        let mut r4 = frage(&["example", "org"]);
        r4[2] = 0x81;
        assert!(check_response(&q, &r4).is_err(), "andere Frage");
        let mut r5 = r.clone();
        r5[5] = 2;
        assert!(check_response(&q, &r5).is_err(), "zwei Fragen");
        assert!(check_response(&q, &r[..8]).is_err(), "zu kurz");
        let mut r6 = r.clone();
        r6[2] |= 0x28;
        assert!(check_response(&q, &r6).is_err(), "anderer Opcode");
    }
}
