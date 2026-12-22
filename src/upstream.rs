//! DoH-Upstream (RFC 8484, POST) mit offener Verbindung (Keep-Alive).
use arc_swap::ArcSwap;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub type HttpsClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;
/// Client mit festgelegten Zieladressen (siehe `avatar.rs`).
pub type PinnedClient = Client<HttpsConnector<HttpConnector<crate::avatar::Pinned>>, Full<Bytes>>;

/// Namensauflösung, die nur öffentliche Adressen durchlässt. Die Prüfung sitzt im Verbindungsaufbau selbst, also
/// bei jeder Verbindung und für genau die Adressen, mit denen verbunden wird. Ein Name, der erst nach dem
/// Hinzufügen auf eine interne Adresse zeigt (DNS-Rebinding), kommt so nicht durch.
#[derive(Clone)]
pub struct PublicOnly(hyper_util::client::legacy::connect::dns::GaiResolver);

impl tower_service::Service<hyper_util::client::legacy::connect::dns::Name> for PublicOnly {
    type Response = std::vec::IntoIter<std::net::SocketAddr>;
    type Error = std::io::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, name: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
        let fut = self.0.call(name);
        Box::pin(async move {
            let public: Vec<std::net::SocketAddr> =
                fut.await?.filter(|a| !private_ip(a.ip())).collect();
            if public.is_empty() {
                return Err(std::io::Error::other(
                    "zeigt auf eine private oder lokale Adresse",
                ));
            }
            Ok(public.into_iter())
        })
    }
}

/// Client für Adressen, die Mitglieder eingetragen haben (Listen): nur https, nur öffentliche Ziele.
pub type PublicClient = Client<HttpsConnector<HttpConnector<PublicOnly>>, Full<Bytes>>;

#[allow(deprecated)]
pub fn public_client() -> PublicClient {
    let mut http = HttpConnector::new_with_resolver(PublicOnly(
        hyper_util::client::legacy::connect::dns::GaiResolver::new(),
    ));
    http.enforce_http(false);
    let https = HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(rustls::crypto::ring::default_provider())
        .expect("tls provider")
        .https_only()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http);
    Client::builder(TokioExecutor::new()).build(https)
}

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
    /// Ausfälle der Upstreams, die Profile selbst gewählt haben: Adresse -> Sekunden bis zur Wiederholung.
    own: Arc<std::sync::Mutex<std::collections::HashMap<String, u64>>>,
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
            own: Arc::default(),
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
        let r = Wire(&self.client).post(url, q.clone(), 4).await?;
        if r.len() < 12 || r[0..2] != q[0..2] || r[2] & 0x80 == 0 || r[3] & 0x0f != 0 {
            return Err("Antwort ist keine gültige DNS-Antwort".into());
        }
        Ok(t0.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32)
    }

    /// Adresse des Upstreams, der gerade Anfragen bekommt (der erste gesunde).
    pub fn active_url(&self) -> Option<String> {
        self.status_full()
            .into_iter()
            .find(|t| t.active)
            .map(|t| t.url)
    }

    /// Dauer einer A-Anfrage für `name` an genau diese Adresse in ms (für Vergleich und Vorwärmen). Ändert
    /// den Zustand der Upstream-Liste nicht.
    pub async fn time_url(&self, url: &str, name: &str) -> Result<u32, String> {
        let q = name_query(name).ok_or("ungültiger Name")?;
        let t0 = Instant::now();
        let r = Wire(&self.client).post(url, Bytes::from(q), 8).await?;
        if r[3] & 0x0f > 3 {
            return Err("Fehlerantwort".into());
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
        self.query_with(&Wire(&self.client), Bytes::from(wire))
            .await
    }

    /// Anfrage über die Kette eines Profils: zuerst die Upstreams in `chain` (gewählter Upstream, dann sein
    /// eigener Ausweich-Upstream), danach die Liste des Servers. Ein ausgefallener Eintrag wird 30 Sekunden
    /// übersprungen. Leere Kette = nur die Liste des Servers.
    pub async fn query_via(
        &self,
        chain: &[&str],
        after: &[&str],
        wire: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        self.query_via_with(&Wire(&self.client), chain, after, Bytes::from(wire))
            .await
    }

    async fn query_via_with(
        &self,
        transport: &impl DohTransport,
        chain: &[&str],
        after: &[&str],
        wire: Bytes,
    ) -> Result<Vec<u8>, String> {
        if let Ok(r) = self.try_chain(transport, chain, &wire).await {
            return Ok(r);
        }
        let server = self.query_with(transport, wire.clone()).await;
        if server.is_ok() || after.is_empty() {
            return server;
        }
        self.try_chain(transport, after, &wire).await.or(server)
    }

    /// Die Adressen der Reihe nach fragen; ausgefallene (30 s zurückgestellt) und doppelte werden übersprungen.
    async fn try_chain(
        &self,
        transport: &impl DohTransport,
        chain: &[&str],
        wire: &Bytes,
    ) -> Result<Vec<u8>, String> {
        for (i, url) in chain.iter().enumerate() {
            if chain[..i].contains(url) {
                continue;
            }
            let now = self.now();
            let down = self
                .own
                .lock()
                .unwrap()
                .get(*url)
                .is_some_and(|until| *until > now);
            if down {
                continue;
            }
            match transport.post(url, wire.clone(), 3).await {
                Ok(r) => {
                    self.own.lock().unwrap().remove(*url);
                    return Ok(r);
                }
                Err(_) => {
                    self.own
                        .lock()
                        .unwrap()
                        .insert((*url).to_string(), self.now() + COOLDOWN.as_secs());
                }
            }
        }
        Err("kein Upstream der Kette antwortet".into())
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

/// Wählt je Adresse den Weg: `dns://host:port` ist Klartext-DNS (UDP, bei Abschneiden TCP), alles andere DoH.
struct Wire<'a>(&'a HttpsClient);

impl DohTransport for Wire<'_> {
    async fn post(&self, url: &str, wire: Bytes, secs: u64) -> Result<Vec<u8>, String> {
        match url.strip_prefix("dns://") {
            Some(addr) => plain_dns(addr, &wire, secs).await,
            None => self.0.post(url, wire, secs).await,
        }
    }
}

/// Klartext-DNS an einen lokalen Resolver (z. B. Unbound). UDP; ist die Antwort abgeschnitten (TC), TCP.
async fn plain_dns(addr: &str, wire: &[u8], secs: u64) -> Result<Vec<u8>, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let limit = Duration::from_secs(secs);
    let work = async {
        let target = tokio::net::lookup_host(addr)
            .await
            .map_err(|e| format!("upstream: {e}"))?
            .next()
            .ok_or("upstream: Adresse nicht auflösbar")?;
        let bind = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = tokio::net::UdpSocket::bind(bind)
            .await
            .map_err(|e| format!("upstream: {e}"))?;
        sock.connect(target)
            .await
            .map_err(|e| format!("upstream: {e}"))?;
        sock.send(wire)
            .await
            .map_err(|e| format!("upstream: {e}"))?;
        // Die Anfrage nennt höchstens 1232 Byte (EDNS); mehr schickt ein Resolver per UDP nicht, sonst kommt TC und TCP.
        let mut buf = vec![0u8; 4096];
        let n = sock
            .recv(&mut buf)
            .await
            .map_err(|e| format!("upstream: {e}"))?;
        buf.truncate(n);
        if buf.len() >= 4 && buf[2] & 0x02 != 0 {
            let mut tcp = tokio::net::TcpStream::connect(target)
                .await
                .map_err(|e| format!("upstream: {e}"))?;
            let len = u16::try_from(wire.len()).map_err(|_| "upstream: Anfrage zu lang")?;
            let mut out = len.to_be_bytes().to_vec();
            out.extend_from_slice(wire);
            tcp.write_all(&out)
                .await
                .map_err(|e| format!("upstream: {e}"))?;
            let mut l = [0u8; 2];
            tcp.read_exact(&mut l)
                .await
                .map_err(|e| format!("upstream: {e}"))?;
            let mut body = vec![0u8; u16::from_be_bytes(l) as usize];
            tcp.read_exact(&mut body)
                .await
                .map_err(|e| format!("upstream: {e}"))?;
            buf = body;
        }
        check_response(wire, &buf)?;
        Ok(buf)
    };
    tokio::time::timeout(limit, work)
        .await
        .map_err(|_| "upstream timeout".to_string())?
}

/// Prüft die Adresse eines Upstreams aus der Oberfläche: `dns://host:port` (Klartext, auch lokal, für einen
/// Resolver auf demselben Rechner) oder eine öffentliche https-Adresse. Nur der Admin kommt hierher.
pub async fn validate_upstream(s: &str, max_len: usize) -> Result<String, String> {
    let s = s.trim();
    if let Some(addr) = s.strip_prefix("dns://") {
        let ok = addr.len() <= 100
            && addr.rsplit_once(':').is_some_and(|(h, p)| {
                !h.is_empty()
                    && p.parse::<u16>().is_ok_and(|p| p > 0)
                    && h.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')
                    })
            });
        return if ok {
            Ok(s.to_string())
        } else {
            Err("erwartet dns://host:port".into())
        };
    }
    validate_public(s, max_len).await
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
        // Eine DNS-Nachricht ist höchstens 64 KiB groß; mehr ist kein DNS.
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

/// DNS-Anfrage „name A“ mit zufälliger ID. `None`, wenn der Name nicht als DNS-Name taugt.
pub fn name_query(name: &str) -> Option<Vec<u8>> {
    static N: AtomicU32 = AtomicU32::new(0x1234);
    let id = (N.fetch_add(0x9e37, Ordering::Relaxed) >> 3) as u16;
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    for l in name.split('.') {
        if l.is_empty() || l.len() > 63 || !l.is_ascii() {
            return None;
        }
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    Some(q)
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
                || v.octets()[0] == 0 // 0.0.0.0/8
                || v.is_multicast()
                || v.octets()[0] >= 240 // 240.0.0.0/4, reserviert
                || (v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64) // 100.64.0.0/10
                || (v.octets()[0] == 192 && v.octets()[1] == 0 && v.octets()[2] == 0) // 192.0.0.0/24
                || (v.octets()[0] == 198 && (v.octets()[1] & 0xfe) == 18) // 198.18.0.0/15
        }
        std::net::IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return private_ip(std::net::IpAddr::V4(m));
            }
            let g = v.segments();
            // NAT64 (64:ff9b::/96) und 6to4 (2002::/16) tragen eine IPv4-Adresse: dieselbe Prüfung.
            let embedded = |a: u16, b: u16| {
                std::net::Ipv4Addr::new((a >> 8) as u8, a as u8, (b >> 8) as u8, b as u8)
            };
            if g[0] == 0x64 && g[1] == 0xff9b && g[2..6] == [0; 4] {
                return private_ip(std::net::IpAddr::V4(embedded(g[6], g[7])));
            }
            if g[0] == 0x2002 {
                return private_ip(std::net::IpAddr::V4(embedded(g[1], g[2])));
            }
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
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

pub(crate) fn validate_with(s: &str, max_len: usize) -> Result<String, String> {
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
    if let Ok(ip) = host.parse::<std::net::IpAddr>()
        && private_ip(ip)
    {
        return Err("private oder lokale Adresse nicht erlaubt".into());
    }
    Ok(s.to_string())
}

/// Obergrenze für eine Blockliste (die größte gängige, neu registrierte Domains, hat rund 65 MB).
pub const LIST_MAX: usize = 256 << 20;

/// Einfaches Laden einer URL (Listen-Download) mit Größenlimit. Gesamtzeit höchstens 5 Minuten,
/// zwischen zwei Stücken höchstens 60 Sekunden.
pub async fn fetch_text<C>(
    client: &Client<C, Full<Bytes>>,
    url: &str,
    max: usize,
) -> Result<String, String>
where
    C: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
{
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
    // Antworten der Cloudflare-API und des Haupt-Nodes sind klein; mehr als 16 MiB ist ein Fehler.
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
    fetch_bytes_with(client, url, max).await
}

pub async fn fetch_bytes_with<C>(
    client: &Client<C, Full<Bytes>>,
    url: &str,
    max: usize,
) -> Result<Vec<u8>, String>
where
    C: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
{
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
    #[tokio::test]
    async fn oeffentlicher_client_verbindet_nie_zu_privaten_adressen() {
        use tower_service::Service;
        // `localhost` löst auf 127.0.0.1 und ::1 auf: Die Auflösung liefert nichts, nicht nur keine Verbindung.
        let mut r = PublicOnly(hyper_util::client::legacy::connect::dns::GaiResolver::new());
        let e = r.call("localhost".parse().unwrap()).await.unwrap_err();
        assert!(e.to_string().contains("privat"), "{e}");
        let c = public_client();
        // Klartext-http geht über diesen Client nie.
        assert!(
            fetch_text(&c, "http://example.com/liste.txt", 1000)
                .await
                .is_err()
        );
    }

    #[test]
    fn private_adressen_inkl_eingebetteter_v4() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        for a in [
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.0.8",
            "198.19.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "ff02::1",
            "fd00::1",
            "fe80::1",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(private_ip(ip(a)), "{a} muss privat sein");
        }
        for a in [
            "1.1.1.1",
            "9.9.9.9",
            "8.8.8.8",
            "2606:4700::1111",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(!private_ip(ip(a)), "{a} ist öffentlich");
        }
    }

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
    async fn gewaehlter_upstream_zuerst_dann_liste_des_servers() {
        let u = Upstream::with_fallbacks(https_client(), "a".into(), vec![]);
        let fake = Fake {
            erreichbar: Some("w"),
            versuche: Default::default(),
        };
        // Der gewählte Upstream antwortet: der Server-Upstream wird nicht gefragt.
        assert!(
            u.query_via_with(&fake, &["w"], &[], Bytes::from_static(b"x"))
                .await
                .is_ok()
        );
        assert_eq!(fake.versuche.borrow().len(), 1);
        // Er fällt aus: Anfrage geht an die Liste des Servers, danach wird er übersprungen.
        let fake = Fake {
            erreichbar: Some("a"),
            versuche: Default::default(),
        };
        assert!(
            u.query_via_with(&fake, &["w"], &[], Bytes::from_static(b"x"))
                .await
                .is_ok()
        );
        let v: Vec<String> = fake
            .versuche
            .borrow()
            .iter()
            .map(|(a, _)| a.clone())
            .collect();
        assert_eq!(v, ["w", "a"]);
        fake.versuche.borrow_mut().clear();
        assert!(
            u.query_via_with(&fake, &["w"], &[], Bytes::from_static(b"x"))
                .await
                .is_ok()
        );
        let v: Vec<String> = fake
            .versuche
            .borrow()
            .iter()
            .map(|(a, _)| a.clone())
            .collect();
        assert_eq!(v, ["a"], "ausgefallener Upstream wird übersprungen");
        // Ohne Wahl: nur die Liste des Servers.
        fake.versuche.borrow_mut().clear();
        assert!(
            u.query_via_with(&fake, &[], &[], Bytes::from_static(b"x"))
                .await
                .is_ok()
        );
        assert_eq!(fake.versuche.borrow().len(), 1);
    }

    #[tokio::test]
    async fn kette_gewaehlt_dann_eigener_fallback_dann_server() {
        let u = Upstream::with_fallbacks(https_client(), "a".into(), vec![]);
        // Upstream und Fallback des Profils fallen aus, der Server antwortet.
        let fake = Fake {
            erreichbar: Some("a"),
            versuche: Default::default(),
        };
        assert!(
            u.query_via_with(&fake, &["w", "f"], &[], Bytes::from_static(b"x"))
                .await
                .is_ok()
        );
        let v: Vec<String> = fake
            .versuche
            .borrow()
            .iter()
            .map(|(a, _)| a.clone())
            .collect();
        assert_eq!(v, ["w", "f", "a"]);
        // Nur der Fallback antwortet: der Server wird nicht gefragt.
        let fake = Fake {
            erreichbar: Some("f2"),
            versuche: Default::default(),
        };
        assert!(
            u.query_via_with(&fake, &["w2", "f2"], &[], Bytes::from_static(b"x"))
                .await
                .is_ok()
        );
        let v: Vec<String> = fake
            .versuche
            .borrow()
            .iter()
            .map(|(a, _)| a.clone())
            .collect();
        assert_eq!(v, ["w2", "f2"]);
        // Gleiche Adresse zweimal in der Kette wird nur einmal gefragt.
        let fake = Fake {
            erreichbar: None,
            versuche: Default::default(),
        };
        let _ = u
            .query_via_with(&fake, &["x", "x"], &[], Bytes::from_static(b"x"))
            .await;
        let n = fake
            .versuche
            .borrow()
            .iter()
            .filter(|(a, _)| a == "x")
            .count();
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn fallback_ohne_eigenen_upstream_kommt_nach_dem_server() {
        let u = Upstream::with_fallbacks(https_client(), "a".into(), vec![]);
        let fake = Fake {
            erreichbar: Some("f"),
            versuche: Default::default(),
        };
        assert!(
            u.query_via_with(&fake, &[], &["f"], Bytes::from_static(b"x"))
                .await
                .is_ok()
        );
        let v: Vec<String> = fake
            .versuche
            .borrow()
            .iter()
            .map(|(a, _)| a.clone())
            .collect();
        assert_eq!(v, ["a", "f"]);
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

    #[tokio::test]
    async fn klartext_upstream_beantwortet_und_faellt_auf_tcp_zurueck() {
        // Falscher Server: UDP antwortet abgeschnitten (TC), TCP liefert die volle Antwort.
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp.local_addr().unwrap().port();
        let tcp = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            let (n, from) = udp.recv_from(&mut b).await.unwrap();
            let mut r = b[..n].to_vec();
            r[2] |= 0x82; // Antwort + abgeschnitten
            udp.send_to(&r, from).await.unwrap();
        });
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut c, _) = tcp.accept().await.unwrap();
            let mut l = [0u8; 2];
            c.read_exact(&mut l).await.unwrap();
            let mut q = vec![0u8; u16::from_be_bytes(l) as usize];
            c.read_exact(&mut q).await.unwrap();
            q[2] |= 0x80;
            q[3] |= 0x80;
            c.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
            c.write_all(&q).await.unwrap();
        });
        let q = probe_query();
        let r = plain_dns(&format!("127.0.0.1:{port}"), &q, 3)
            .await
            .unwrap();
        assert_eq!(r[2] & 0x82, 0x80, "TCP-Antwort, nicht abgeschnitten");
        assert!(plain_dns("127.0.0.1:1", &q, 1).await.is_err());
    }

    #[tokio::test]
    async fn klartext_adresse_pruefen() {
        assert!(validate_upstream("dns://127.0.0.1:5335", 200).await.is_ok());
        assert!(validate_upstream("dns://unbound:53", 200).await.is_ok());
        assert!(validate_upstream("dns://[::1]:5335", 200).await.is_ok());
        assert!(validate_upstream("dns://127.0.0.1", 200).await.is_err());
        assert!(validate_upstream("dns://:53", 200).await.is_err());
        assert!(validate_upstream("dns://a/b:53", 200).await.is_err());
        assert!(validate_upstream("http://x.net", 200).await.is_err());
    }

    #[test]
    fn name_anfrage() {
        let q = name_query("Example.com.").unwrap();
        assert_eq!(&q[12..], b"\x07Example\x03com\x00\x00\x01\x00\x01");
        assert!(name_query("").is_none());
        assert!(name_query("a..b").is_none());
        assert!(name_query(&"a".repeat(64)).is_none());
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
