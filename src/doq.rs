//! DoQ (RFC 9250): DNS über QUIC, UDP-Port 853. Profil und Gerät kommen wie bei DoT aus dem SNI.
//! Jede Anfrage läuft auf einem eigenen bidirektionalen Stream, 2-Byte-Länge davor wie bei DoT.
use crate::net::{DOT_MAX_PER_IP, MAX_QUERY, PerIp, servfail};
use crate::resolver::Resolver;
use crate::tls::TlsSet;
use quinn::crypto::rustls::HandshakeData;
use std::sync::Arc;
use std::time::Duration;

/// RFC 9250 §4.3: Fehlercodes beim Schließen.
const DOQ_NO_ERROR: u32 = 0;
const DOQ_PROTOCOL_ERROR: u32 = 2;
const MAX_CONNECTIONS: usize = 256;
const STREAMS_PER_CONNECTION: u32 = 32;

/// Bindet den UDP-Socket. Getrennt von `serve`, damit Fehler beim Start auffallen.
pub fn bind(addr: &str, tls: &TlsSet) -> Result<quinn::Endpoint, String> {
    let sock_addr: std::net::SocketAddr = addr.parse().map_err(|e| format!("{addr}: {e}"))?;
    let socket = std::net::UdpSocket::bind(sock_addr).map_err(|e| format!("UDP {addr}: {e}"))?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some((*server_config(tls)).clone()),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| format!("UDP {addr}: {e}"))
}

fn server_config(tls: &TlsSet) -> Arc<quinn::ServerConfig> {
    let mut cfg = quinn::ServerConfig::with_crypto(tls.doq.load_full());
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(STREAMS_PER_CONNECTION.into())
        .max_concurrent_uni_streams(0u8.into())
        .max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    cfg.transport_config(Arc::new(transport));
    Arc::new(cfg)
}

pub async fn serve(
    endpoint: quinn::Endpoint,
    tls: Arc<TlsSet>,
    res: Arc<Resolver>,
    domain: String,
) {
    let limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let per_ip = Arc::new(PerIp::default());
    while let Some(incoming) = endpoint.accept().await {
        // Gefälschte Absenderadressen: erst nach Adressprüfung (Retry) wird geantwortet,
        // sonst ließe sich der Server für Verstärkungsangriffe missbrauchen.
        if !incoming.remote_address_validated() {
            let _ = incoming.retry();
            continue;
        }
        let peer = incoming.remote_address().ip();
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let Some(slot) = per_ip.enter(peer, DOT_MAX_PER_IP) else {
            incoming.refuse();
            continue;
        };
        let cfg = server_config(&tls);
        let (res, domain) = (res.clone(), domain.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _slot = slot;
            let Ok(connecting) = incoming.accept_with(cfg) else {
                return;
            };
            let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(10), connecting).await
            else {
                return;
            };
            connection(conn, res, &domain, peer).await;
        });
    }
}

async fn connection(
    conn: quinn::Connection,
    res: Arc<Resolver>,
    domain: &str,
    peer: std::net::IpAddr,
) {
    let sni = conn
        .handshake_data()
        .and_then(|d| d.downcast::<HandshakeData>().ok())
        .and_then(|d| d.server_name.clone());
    // Ohne gültigen Schlüssel im Hostnamen wird die Verbindung ohne Antwort geschlossen.
    let Some((slug, device)) = crate::ident::parse_sni(sni.as_deref(), domain) else {
        conn.close(DOQ_NO_ERROR.into(), b"");
        return;
    };
    let Some(access) = res.live.authorize(&slug, crate::querylog::now_secs()) else {
        conn.close(DOQ_NO_ERROR.into(), b"");
        return;
    };
    let device = match &access {
        crate::live::Access::Device(n) => Some(n.clone()),
        crate::live::Access::Legacy => crate::live::legacy_label(device),
    };
    let grant = Arc::new((slug, access));
    while let Ok((send, recv)) = conn.accept_bi().await {
        let (res, device, grant, conn) = (res.clone(), device.clone(), grant.clone(), conn.clone());
        tokio::spawn(async move {
            if stream(send, recv, &res, device.as_deref(), peer, &grant)
                .await
                .is_err()
            {
                conn.close(DOQ_PROTOCOL_ERROR.into(), b"");
            }
        });
    }
}

/// `Err` = Protokollverstoß, die Verbindung wird beendet.
async fn stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    res: &Arc<Resolver>,
    device: Option<&str>,
    peer: std::net::IpAddr,
    grant: &(String, crate::live::Access),
) -> Result<(), ()> {
    let buf = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(MAX_QUERY + 2))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let (len, wire) = buf.split_first_chunk::<2>().ok_or(())?;
    if wire.is_empty() || usize::from(u16::from_be_bytes(*len)) != wire.len() {
        return Err(());
    }
    // Entzogener Schlüssel: keine Antwort mehr auf offenen Verbindungen.
    if res
        .live
        .authorize(&grant.0, crate::querylog::now_secs())
        .as_ref()
        != Some(&grant.1)
    {
        return Err(());
    }
    let out = match res.handle_from(wire, device, Some(peer), "DoQ").await {
        Ok(o) => o,
        Err(e) if e.starts_with("bad query") || e.starts_with("no ") || e.starts_with("not a") => {
            return Err(());
        }
        Err(e) => {
            eprintln!("fehler: {e}");
            servfail(wire)
        }
    };
    let mut frame = Vec::with_capacity(out.len() + 2);
    frame.extend((out.len() as u16).to_be_bytes());
    frame.extend(out);
    send.write_all(&frame).await.map_err(|_| ())?;
    send.finish().map_err(|_| ())?;
    Ok(())
}
