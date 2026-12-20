//! Klassisches DNS über UDP und TCP. Nur für Adressen aus der Zugriffsliste.
use crate::acl::Acl;
use crate::net::{framed_conn, servfail};
use crate::resolver::Resolver;
use hickory_proto::op::Message;
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};

/// Zu große UDP-Antwort: Header und Frage mit TC-Bit, Client wiederholt über TCP.
fn truncated(resp: &[u8]) -> Vec<u8> {
    match Message::from_bytes(resp) {
        Ok(m) => {
            let mut t = Message::new(
                0,
                hickory_proto::op::MessageType::Query,
                hickory_proto::op::OpCode::Query,
            );
            t.metadata.id = m.metadata.id;
            t.metadata.message_type = m.metadata.message_type;
            t.metadata.op_code = m.metadata.op_code;
            t.metadata.response_code = m.metadata.response_code;
            t.metadata.recursion_desired = m.metadata.recursion_desired;
            t.metadata.recursion_available = m.metadata.recursion_available;
            t.metadata.truncation = true;
            for q in m.queries {
                t.add_query(q.clone());
            }
            t.to_bytes().unwrap_or_else(|_| servfail(resp))
        }
        Err(_) => servfail(resp),
    }
}

pub async fn serve_udp(sock: UdpSocket, res: Arc<Resolver>, acl: Acl) {
    let sock = Arc::new(sock);
    let limit = Arc::new(tokio::sync::Semaphore::new(512));
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        if !acl.allows(peer.ip()) {
            continue; // stumm verwerfen
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let (q, res, sock) = (buf[..n].to_vec(), res.clone(), sock.clone());
        tokio::spawn(async move {
            let _p = permit;
            let max = Message::from_bytes(&q)
                .map(|m| m.max_payload().min(1232) as usize)
                .unwrap_or(512);
            let out = match res.handle_from(&q, None, None, "DNS").await {
                Ok(o) => o,
                Err(e)
                    if e.starts_with("bad query")
                        || e.starts_with("no ")
                        || e.starts_with("not a") =>
                {
                    return;
                }
                Err(e) => {
                    eprintln!("fehler: {e}");
                    servfail(&q)
                }
            };
            let out = if out.len() > max {
                truncated(&out)
            } else {
                out
            };
            let _ = sock.send_to(&out, peer).await;
        });
    }
}

pub async fn serve_tcp(listener: TcpListener, res: Arc<Resolver>, acl: Acl) {
    let limit = Arc::new(tokio::sync::Semaphore::new(256));
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            continue;
        };
        if !acl.allows(peer.ip()) {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let res = res.clone();
        tokio::spawn(async move {
            let _p = permit;
            framed_conn(tcp, res, None, None, None).await;
        });
    }
}
