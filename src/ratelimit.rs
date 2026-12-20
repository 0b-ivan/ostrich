//! Anfragegrenze: pro Client-Adresse und pro Gerät (Schlüssel). Ein geleakter Gerätename oder ein
//! kaputter Client soll den Server nicht fluten und das Log nicht füllen. Token-Bucket: `rate` Anfragen
//! pro Sekunde im Schnitt, kurzzeitig bis `2 × rate` am Stück.
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

#[derive(Debug, Default)]
struct Side {
    rate: f64,
    map: Mutex<HashMap<String, Bucket>>,
}

impl Side {
    fn new(rate: u32) -> Self {
        Self {
            rate: f64::from(rate),
            map: Mutex::default(),
        }
    }

    fn allow(&self, key: &str, now: Instant) -> bool {
        if self.rate <= 0.0 {
            return true;
        }
        let cap = self.rate * 2.0;
        let mut m = self.map.lock().unwrap();
        if m.len() > 20_000 {
            m.retain(|_, b| now.duration_since(b.at).as_secs() < 60);
        }
        let b = m.entry(key.to_string()).or_insert(Bucket {
            tokens: cap,
            at: now,
        });
        let dt = now.duration_since(b.at).as_secs_f64();
        b.tokens = (b.tokens + dt * self.rate).min(cap);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Default)]
pub struct RateLimit {
    ip: Side,
    device: Side,
    pub dropped: AtomicU64,
}

impl RateLimit {
    /// Anfragen pro Sekunde und Client-Adresse bzw. Gerät. 0 = ohne Grenze.
    pub fn new(per_ip: u32, per_device: u32) -> Self {
        Self {
            ip: Side::new(per_ip),
            device: Side::new(per_device),
            dropped: AtomicU64::new(0),
        }
    }

    /// `false` = Anfrage verwerfen. Gibt die laufende Zahl der verworfenen zurück, damit der Aufrufer
    /// nur gelegentlich ins Log schreibt.
    pub fn check(
        &self,
        ip: Option<std::net::IpAddr>,
        device: Option<&str>,
        now: Instant,
    ) -> Result<(), u64> {
        let ok_ip = ip.is_none_or(|a| self.ip.allow(&a.to_string(), now));
        let ok_dev = device.is_none_or(|d| self.device.allow(d, now));
        if ok_ip && ok_dev {
            Ok(())
        } else {
            Err(self.dropped.fetch_add(1, Ordering::Relaxed) + 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn grenze_pro_adresse_und_gerat() {
        let r = RateLimit::new(10, 0);
        let t = Instant::now();
        let ip: Option<std::net::IpAddr> = Some("1.2.3.4".parse().unwrap());
        let ok = (0..30).filter(|_| r.check(ip, None, t).is_ok()).count();
        assert_eq!(ok, 20); // Burst = 2 × Rate
        // andere Adresse unberührt
        assert!(r.check(Some("1.2.3.5".parse().unwrap()), None, t).is_ok());
        // nach einer Sekunde wieder 10 Token
        let later = t + Duration::from_secs(1);
        let ok = (0..30).filter(|_| r.check(ip, None, later).is_ok()).count();
        assert_eq!(ok, 10);
        // Gerät ohne Grenze
        assert!((0..100).all(|_| r.check(None, Some("x"), t).is_ok()));
        let d = RateLimit::new(0, 5);
        let ok = (0..30)
            .filter(|_| d.check(None, Some("x"), t).is_ok())
            .count();
        assert_eq!(ok, 10);
    }
}
