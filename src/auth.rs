//! Passwort (PBKDF2-HMAC-SHA256 über ring), Zufallswerte, Sessions.
use ring::{
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::Mutex;

const ITER: u32 = 100_000;

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    SystemRandom::new().fill(&mut b).expect("rng");
    hex(&b)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 * bytes.len());
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Format: `pbkdf2$<iter>$<salt hex>$<hash hex>`
pub fn hash_password(pw: &str) -> String {
    let mut salt = [0u8; 16];
    SystemRandom::new().fill(&mut salt).expect("rng");
    let mut out = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(ITER).unwrap(),
        &salt,
        pw.as_bytes(),
        &mut out,
    );
    format!("pbkdf2${ITER}${}${}", hex(&salt), hex(&out))
}

pub fn verify_password(pw: &str, stored: &str) -> bool {
    let p: Vec<&str> = stored.split('$').collect();
    if p.len() != 4 || p[0] != "pbkdf2" {
        return false;
    }
    let (Some(iter), Some(salt), Some(hash)) = (
        p[1].parse::<u32>().ok().and_then(NonZeroU32::new),
        unhex(p[2]),
        unhex(p[3]),
    ) else {
        return false;
    };
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        &salt,
        pw.as_bytes(),
        &hash,
    )
    .is_ok()
}

const SESSION_SECS: u64 = 12 * 3600;

/// Ablauf, Nutzer (`None` = Admin) und `sub` des Anmeldeservers (leer bei Passwort-Anmeldung).
type Session = (u64, Option<String>, String, Option<String>);

#[derive(Default)]
pub struct Sessions(Mutex<HashMap<String, Session>>);

impl Sessions {
    pub fn create(&self, now: u64, who: Option<String>) -> String {
        self.create_for(now, who, "")
    }
    /// Sitzung mit der Kennung (`sub`) des Anmeldeservers, damit dessen Abmeldung sie beenden kann.
    pub fn create_for(&self, now: u64, who: Option<String>, sub: &str) -> String {
        self.create_as(now, who, sub, None)
    }
    /// Wie `create_for`, mit eigenem Konto (`me`) für Admins, die per SSO kommen: `who` bleibt `None` (sieht alles),
    /// neue Profile und Geräte gehören aber `me`.
    pub fn create_as(
        &self,
        now: u64,
        who: Option<String>,
        sub: &str,
        me: Option<String>,
    ) -> String {
        let t = random_hex(32);
        let mut g = self.0.lock().unwrap();
        g.retain(|_, (exp, _, _, _)| *exp > now);
        g.insert(t.clone(), (now + SESSION_SECS, who, sub.to_string(), me));
        t
    }
    /// Eigenes Konto der Sitzung: Mitglied oder SSO-Admin. `None` beim Passwort-Admin.
    pub fn me(&self, token: &str, now: u64) -> Option<String> {
        let g = self.0.lock().unwrap();
        let (exp, who, _, me) = g.get(token)?;
        if *exp <= now {
            return None;
        }
        who.clone().or_else(|| me.clone())
    }
    /// Alle Sitzungen dieser `sub` beenden (Back-Channel-Logout). Gibt die Anzahl zurück.
    pub fn drop_sub(&self, sub: &str) -> usize {
        if sub.is_empty() {
            return 0;
        }
        let mut g = self.0.lock().unwrap();
        let n = g.len();
        g.retain(|_, (_, _, s, _)| s != sub);
        n - g.len()
    }
    /// Wer ist angemeldet? Äußeres `None` = keine gültige Sitzung, inneres `None` = Admin.
    pub fn who(&self, token: &str, now: u64) -> Option<Option<String>> {
        self.0
            .lock()
            .unwrap()
            .get(token)
            .filter(|(exp, _, _, _)| *exp > now)
            .map(|(_, w, _, _)| w.clone())
    }
    /// Wurde diese Sitzung per SSO eröffnet? (`sub` des Anmeldeservers, sonst `None`.)
    pub fn sub(&self, token: &str, now: u64) -> Option<String> {
        self.0
            .lock()
            .unwrap()
            .get(token)
            .filter(|(exp, _, sub, _)| *exp > now && !sub.is_empty())
            .map(|(_, _, sub, _)| sub.clone())
    }
    /// Alle Sitzungen beenden, die per Passwort eröffnet wurden (nach dem Abschalten des Passwort-Logins).
    pub fn drop_password(&self) {
        self.0
            .lock()
            .unwrap()
            .retain(|_, (_, _, sub, _)| !sub.is_empty());
    }
    pub fn valid(&self, token: &str, now: u64) -> bool {
        self.who(token, now).is_some()
    }
    /// Alle Sitzungen eines Nutzers beenden (Passwort geändert, Nutzer gelöscht).
    pub fn drop_user(&self, id: &str) {
        self.0
            .lock()
            .unwrap()
            .retain(|_, (_, w, _, me)| w.as_deref() != Some(id) && me.as_deref() != Some(id));
    }
    /// Alle Sitzungen außer `keep` beenden.
    pub fn retain_only(&self, keep: Option<&str>) {
        self.0
            .lock()
            .unwrap()
            .retain(|t, (_, w, _, _)| Some(t.as_str()) == keep || w.is_some());
    }
    pub fn destroy(&self, token: &str) {
        self.0.lock().unwrap().remove(token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hex_ist_klein_und_zweistellig() {
        let bytes: Vec<_> = (0..=u8::MAX).collect();
        let text = hex(&bytes);
        assert!(text.bytes().all(|b| !b.is_ascii_uppercase()));
        assert_eq!(unhex(&text), Some(bytes));
    }

    #[test]
    fn password_and_sessions() {
        let h = hash_password("geheim");
        assert!(verify_password("geheim", &h));
        assert!(!verify_password("falsch", &h));
        assert!(!verify_password("x", "müll"));
        let s = Sessions::default();
        let t = s.create(100, None);
        assert!(s.valid(&t, 101));
        assert!(!s.valid(&t, 100 + SESSION_SECS));
        assert!(!s.valid("nope", 101));
        let t2 = s.create(100, None);
        s.retain_only(Some(&t2));
        assert!(!s.valid(&t, 101) && s.valid(&t2, 101));
        s.destroy(&t2);
        assert!(!s.valid(&t2, 101));
        let a = s.create_for(100, None, "sub-1");
        let b = s.create_for(100, Some("anna".into()), "sub-1");
        let c = s.create_for(100, None, "sub-2");
        assert_eq!(s.drop_sub("sub-1"), 2);
        assert!(!s.valid(&a, 101) && !s.valid(&b, 101) && s.valid(&c, 101));
        assert_eq!(s.drop_sub(""), 0, "Passwort-Sitzungen haben keine sub");
        let pw = s.create(100, None);
        assert_eq!(s.sub(&c, 101).as_deref(), Some("sub-2"));
        assert_eq!(s.sub(&pw, 101), None);
        s.drop_password();
        assert!(!s.valid(&pw, 101) && s.valid(&c, 101), "SSO-Sitzung bleibt");
    }
}
