//! Pfad -> Gerät. `/dns-query` = anonym, `/dns-query/<gerät>` = benanntes Gerät.

pub const BASE: &str = "/dns-query";

/// `None` = Pfad gehört nicht zum DoH-Endpunkt. `Some(None)` = anonym.
pub fn device_from_path(path: &str) -> Option<Option<String>> {
    let rest = path.strip_prefix(BASE)?;
    if rest.is_empty() || rest == "/" {
        return Some(None);
    }
    let name = rest.strip_prefix('/')?;
    let valid = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    valid.then(|| Some(name.to_string()))
}

/// DoT: `handy.dns.example.com` -> `handy`. Der nackte Hostname (`dns.example.com`) ist anonym.
/// Fremde SNI oder mehrere Labels vor der Domain -> `None` (anonym), damit nichts Unsinniges im Log landet.
pub fn device_from_sni(sni: Option<&str>, domain: &str) -> Option<String> {
    let sni = sni?.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_matches('.').to_ascii_lowercase();
    let label = sni.strip_suffix(&domain)?.strip_suffix('.')?;
    let valid = !label.is_empty()
        && label.len() <= 32
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    valid.then(|| label.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths() {
        assert_eq!(device_from_path("/dns-query"), Some(None));
        assert_eq!(
            device_from_path("/dns-query/pixel-8"),
            Some(Some("pixel-8".into()))
        );
        assert_eq!(device_from_path("/dns-query/a/b"), None);
        assert_eq!(device_from_path("/other"), None);
        assert_eq!(device_from_path("/dns-queryx"), None);
    }
    #[test]
    fn sni() {
        let d = "dns.example.com";
        assert_eq!(
            device_from_sni(Some("Pixel-8.dns.example.com"), d),
            Some("pixel-8".into())
        );
        assert_eq!(device_from_sni(Some("dns.example.com"), d), None);
        assert_eq!(device_from_sni(Some("a.b.dns.example.com"), d), None);
        assert_eq!(device_from_sni(Some("x.evil.com"), d), None);
        assert_eq!(device_from_sni(Some("xdns.example.com"), d), None);
        assert_eq!(device_from_sni(None, d), None);
    }
}
