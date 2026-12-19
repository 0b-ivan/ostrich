//! DoH-Pfad `/dns-query/<schlüssel>[/<gerät>]` und DoT-SNI -> Gerät.

pub const BASE: &str = "/dns-query";

pub(crate) fn valid_label(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Zerlegt den Pfad in (Schlüssel, Gerät). `None` = kein gültiger DoH-Pfad. Der Schlüssel wird hier nicht geprüft.
pub fn parse_doh_path(path: &str) -> Option<(&str, Option<String>)> {
    let rest = path.strip_prefix(BASE)?.strip_prefix('/')?;
    let (slug, device) = match rest.split_once('/') {
        Some((s, d)) => (s, Some(d)),
        None => (rest, None),
    };
    if !valid_label(slug, 64) {
        return None;
    }
    match device {
        None | Some("") => Some((slug, None)),
        Some(d) if valid_label(d, 32) => Some((slug, Some(d.to_string()))),
        _ => None,
    }
}

/// DoT: `<gerät>--<schlüssel>.dns.example.com` -> (Schlüssel, Gerät). `<schlüssel>.dns.example.com` ist anonym.
/// Der Schlüssel besteht nur aus a-z und 2-7, deshalb trennt das letzte `--` eindeutig.
/// `None` = kein gültiger Hostname (kein Schlüssel, fremde Domain, mehrere Labels).
pub fn parse_sni(sni: Option<&str>, domain: &str) -> Option<(String, Option<String>)> {
    let sni = sni?.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_matches('.').to_ascii_lowercase();
    let label = sni.strip_suffix(&domain)?.strip_suffix('.')?;
    match label.rsplit_once("--") {
        Some((device, slug)) if valid_label(device, 32) && valid_label(slug, 64) => {
            Some((slug.to_string(), Some(device.to_string())))
        }
        Some(_) => None,
        None => valid_label(label, 64).then(|| (label.to_string(), None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths() {
        assert_eq!(parse_doh_path("/dns-query/k3y"), Some(("k3y", None)));
        assert_eq!(parse_doh_path("/dns-query/k3y/"), Some(("k3y", None)));
        assert_eq!(
            parse_doh_path("/dns-query/k3y/pixel-8"),
            Some(("k3y", Some("pixel-8".into())))
        );
        assert_eq!(parse_doh_path("/dns-query"), None);
        assert_eq!(parse_doh_path("/dns-query/"), None);
        assert_eq!(parse_doh_path("/dns-query/k3y/a/b"), None);
        assert_eq!(parse_doh_path("/other/k3y"), None);
        assert_eq!(parse_doh_path("/dns-queryx/k3y"), None);
    }
    #[test]
    fn sni() {
        let d = "dns.example.com";
        let ok = |h: &str| parse_sni(Some(h), d);
        assert_eq!(
            ok("Pixel-8--k3y.dns.example.com"),
            Some(("k3y".into(), Some("pixel-8".into())))
        );
        assert_eq!(
            ok("a--b--k3y.dns.example.com"),
            Some(("k3y".into(), Some("a--b".into())))
        );
        assert_eq!(ok("k3y.dns.example.com"), Some(("k3y".into(), None)));
        assert_eq!(ok("dns.example.com"), None);
        assert_eq!(ok("--k3y.dns.example.com"), None);
        assert_eq!(ok("x--.dns.example.com"), None);
        assert_eq!(ok("a.b--k3y.dns.example.com"), None);
        assert_eq!(ok("x--k3y.evil.com"), None);
        assert_eq!(ok("x--k3ydns.example.com"), None);
        assert_eq!(parse_sni(None, d), None);
    }
}
