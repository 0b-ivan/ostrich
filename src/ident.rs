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
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    valid.then(|| Some(name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths() {
        assert_eq!(device_from_path("/dns-query"), Some(None));
        assert_eq!(device_from_path("/dns-query/pixel-8"), Some(Some("pixel-8".into())));
        assert_eq!(device_from_path("/dns-query/a/b"), None);
        assert_eq!(device_from_path("/other"), None);
        assert_eq!(device_from_path("/dns-queryx"), None);
    }
}
