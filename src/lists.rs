//! Listenformate: Hosts, AdBlock (`||domain^`), reine Domainliste. Format wird je Zeile erkannt.
use crate::filter::DomainSet;

pub fn parse_into(text: &str, set: &mut DomainSet) {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("||") {
            // AdBlock: nur `||domain^` und `||domain` (Pfad- oder $-Regeln ohne ^ werden übersprungen)
            let end = rest.find(['^', '$', '/']);
            if matches!(end.map(|i| rest.as_bytes()[i]), Some(b'$') | Some(b'/')) {
                continue;
            }
            let dom = &rest[..end.unwrap_or(rest.len())];
            push(dom, set);
            continue;
        }
        let mut it = line.split_whitespace();
        let first = it.next().unwrap_or("");
        match first {
            "0.0.0.0" | "127.0.0.1" | "::" | "::1" => {
                for d in it {
                    if d.starts_with('#') {
                        break;
                    }
                    if !matches!(d, "localhost" | "localhost.localdomain" | "local" | "broadcasthost" | "0.0.0.0") {
                        push(d, set);
                    }
                }
            }
            _ => push(first, set),
        }
    }
}

fn push(d: &str, set: &mut DomainSet) {
    let d = d.trim().trim_start_matches("*.");
    let ok = d.contains('.')
        && d.len() <= 253
        && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    if ok {
        set.insert(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formats() {
        let mut s = DomainSet::new();
        parse_into(
            "# c\n0.0.0.0 a.example.com b.example.com # x\n127.0.0.1 localhost\n||c.example.net^\n||d.example.net^$third-party\nplain.example.org\n! comment\n",
            &mut s,
        );
        for d in ["a.example.com", "b.example.com", "c.example.net", "plain.example.org"] {
            assert!(s.matches(d), "{d}");
        }
        assert!(!s.matches("localhost"));
        assert_eq!(s.len(), 5);
    }
}

use crate::config::Config;
use crate::filter::Filter;
use crate::upstream::{fetch_text, HttpsClient};
use std::hash::{Hash, Hasher};

fn cache_file(cfg: &Config, src: &str) -> std::path::PathBuf {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    src.hash(&mut h);
    cfg.data_dir.join(format!("list-{:016x}.txt", h.finish()))
}

/// Baut aus Config + Listen einen frischen Filter. Download-Fehler fallen auf die Plattenkopie zurück.
pub async fn build_filter(cfg: &Config, client: &HttpsClient) -> Filter {
    let mut f = Filter::default();
    for d in &cfg.allow {
        f.allow.insert(d);
    }
    for d in &cfg.deny {
        f.deny.insert(d);
    }
    let _ = std::fs::create_dir_all(&cfg.data_dir);
    for src in &cfg.lists {
        let text = if src.starts_with("http://") || src.starts_with("https://") {
            let path = cache_file(cfg, src);
            match fetch_text(client, src).await {
                Ok(t) => {
                    let _ = std::fs::write(&path, &t);
                    Some(t)
                }
                Err(e) => {
                    eprintln!("liste {src}: {e}; nutze Plattenkopie");
                    std::fs::read_to_string(&path).ok()
                }
            }
        } else {
            std::fs::read_to_string(src).map_err(|e| eprintln!("liste {src}: {e}")).ok()
        };
        if let Some(t) = text {
            let before = f.list.len();
            parse_into(&t, &mut f.list);
            eprintln!("liste {src}: {} Einträge", f.list.len() - before);
        }
    }
    f
}
