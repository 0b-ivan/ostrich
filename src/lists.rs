//! Listenformate: Hosts, AdBlock (`||domain^`), reine Domainliste. Format wird je Zeile erkannt.
use crate::filter::DomainSet;

pub fn parse_into(text: &str, set: &mut DomainSet) {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with('[')
        {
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
                    if !matches!(
                        d,
                        "localhost"
                            | "localhost.localdomain"
                            | "local"
                            | "broadcasthost"
                            | "0.0.0.0"
                    ) {
                        push(d, set);
                    }
                }
            }
            _ => push_plain(first, set),
        }
    }
}

/// Reine Domainliste: zusätzlich sind einzelne Endungen erlaubt (`icu`), wie in der Liste der Missbrauchs-Endungen.
fn push_plain(d: &str, set: &mut DomainSet) {
    let t = d.trim().trim_start_matches("*.");
    let tld = (2..=63).contains(&t.len())
        && t.as_bytes()[0].is_ascii_lowercase()
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !matches!(t, "local" | "localhost" | "localdomain" | "broadcasthost");
    if tld {
        set.insert(t);
    } else {
        push(d, set);
    }
}

fn push(d: &str, set: &mut DomainSet) {
    let d = d.trim().trim_start_matches("*.");
    let ok = d.contains('.')
        && d.len() <= 253
        && d.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    if ok {
        set.insert(d);
    }
}

use crate::state::ListSrc;
use crate::upstream::{HttpsClient, fetch_text};
use std::hash::{Hash, Hasher};
use std::path::Path;

fn cache_file(dir: &Path, src: &str) -> std::path::PathBuf {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    src.hash(&mut h);
    dir.join(format!("list-{:016x}.txt", h.finish()))
}

/// Datei als Text lesen, aber nie mehr als `LIST_MAX` Bytes (sonst `None`).
fn read_capped(path: &Path) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(crate::upstream::LIST_MAX as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    (buf.len() <= crate::upstream::LIST_MAX).then(|| String::from_utf8_lossy(&buf).into_owned())
}

/// Lädt alle aktiven Listen in eine Menge. Download-Fehler fallen auf die Plattenkopie zurück.
/// Gibt zusätzlich je Liste (name, Einträge, Fehler?) zurück.
///
/// `public`: Listen, die Mitglieder eingetragen haben. Sie werden nur über https und nur von öffentlichen
/// Adressen geladen (geprüft beim Verbindungsaufbau, siehe `upstream::PublicOnly`), nie aus Dateien.
pub async fn load_set(
    dir: &Path,
    client: &HttpsClient,
    public: Option<&crate::upstream::PublicClient>,
    lists: &[ListSrc],
) -> (DomainSet, Vec<(String, usize, Option<String>)>) {
    let mut set = DomainSet::new();
    let mut report = vec![];
    let _ = std::fs::create_dir_all(dir);
    for l in lists.iter().filter(|l| l.enabled) {
        let mut err = None;
        let text = if public.is_some()
            && !(l.url.starts_with("https://")
                && crate::upstream::validate_with(&l.url, 500).is_ok())
        {
            err = Some("Nur öffentliche https-Adressen sind erlaubt".into());
            None
        } else if l.url.starts_with("http://") || l.url.starts_with("https://") {
            let path = cache_file(dir, &l.url);
            let got = match public {
                Some(pc) => fetch_text(pc, &l.url, crate::upstream::LIST_MAX).await,
                None => fetch_text(client, &l.url, crate::upstream::LIST_MAX).await,
            };
            match got {
                Ok(t) => {
                    let _ = std::fs::write(&path, &t);
                    Some(t)
                }
                Err(e) => {
                    err = Some(format!(
                        "Download fehlgeschlagen ({e}), Plattenkopie wird genutzt"
                    ));
                    read_capped(&path)
                }
            }
        } else {
            read_capped(Path::new(&l.url)).or_else(|| {
                err = Some("Datei nicht lesbar oder zu groß".into());
                None
            })
        };
        let before = set.len();
        if let Some(t) = text {
            parse_into(&t, &mut set);
        }
        eprintln!(
            "liste {}: {} Einträge{}",
            l.name,
            set.len() - before,
            err.as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        );
        report.push((l.name.clone(), set.len() - before, err));
    }
    set.finish();
    (set, report)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn listen_von_mitgliedern_nur_oeffentlich_per_https() {
        let dir = std::env::temp_dir().join(format!("ostrich-pub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let datei = dir.join("lokal.txt");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&datei, "boese.example.com\n").unwrap();
        let client = crate::upstream::https_client();
        let public = crate::upstream::public_client();
        let mk = |u: &str| ListSrc {
            name: "x".into(),
            url: u.into(),
            enabled: true,
        };
        for u in [
            datei.to_str().unwrap(),
            "http://example.com/a.txt",
            "https://127.0.0.1/a.txt",
            "https://169.254.169.254/latest",
            "https://[::1]/a.txt",
        ] {
            let (set, rep) = load_set(&dir, &client, Some(&public), &[mk(u)]).await;
            assert_eq!(set.len(), 0, "{u}");
            assert!(rep[0].2.is_some(), "{u}");
        }
        // Der Admin darf weiter lokale Dateien nutzen.
        let (set, _) = load_set(&dir, &client, None, &[mk(datei.to_str().unwrap())]).await;
        assert_eq!(set.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;
    #[test]
    fn formats() {
        let mut s = DomainSet::new();
        parse_into(
            "# c\n0.0.0.0 a.example.com b.example.com # x\n127.0.0.1 localhost\n||c.example.net^\n||d.example.net^$third-party\nplain.example.org\n! comment\n",
            &mut s,
        );
        for d in [
            "a.example.com",
            "b.example.com",
            "c.example.net",
            "plain.example.org",
        ] {
            assert!(s.matches(d), "{d}");
        }
        assert!(!s.matches("localhost"));
        assert_eq!(s.len(), 5);
    }

    #[test]
    fn gemischte_liste_normalisiert_und_beachtet_regelgrenzen() {
        let mut set = DomainSet::new();
        let hosts = std::net::Ipv6Addr::LOCALHOST;
        parse_into(
            &format!(
                "[Adblock Plus]\r\n*.Ads.Test.\r\nADS.TEST\n\
                 {hosts} localhost.localdomain tracker.test # ignoriert.test\n\
                 ||mit.test^$third-party\n||ohne.test$script\n||pfad.test/banner\n\
                 @@||ausnahme.test^\n! kommentar.test\n"
            ),
            &mut set,
        );
        set.finish();
        assert_eq!(set.len(), 3);
        for name in ["x.ads.test", "tracker.test", "mit.test"] {
            assert!(set.matches(name), "{name}");
        }
        for name in [
            "notads.test",
            "localhost.localdomain",
            "ohne.test",
            "pfad.test",
            "ausnahme.test",
            "ignoriert.test",
        ] {
            assert!(!set.matches(name), "{name}");
        }
    }

    #[test]
    fn endungen_in_reiner_liste() {
        let mut s = DomainSet::new();
        parse_into("icu\ncfd\nxn--p1ai\nlocalhost\nA.ICU\n", &mut s);
        s.finish();
        assert!(s.matches("evil.icu"));
        assert!(s.matches("cfd"));
        assert!(s.matches("beispiel.xn--p1ai"));
        assert!(!s.matches("localhost"));
        assert!(!s.matches("example.com"));
    }
}
