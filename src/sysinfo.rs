//! Ressourcen des eigenen Prozesses aus `/proc/self` (Linux), ohne zusätzliche Abhängigkeit.
//! Auf anderen Systemen liefern alle Werte `None`.
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

static START: OnceLock<Instant> = OnceLock::new();
/// (Zeitpunkt, CPU-Sekunden des Prozesses): die letzten Messpunkte für „letzte Minute“.
static SAMPLES: Mutex<VecDeque<(Instant, f64)>> = Mutex::new(VecDeque::new());

/// Beim Start aufrufen: merkt den Startzeitpunkt und misst alle 10 s die CPU-Zeit.
pub fn start() {
    let _ = START.set(Instant::now());
    tokio::spawn(async {
        loop {
            if let Some(c) = cpu_seconds() {
                let mut s = SAMPLES.lock().unwrap();
                s.push_back((Instant::now(), c));
                while s.len() > 7 {
                    s.pop_front();
                }
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });
}

pub fn uptime() -> Duration {
    START
        .get()
        .map(std::time::Instant::elapsed)
        .unwrap_or_default()
}

/// Wert einer Zeile wie `VmRSS:   12345 kB` aus `/proc/self/status`.
fn status_value(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

/// Speicher im RAM (RSS) in Bytes.
pub fn rss_bytes() -> Option<u64> {
    let t = std::fs::read_to_string("/proc/self/status").ok()?;
    status_value(&t, "VmRSS").map(|kb| kb * 1024)
}

pub fn threads() -> Option<u64> {
    let t = std::fs::read_to_string("/proc/self/status").ok()?;
    status_value(&t, "Threads")
}

/// utime + stime aus `/proc/self/stat` (Feld 14 und 15, in Ticks zu 1/100 s).
fn parse_cpu(stat: &str) -> Option<f64> {
    // Der Name steht in Klammern und kann Leerzeichen enthalten: ab der letzten ")" zählen.
    let rest = &stat[stat.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // Nach ")" beginnt Feld 3 (state); utime = Feld 14 -> Index 11, stime Index 12.
    let ticks = f.get(11)?.parse::<f64>().ok()? + f.get(12)?.parse::<f64>().ok()?;
    Some(ticks / 100.0)
}

pub fn cpu_seconds() -> Option<f64> {
    parse_cpu(&std::fs::read_to_string("/proc/self/stat").ok()?)
}

/// CPU-Auslastung in Prozent eines Kerns: (letzte Minute, seit dem Start).
pub fn cpu_percent() -> (Option<f64>, Option<f64>) {
    let now = cpu_seconds();
    let up = uptime().as_secs_f64();
    let since_start = now.filter(|_| up > 1.0).map(|c| c * 100.0 / up);
    let last_min = {
        let s = SAMPLES.lock().unwrap();
        match (s.front(), s.back()) {
            (Some(a), Some(b)) if b.0 > a.0 => {
                Some((b.1 - a.1) * 100.0 / b.0.duration_since(a.0).as_secs_f64())
            }
            _ => None,
        }
    };
    (last_min, since_start)
}

/// Gesamtgröße aller Dateien unter `dir` in Bytes.
pub fn dir_size(dir: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                stack.push(e.path());
            } else {
                total += m.len();
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_mit_klammern_im_namen() {
        // utime=300, stime=50 -> 3,5 s
        let s = "123 (os trich) S 1 2 3 4 5 6 7 8 9 10 300 50 0 0 20 0 4 0 100";
        assert_eq!(parse_cpu(s), Some(3.5));
    }

    #[test]
    fn status_zeilen() {
        let t = "Name:\tostrich\nVmRSS:\t   2048 kB\nThreads:\t5\n";
        assert_eq!(status_value(t, "VmRSS"), Some(2048));
        assert_eq!(status_value(t, "Threads"), Some(5));
        assert_eq!(status_value(t, "Nope"), None);
    }

    #[test]
    fn dir_size_zaehlt() {
        let d = std::env::temp_dir().join(format!("ostrich-ds-{}", std::process::id()));
        std::fs::create_dir_all(d.join("a")).unwrap();
        std::fs::write(d.join("x"), [0u8; 10]).unwrap();
        std::fs::write(d.join("a/y"), [0u8; 5]).unwrap();
        assert_eq!(dir_size(&d), 15);
        let _ = std::fs::remove_dir_all(&d);
    }
}
