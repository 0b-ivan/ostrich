//! Lokale Zeit nur für die Anzeige. Gespeichert wird weiter UTC. Keine Zeitzonen-Bibliothek:
//! Es wird nur die Datei der einen konfigurierten Zone gelesen (TZif unter /usr/share/zoneinfo)
//! oder ein POSIX-TZ-String direkt (z. B. `CET-1CEST,M3.5.0,M10.5.0/3`), das spart die Datei im Image.
use std::sync::OnceLock;

#[derive(Debug, Clone, Default)]
struct Rule {
    std: i32,
    dst: i32,
    /// (Monat, Woche, Wochentag, Sekunden ab Mitternacht) für Beginn und Ende der Sommerzeit
    start: (u32, u32, u32, i64),
    end: (u32, u32, u32, i64),
    has_dst: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Tz {
    name: String,
    /// Übergänge (UTC-Sekunden) und der Offset ab dort.
    trans: Vec<(i64, i32)>,
    /// Offset vor dem ersten Übergang.
    first: i32,
    footer: Option<Rule>,
}

static TZ: OnceLock<Tz> = OnceLock::new();

/// Einmal beim Start. Leer = Umgebungsvariable TZ, sonst UTC. Gibt eine Warnung zurück, wenn die Zone fehlt.
pub fn init(name: &str) -> Option<String> {
    let want = if name.is_empty() {
        std::env::var("TZ").unwrap_or_default()
    } else {
        name.to_string()
    };
    let (tz, warn) = match Tz::load(&want) {
        Ok(t) => (t, None),
        Err(e) => (
            Tz::default(),
            Some(format!("Zeitzone \"{want}\": {e}, nutze UTC")),
        ),
    };
    let _ = TZ.set(tz);
    warn
}

/// Name für die Anzeige.
pub fn name() -> String {
    match TZ.get() {
        Some(t) if !t.name.is_empty() => t.name.clone(),
        _ => "UTC".into(),
    }
}

/// UTC-Sekunden -> „lokale Sekunden“ (nur zum Zerlegen in Datum und Uhrzeit).
pub fn local(ts: u64) -> u64 {
    let off = TZ.get().map(|t| t.offset(ts as i64)).unwrap_or(0);
    (ts as i64 + off as i64).max(0) as u64
}

impl Tz {
    pub fn load(name: &str) -> Result<Tz, String> {
        let name = name.trim();
        if name.is_empty() || name.eq_ignore_ascii_case("utc") {
            return Ok(Tz::default());
        }
        let name = name.trim_start_matches(':');
        let safe = !name.contains("..")
            && !name.starts_with('/')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/_-+".contains(c));
        if safe {
            if let Ok(b) = std::fs::read(format!("/usr/share/zoneinfo/{name}")) {
                return Tz::from_tzif(name, &b);
            }
        }
        // Kein Dateiname: als POSIX-TZ-String versuchen.
        match parse_posix(name) {
            Some(r) => Ok(Tz {
                name: name.split(',').next().unwrap_or(name).to_string(),
                footer: Some(r),
                ..Tz::default()
            }),
            None => Err("nicht gefunden (Paket tzdata im Image?)".into()),
        }
    }

    pub fn from_tzif(name: &str, b: &[u8]) -> Result<Tz, String> {
        fn be32(b: &[u8], i: usize) -> Option<usize> {
            Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize)
        }
        let bad = || "ungültige Zeitzonen-Datei".to_string();
        if b.get(..4) != Some(b"TZif") {
            return Err(bad());
        }
        let ver = b[4];
        let mut pos = 0;
        let mut tsize = 4;
        let hdr = |pos: usize| -> Option<[usize; 6]> {
            let mut c = [0; 6];
            for (i, v) in c.iter_mut().enumerate() {
                *v = be32(b, pos + 20 + 4 * i)?;
            }
            Some(c)
        };
        let mut c = hdr(0).ok_or_else(bad)?;
        if ver >= b'2' {
            // v1-Block überspringen
            let [isut, isstd, leap, time, typ, ch] = c;
            pos = 44 + time * 4 + time + typ * 6 + ch + leap * 8 + isstd + isut;
            if b.get(pos..pos + 4) != Some(b"TZif") {
                return Err(bad());
            }
            c = hdr(pos).ok_or_else(bad)?;
            tsize = 8;
        }
        let [isut, isstd, leap, time, typ, ch] = c;
        let mut p = pos + 44;
        let times: Vec<i64> = (0..time)
            .map(|i| {
                let s = b.get(p + i * tsize..p + (i + 1) * tsize)?;
                Some(if tsize == 8 {
                    i64::from_be_bytes(s.try_into().ok()?)
                } else {
                    i32::from_be_bytes(s.try_into().ok()?) as i64
                })
            })
            .collect::<Option<_>>()
            .ok_or_else(bad)?;
        p += time * tsize;
        let idx = b.get(p..p + time).ok_or_else(bad)?.to_vec();
        p += time;
        let types: Vec<(i32, bool)> = (0..typ)
            .map(|i| {
                let s = b.get(p + i * 6..p + i * 6 + 6)?;
                Some((i32::from_be_bytes(s[..4].try_into().ok()?), s[4] != 0))
            })
            .collect::<Option<_>>()
            .ok_or_else(bad)?;
        p += typ * 6 + ch + leap * (tsize + 4) + isstd + isut;
        let footer = if ver >= b'2' && b.get(p) == Some(&b'\n') {
            let rest = &b[p + 1..];
            let end = rest.iter().position(|&x| x == b'\n').unwrap_or(rest.len());
            parse_posix(std::str::from_utf8(&rest[..end]).unwrap_or(""))
        } else {
            None
        };
        let first = types
            .iter()
            .find(|t| !t.1)
            .or(types.first())
            .map(|t| t.0)
            .unwrap_or(0);
        let trans = times
            .iter()
            .zip(idx)
            .filter_map(|(t, i)| types.get(i as usize).map(|ty| (*t, ty.0)))
            .collect();
        Ok(Tz {
            name: name.to_string(),
            trans,
            first,
            footer,
        })
    }

    pub fn offset(&self, ts: i64) -> i32 {
        match self.trans.last() {
            Some(&(last, off)) => {
                if ts >= last {
                    return self.footer.as_ref().map(|r| r.at(ts)).unwrap_or(off);
                }
                match self.trans.binary_search_by(|(t, _)| t.cmp(&ts)) {
                    Ok(i) => self.trans[i].1,
                    Err(0) => self.first,
                    Err(i) => self.trans[i - 1].1,
                }
            }
            None => self.footer.as_ref().map(|r| r.at(ts)).unwrap_or(self.first),
        }
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl Rule {
    /// Lokale Sekunden seit Epoche des Wechsels im Jahr `y`.
    fn local_switch(&self, y: i64, r: (u32, u32, u32, i64)) -> i64 {
        let (m, w, d, secs) = r;
        let first = days_from_civil(y, m, 1);
        let wd = (first + 4).rem_euclid(7) as u32;
        let mut day = 1 + (d + 7 - wd) % 7 + (w - 1) * 7;
        while day > days_in_month(y, m) {
            day -= 7;
        }
        (first + day as i64 - 1) * 86400 + secs
    }

    fn at(&self, ts: i64) -> i32 {
        if !self.has_dst {
            return self.std;
        }
        let (y, _, _) = crate::querylog::civil((ts + self.std as i64).max(0) as u64);
        let start = self.local_switch(y, self.start) - self.std as i64;
        let end = self.local_switch(y, self.end) - self.dst as i64;
        let dst = if start < end {
            ts >= start && ts < end
        } else {
            ts >= start || ts < end
        };
        if dst {
            self.dst
        } else {
            self.std
        }
    }
}

/// POSIX-TZ, z. B. `CET-1CEST,M3.5.0,M10.5.0/3`. Nur die Form Mm.w.d.
fn parse_posix(s: &str) -> Option<Rule> {
    fn name(s: &str) -> Option<&str> {
        if let Some(r) = s.strip_prefix('<') {
            let i = r.find('>')?;
            return Some(&r[i + 1..]);
        }
        let n = s.chars().take_while(|c| c.is_ascii_alphabetic()).count();
        if n < 3 {
            return None;
        }
        Some(&s[n..])
    }
    fn hms(s: &str) -> Option<(i64, &str)> {
        let (sign, s) = match s.chars().next()? {
            '-' => (-1, &s[1..]),
            '+' => (1, &s[1..]),
            _ => (1, s),
        };
        let n = s
            .find(|c: char| !(c.is_ascii_digit() || c == ':'))
            .unwrap_or(s.len());
        let mut v = 0i64;
        for (i, part) in s[..n].split(':').enumerate() {
            let x: i64 = part.parse().ok()?;
            v += x * [3600, 60, 1].get(i).copied()?;
        }
        if n == 0 {
            return None;
        }
        Some((sign * v, &s[n..]))
    }
    fn rule(s: &str) -> Option<(u32, u32, u32, i64)> {
        let s = s.strip_prefix('M')?;
        let (md, t) = match s.split_once('/') {
            Some((a, b)) => (a, hms(b)?.0),
            None => (s, 7200),
        };
        let mut it = md.split('.');
        let m = it.next()?.parse().ok()?;
        let w = it.next()?.parse().ok()?;
        let d = it.next()?.parse().ok()?;
        if !(1..=12).contains(&m) || !(1..=5).contains(&w) || d > 6 {
            return None;
        }
        Some((m, w, d, t))
    }
    let s = name(s)?;
    let (off, rest) = hms(s)?;
    let std = -off as i32;
    if rest.is_empty() {
        return Some(Rule {
            std,
            ..Rule::default()
        });
    }
    let rest = name(rest)?;
    let (dst, rest) = if rest.starts_with(',') {
        (std + 3600, rest)
    } else {
        let (o, r) = hms(rest)?;
        (-o as i32, r)
    };
    let mut it = rest.strip_prefix(',')?.split(',');
    Some(Rule {
        std,
        dst,
        start: rule(it.next()?)?,
        end: rule(it.next()?)?,
        has_dst: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BERLIN: &str = "CET-1CEST,M3.5.0,M10.5.0/3";

    fn off(tz: &Tz, ts: i64) -> i32 {
        tz.offset(ts) / 3600
    }

    #[test]
    fn posix_berlin_with_dst() {
        let tz = Tz::load(BERLIN).unwrap();
        assert_eq!(off(&tz, 1_766_155_980), 1); // 2025-12-19 14:33 UTC
        assert_eq!(off(&tz, 1_783_000_000), 2); // Juli 2026
                                                // 2026: Umstellung am 29.3. um 01:00 UTC und am 25.10. um 01:00 UTC
        assert_eq!(off(&tz, 1_774_746_000 - 1), 1);
        assert_eq!(off(&tz, 1_774_746_000), 2);
        assert_eq!(off(&tz, 1_792_890_000 - 1), 2);
        assert_eq!(off(&tz, 1_792_890_000), 1);
    }

    #[test]
    fn posix_southern_and_fixed() {
        let tz = Tz::load("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap();
        assert_eq!(off(&tz, 1_766_155_980), 11); // Dezember = Sommer
        assert_eq!(off(&tz, 1_783_000_000), 10);
        let tz = Tz::load("<-03>3").unwrap();
        assert_eq!(off(&tz, 1_766_155_980), -3);
        assert!(Tz::load("Quatsch/Zone").is_err());
    }

    #[test]
    fn tzif_file_matches_posix() {
        let Ok(b) = std::fs::read("/usr/share/zoneinfo/Europe/Berlin") else {
            return; // keine tzdata hier
        };
        let f = Tz::from_tzif("Europe/Berlin", &b).unwrap();
        let p = Tz::load(BERLIN).unwrap();
        for ts in [
            0,
            1_000_000_000,
            1_700_000_000,
            1_766_155_980,
            1_783_000_000,
            1_774_745_999,
            1_774_746_000,
            2_500_000_000,
            4_000_000_000,
        ] {
            assert_eq!(f.offset(ts), p.offset(ts), "{ts}");
        }
    }
}
