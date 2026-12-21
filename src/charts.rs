//! Diagramme als SVG, serverseitig gezeichnet (kein Skript). Nur Attribute, kein `style` (die CSP erlaubt
//! kein Inline-CSS). Farben wie die Oberfläche: Weiß, Grautöne, kein Akzent.
use crate::i18n::tx;
use crate::stats::{BOUNDS_US, BUCKETS, Point, quantile_us};
use std::fmt::Write;

const LEFT: f64 = 38.0;
const RIGHT: f64 = 8.0;
/// Breite des Diagramms in Einheiten: am Handy schmal, am Desktop breit, damit die Schrift gleich groß bleibt.
pub const WIDE: f64 = 840.0;
pub const NARROW: f64 = 360.0;
const TOP: f64 = 8.0;
const LINE: &str = "#6b6b6b";
const TEXT: &str = "#c4c4c4";
const MID: &str = "#a8a8a8";

fn open(w: f64, h: f64, title: &str) -> String {
    format!(
        "<svg class=\"chart\" viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"{}\" xmlns=\"http://www.w3.org/2000/svg\">",
        crate::admin::esc(title)
    )
}

fn text(x: f64, y: f64, anchor: &str, s: &str) -> String {
    format!(
        "<text x=\"{x:.1}\" y=\"{y:.1}\" text-anchor=\"{anchor}\" fill=\"{TEXT}\" font-size=\"11\">{}</text>",
        crate::admin::esc(s)
    )
}

/// Beschriftung der Zeitachse: erster, mittlerer und letzter Punkt. Liegt alles am selben Tag, nur die Uhrzeit.
fn x_labels(pts: &[Point], y: f64, w: f64) -> String {
    if pts.is_empty() {
        return String::new();
    }
    let day = |l: &str| l.split(' ').next().unwrap_or("").to_string();
    let same = pts.iter().all(|p| day(&p.label) == day(&pts[0].label));
    let short = |l: &str| {
        if same {
            l.split(' ').nth(1).unwrap_or(l).to_string()
        } else {
            l.to_string()
        }
    };
    let n = pts.len();
    let mut s = text(LEFT, y, "start", &short(&pts[0].label));
    if n > 2 {
        s += &text(
            LEFT + (w - LEFT - RIGHT) / 2.0,
            y,
            "middle",
            &short(&pts[n / 2].label),
        );
    }
    if n > 1 {
        s += &text(w - RIGHT, y, "end", &short(&pts[n - 1].label));
    }
    s
}

/// „Schöner“ Höchstwert für die Achse (1, 2, 5 mal Zehnerpotenz).
fn nice_max(v: u64) -> u64 {
    let v = v.max(1);
    let mut p = 1u64;
    while p * 10 <= v {
        p *= 10;
    }
    for m in [1, 2, 5, 10] {
        if p * m >= v {
            return p * m;
        }
    }
    p * 10
}

/// Anfragen (grau) und davon geblockt (weiß) je Stunde oder Tag.
pub fn requests(pts: &[Point], title: &str, w: f64) -> String {
    let h = 150.0;
    let (bottom, plot_h) = (h - 18.0, h - 18.0 - TOP);
    let max = nice_max(pts.iter().map(|p| p.q).max().unwrap_or(1));
    let mut s = open(w, h, title);
    for (frac, v) in [(0.0, 0), (0.5, max / 2), (1.0, max)] {
        let y = bottom - plot_h * frac;
        let _ = write!(
            s,
            "<line x1=\"{LEFT}\" x2=\"{:.1}\" y1=\"{y:.1}\" y2=\"{y:.1}\" stroke=\"{LINE}\" stroke-width=\"0.5\"/>",
            w - RIGHT
        );
        s += &text(LEFT - 4.0, y + 4.0, "end", &v.to_string());
    }
    let n = pts.len().max(1) as f64;
    let slot = (w - LEFT - RIGHT) / n;
    let bw = (slot * 0.8).max(1.0);
    for (i, p) in pts.iter().enumerate() {
        let x = LEFT + slot * i as f64 + (slot - bw) / 2.0;
        for (v, c) in [(p.q, LINE), (p.blocked, "#ffffff")] {
            if v == 0 {
                continue;
            }
            let bh = (plot_h * v as f64 / max as f64).max(1.0);
            let _ = write!(
                s,
                "<rect x=\"{x:.1}\" y=\"{:.1}\" width=\"{bw:.1}\" height=\"{bh:.1}\" fill=\"{c}\"/>",
                bottom - bh
            );
        }
    }
    s += &x_labels(pts, h - 4.0, w);
    s += "</svg>";
    s
}

fn hist_sum(pts: &[Point], pick: impl Fn(&Point) -> &Vec<u32>) -> Vec<u32> {
    let mut t = vec![0u32; BUCKETS];
    for p in pts {
        for (a, b) in t.iter_mut().zip(pick(p)) {
            *a += b;
        }
    }
    t
}

pub fn cache_hist(pts: &[Point]) -> Vec<u32> {
    hist_sum(pts, |p| &p.cache)
}

pub fn up_hist(pts: &[Point]) -> Vec<u32> {
    hist_sum(pts, |p| &p.up)
}

/// Antwortzeit als Median (durchgezogen) und p95 (gestrichelt), Cache weiß und Upstream grau, beide direkt
/// beschriftet. Logarithmische Achse, deren Bereich sich an die Daten anpasst (mindestens zwei Zehnerpotenzen).
/// Stunden ohne Antworten werden übersprungen, die Linie verbindet die Stunden mit Daten.
pub fn latency(pts: &[Point], title: &str, w: f64) -> String {
    let h = 200.0;
    let (bottom, plot_h) = (h - 34.0, h - 34.0 - TOP);
    let quant = |p: &Point, cache: bool, q: f64| {
        quantile_us(if cache { &p.cache } else { &p.up }, q)
            .map(|us| (us as f64 / 1000.0).max(0.05))
    };
    let all: Vec<f64> = pts
        .iter()
        .flat_map(|p| {
            [(true, 0.5), (true, 0.95), (false, 0.5), (false, 0.95)]
                .into_iter()
                .filter_map(move |(c, q)| quant(p, c, q))
        })
        .collect();
    let mn = all.iter().copied().fold(f64::INFINITY, f64::min);
    let mx = all.iter().copied().fold(0.0f64, f64::max);
    let (mut lo, mut hi) = if all.is_empty() {
        (-1.0, 2.0)
    } else {
        (mn.log10().floor(), mx.log10().ceil())
    };
    lo = lo.max(-1.0);
    if hi - lo < 2.0 {
        hi = lo + 2.0;
    }
    let y_of = |ms: f64| {
        let t = ((ms.max(0.05).log10() - lo) / (hi - lo)).clamp(0.0, 1.0);
        bottom - plot_h * t
    };
    let mut s = open(w, h, title);
    let mut e = lo;
    while e <= hi + 1e-9 {
        let ms = 10f64.powf(e);
        let y = y_of(ms);
        let _ = write!(
            s,
            "<line x1=\"{LEFT}\" x2=\"{:.1}\" y1=\"{y:.1}\" y2=\"{y:.1}\" stroke=\"{LINE}\" stroke-width=\"0.5\"/>",
            w - RIGHT
        );
        let label = if ms < 1.0 {
            "0,1".to_string()
        } else {
            format!("{ms:.0}")
        };
        s += &text(LEFT - 4.0, y + 4.0, "end", &label);
        e += 1.0;
    }
    s += &text(LEFT, TOP + 2.0, "start", "ms");
    let n = pts.len().max(1) as f64;
    let slot = (w - LEFT - RIGHT) / n;
    let x_of = |i: usize| LEFT + slot * (i as f64 + 0.5);
    for (cache, name, color) in [(false, "Upstream", MID), (true, "Cache", "#ffffff")] {
        for (q, dash, sw) in [(0.95, "4 3", 1.0), (0.5, "", 1.8)] {
            let line: Vec<(f64, f64)> = pts
                .iter()
                .enumerate()
                .filter_map(|(i, p)| quant(p, cache, q).map(|ms| (x_of(i), y_of(ms))))
                .collect();
            if line.len() >= 2 {
                let coords: Vec<String> =
                    line.iter().map(|(x, y)| format!("{x:.1},{y:.1}")).collect();
                let d = if dash.is_empty() {
                    String::new()
                } else {
                    format!(" stroke-dasharray=\"{dash}\" stroke-opacity=\"0.7\"")
                };
                let _ = write!(
                    s,
                    "<polyline points=\"{}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"{sw}\"{d}/>",
                    coords.join(" ")
                );
            }
            if q == 0.5 {
                for (x, y) in &line {
                    let _ = write!(
                        s,
                        "<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"2.2\" fill=\"{color}\"/>"
                    );
                }
                // Direkte Beschriftung am letzten Punkt.
                if let Some((x, y)) = line.last() {
                    let ty = if cache { y + 14.0 } else { y - 7.0 };
                    s += &format!(
                        "<text x=\"{:.1}\" y=\"{ty:.1}\" text-anchor=\"end\" fill=\"{color}\" font-size=\"12\" font-weight=\"600\" stroke=\"#141414\" stroke-width=\"3\" paint-order=\"stroke\">{name} {t1}</text>",
                        x - 4.0,
                        t1 = tx("Median")
                    );
                }
            }
        }
    }
    s += &x_labels(pts, bottom + 14.0, w);
    let ly = h - 6.0;
    let _ = write!(
        s,
        "<line x1=\"{LEFT}\" x2=\"{}\" y1=\"{}\" y2=\"{}\" stroke=\"{TEXT}\" stroke-width=\"1.8\"/>",
        LEFT + 16.0,
        ly - 4.0,
        ly - 4.0
    );
    s += &text(LEFT + 22.0, ly, "start", tx("Median"));
    let _ = write!(
        s,
        "<line x1=\"{}\" x2=\"{}\" y1=\"{}\" y2=\"{}\" stroke=\"{TEXT}\" stroke-width=\"1\" stroke-dasharray=\"4 3\"/>",
        LEFT + 90.0,
        LEFT + 106.0,
        ly - 4.0,
        ly - 4.0
    );
    s += &text(LEFT + 112.0, ly, "start", "p95");
    s += "</svg>";
    s
}

/// Verteilung der Antwortzeiten im Zeitraum: je Eimer der Anteil an allen Cache- bzw. Upstream-Antworten.
pub fn histogram(cache: &[u32], up: &[u32], title: &str, w: f64) -> String {
    let h = 150.0;
    let (bottom, plot_h) = (h - 20.0, h - 20.0 - TOP);
    let share = |v: &[u32]| {
        let mut shares = [0.0; BUCKETS];
        let total: u64 = v.iter().map(|&n| u64::from(n)).sum();
        if total > 0 {
            for (part, &n) in shares.iter_mut().zip(v) {
                *part = f64::from(n) / total as f64;
            }
        }
        shares
    };
    let (sc, su) = (share(cache), share(up));
    let max = sc
        .iter()
        .chain(&su)
        .copied()
        .fold(0.0f64, f64::max)
        .max(0.1);
    let top = (max * 10.0).ceil() / 10.0;
    let mut s = open(w, h, title);
    for frac in [0.0, 0.5, 1.0] {
        let y = bottom - plot_h * frac;
        let _ = write!(
            s,
            "<line x1=\"{LEFT}\" x2=\"{:.1}\" y1=\"{y:.1}\" y2=\"{y:.1}\" stroke=\"{LINE}\" stroke-width=\"0.5\"/>",
            w - RIGHT
        );
        s += &text(
            LEFT - 4.0,
            y + 4.0,
            "end",
            &format!("{:.0} %", top * frac * 100.0),
        );
    }
    let slot = (w - LEFT - RIGHT) / BUCKETS as f64;
    let bw = slot * 0.4;
    for i in 0..BUCKETS {
        for (k, (v, c)) in [(sc[i], "#ffffff"), (su[i], LINE)].into_iter().enumerate() {
            if v <= 0.0 {
                continue;
            }
            let bh = (plot_h * v / top).max(1.0);
            let _ = write!(
                s,
                "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{bw:.1}\" height=\"{bh:.1}\" fill=\"{c}\"/>",
                LEFT + slot * i as f64 + slot * 0.1 + bw * k as f64,
                bottom - bh
            );
        }
        if i % 2 == 0 {
            let label = match BOUNDS_US.get(i) {
                Some(us) if *us >= 1_000_000 => "1 s".to_string(),
                Some(us) => crate::i18n::dec(format!("{}", *us as f64 / 1000.0)),
                None => ">1 s".into(),
            };
            s += &text(LEFT + slot * (i as f64 + 0.5), h - 6.0, "middle", &label);
        }
    }
    s += "</svg>";
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(label: &str, q: u64, b: u64) -> Point {
        Point {
            label: label.into(),
            q,
            blocked: b,
            ..Default::default()
        }
    }

    #[test]
    fn histogramm_ohne_daten() {
        assert!(histogram(&[], &[], "t", 600.0).contains("<svg"));
    }

    #[test]
    fn nice() {
        assert_eq!(nice_max(0), 1);
        assert_eq!(nice_max(7), 10);
        assert_eq!(nice_max(130), 200);
        assert_eq!(nice_max(1136), 2000);
    }

    #[test]
    fn histogramm_mit_fehlenden_messwerten() {
        let leer = [0; BUCKETS];
        let mut voll = leer;
        voll[0] = 1;
        let svg = |cache: &[u32], up: &[u32]| histogram(cache, up, "Zeit", NARROW);
        assert_eq!(svg(&[], &[]), svg(&leer, &leer));
        assert_eq!(svg(&[1], &[]), svg(&voll, &leer));
        assert_eq!(svg(&[], &voll), svg(&leer, &voll));
    }

    #[test]
    fn svg_ist_wohlgeformt_und_ohne_style() {
        let mut a = p("19.12. 05:00", 10, 2);
        a.cache = vec![0, 0, 5, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        a.up = vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0];
        let pts = vec![a, p("19.12. 06:00", 0, 0), p("19.12. 07:00", 4, 1)];
        for svg in [
            requests(&pts, "A", WIDE),
            latency(&pts, "B", NARROW),
            histogram(&cache_hist(&pts), &up_hist(&pts), "C", WIDE),
        ] {
            assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"));
            assert!(!svg.contains("style="));
            assert!(!svg.contains("NaN") && !svg.contains("inf"));
        }
        assert!(requests(&[], "leer", NARROW).contains("</svg>"));
    }
}
