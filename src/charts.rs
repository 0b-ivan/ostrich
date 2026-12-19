//! Diagramme als SVG, serverseitig gezeichnet (kein Skript). Nur Attribute, kein `style` (die CSP erlaubt
//! kein Inline-CSS). Farben wie die Oberfläche: Weiß, Grautöne, kein Akzent.
use crate::stats::{quantile_us, Point, BOUNDS_US, BUCKETS};
use std::fmt::Write;

const W: f64 = 400.0;
const LEFT: f64 = 38.0;
const RIGHT: f64 = 8.0;
const TOP: f64 = 8.0;
const LINE: &str = "#6b6b6b";
const TEXT: &str = "#c4c4c4";
const MID: &str = "#a8a8a8";

fn open(h: f64, title: &str) -> String {
    format!(
        "<svg class=\"chart\" viewBox=\"0 0 {W} {h}\" role=\"img\" aria-label=\"{}\" xmlns=\"http://www.w3.org/2000/svg\">",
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
fn x_labels(pts: &[Point], y: f64) -> String {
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
            LEFT + (W - LEFT - RIGHT) / 2.0,
            y,
            "middle",
            &short(&pts[n / 2].label),
        );
    }
    if n > 1 {
        s += &text(W - RIGHT, y, "end", &short(&pts[n - 1].label));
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
pub fn requests(pts: &[Point], title: &str) -> String {
    let h = 150.0;
    let (bottom, plot_h) = (h - 18.0, h - 18.0 - TOP);
    let max = nice_max(pts.iter().map(|p| p.q).max().unwrap_or(1));
    let mut s = open(h, title);
    for (frac, v) in [(0.0, 0), (0.5, max / 2), (1.0, max)] {
        let y = bottom - plot_h * frac;
        let _ = write!(
            s,
            "<line x1=\"{LEFT}\" x2=\"{:.1}\" y1=\"{y:.1}\" y2=\"{y:.1}\" stroke=\"{LINE}\" stroke-width=\"0.5\"/>",
            W - RIGHT
        );
        s += &text(LEFT - 4.0, y + 4.0, "end", &v.to_string());
    }
    let n = pts.len().max(1) as f64;
    let slot = (W - LEFT - RIGHT) / n;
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
    s += &x_labels(pts, h - 4.0);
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

/// Antwortzeit als Median (durchgezogen) und p95 (gestrichelt), Cache weiß, Upstream grau. Logarithmische
/// Achse von 0,1 ms bis 2 s, weil zwischen Cache und Upstream Größenordnungen liegen.
pub fn latency(pts: &[Point], title: &str) -> String {
    let h = 190.0;
    let (bottom, plot_h) = (h - 18.0 - 30.0, h - 18.0 - 30.0 - TOP);
    let (lo, hi) = (-1.0f64, 3.4f64);
    let y_of = |us: u64| {
        let ms = (us as f64 / 1000.0).max(0.1);
        let t = ((ms.log10() - lo) / (hi - lo)).clamp(0.0, 1.0);
        bottom - plot_h * t
    };
    let mut s = open(h, title);
    for (ms, label) in [
        (0.1, "0,1"),
        (1.0, "1"),
        (10.0, "10"),
        (100.0, "100"),
        (1000.0, "1000"),
    ] {
        let y = y_of((ms * 1000.0) as u64);
        let _ = write!(
            s,
            "<line x1=\"{LEFT}\" x2=\"{:.1}\" y1=\"{y:.1}\" y2=\"{y:.1}\" stroke=\"{LINE}\" stroke-width=\"0.5\"/>",
            W - RIGHT
        );
        s += &text(LEFT - 4.0, y + 4.0, "end", label);
    }
    s += &text(LEFT, TOP + 2.0, "start", "ms");
    let n = pts.len().max(1) as f64;
    let slot = (W - LEFT - RIGHT) / n;
    let x_of = |i: usize| LEFT + slot * (i as f64 + 0.5);
    type Series<'a> = (&'a dyn Fn(&Point) -> &Vec<u32>, f64, &'a str, &'a str);
    let series: [Series; 4] = [
        (&|p| &p.up, 0.95, MID, "4 3"),
        (&|p| &p.up, 0.5, MID, ""),
        (&|p| &p.cache, 0.95, "#ffffff", "4 3"),
        (&|p| &p.cache, 0.5, "#ffffff", ""),
    ];
    for (pick, q, color, dash) in series {
        let mut seg: Vec<(f64, f64)> = vec![];
        let flush = |seg: &mut Vec<(f64, f64)>, s: &mut String| {
            match seg.len() {
                0 => {}
                1 => {
                    let _ = write!(
                        s,
                        "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"1.6\" fill=\"{color}\"/>",
                        seg[0].0, seg[0].1
                    );
                }
                _ => {
                    let pts: Vec<String> =
                        seg.iter().map(|(x, y)| format!("{x:.1},{y:.1}")).collect();
                    let d = if dash.is_empty() {
                        String::new()
                    } else {
                        format!(" stroke-dasharray=\"{dash}\"")
                    };
                    let _ = write!(
                        s,
                        "<polyline points=\"{}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"1.3\"{d}/>",
                        pts.join(" ")
                    );
                }
            }
            seg.clear();
        };
        for (i, p) in pts.iter().enumerate() {
            match quantile_us(pick(p), q) {
                Some(us) => seg.push((x_of(i), y_of(us))),
                None => flush(&mut seg, &mut s),
            }
        }
        flush(&mut seg, &mut s);
    }
    s += &x_labels(pts, bottom + 14.0);
    // Legende
    let ly = h - 22.0;
    for (i, (label, color)) in [("Cache", "#ffffff"), ("Upstream", MID)].iter().enumerate() {
        let x = LEFT + i as f64 * 110.0;
        let _ = write!(
            s,
            "<line x1=\"{x}\" x2=\"{}\" y1=\"{ly}\" y2=\"{ly}\" stroke=\"{color}\" stroke-width=\"2\"/>",
            x + 16.0
        );
        s += &text(x + 22.0, ly + 4.0, "start", label);
    }
    let ly2 = h - 6.0;
    let _ = write!(
        s,
        "<line x1=\"{LEFT}\" x2=\"{}\" y1=\"{ly2}\" y2=\"{ly2}\" stroke=\"{TEXT}\" stroke-width=\"1.3\"/>",
        LEFT + 16.0
    );
    s += &text(LEFT + 22.0, ly2 + 4.0, "start", "Median");
    let _ = write!(
        s,
        "<line x1=\"{}\" x2=\"{}\" y1=\"{ly2}\" y2=\"{ly2}\" stroke=\"{TEXT}\" stroke-width=\"1.3\" stroke-dasharray=\"4 3\"/>",
        LEFT + 110.0,
        LEFT + 126.0
    );
    s += &text(LEFT + 132.0, ly2 + 4.0, "start", "p95");
    s += "</svg>";
    s
}

/// Verteilung der Antwortzeiten im Zeitraum: je Eimer der Anteil an allen Cache- bzw. Upstream-Antworten.
pub fn histogram(cache: &[u32], up: &[u32], title: &str) -> String {
    let h = 150.0;
    let (bottom, plot_h) = (h - 20.0, h - 20.0 - TOP);
    let share = |v: &[u32]| {
        let t: u32 = v.iter().sum();
        v.iter()
            .map(|c| if t == 0 { 0.0 } else { *c as f64 / t as f64 })
            .collect::<Vec<_>>()
    };
    let (sc, su) = (share(cache), share(up));
    let max = sc
        .iter()
        .chain(&su)
        .cloned()
        .fold(0.0f64, f64::max)
        .max(0.1);
    let top = (max * 10.0).ceil() / 10.0;
    let mut s = open(h, title);
    for frac in [0.0, 0.5, 1.0] {
        let y = bottom - plot_h * frac;
        let _ = write!(
            s,
            "<line x1=\"{LEFT}\" x2=\"{:.1}\" y1=\"{y:.1}\" y2=\"{y:.1}\" stroke=\"{LINE}\" stroke-width=\"0.5\"/>",
            W - RIGHT
        );
        s += &text(
            LEFT - 4.0,
            y + 4.0,
            "end",
            &format!("{:.0} %", top * frac * 100.0),
        );
    }
    let slot = (W - LEFT - RIGHT) / BUCKETS as f64;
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
                Some(us) => format!("{}", *us as f64 / 1000.0).replace('.', ","),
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
    fn nice() {
        assert_eq!(nice_max(0), 1);
        assert_eq!(nice_max(7), 10);
        assert_eq!(nice_max(130), 200);
        assert_eq!(nice_max(1136), 2000);
    }

    #[test]
    fn svg_ist_wohlgeformt_und_ohne_style() {
        let mut a = p("19.12. 05:00", 10, 2);
        a.cache = vec![0, 0, 5, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        a.up = vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0];
        let pts = vec![a, p("19.12. 06:00", 0, 0), p("19.12. 07:00", 4, 1)];
        for svg in [
            requests(&pts, "A"),
            latency(&pts, "B"),
            histogram(&cache_hist(&pts), &up_hist(&pts), "C"),
        ] {
            assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"));
            assert!(!svg.contains("style="));
            assert!(!svg.contains("NaN") && !svg.contains("inf"));
        }
        assert!(requests(&[], "leer").contains("</svg>"));
    }
}
