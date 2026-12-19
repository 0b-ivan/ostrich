//! Weltkarte als SVG, auf dem Server gezeichnet: Land als Punktraster, Küsten, Grenzen, Bögen und Orte.
//! Eigene Projektion (Plattkarte, Breite 84 bis -58 Grad). Einheit der Karte: 0,2 Grad.
//! Alles Dynamische (Zoom, Auswahl) kommt als Link-Parameter; JavaScript ist nur eine Zugabe.
use crate::admin::esc;
use crate::mapdata::{BORDERS, CITIES, LAND};
use std::fmt::Write;

pub const W: f32 = 1800.0;
pub const H: f32 = 710.0;
const TOP: f32 = 84.0;
const S: f32 = 5.0;
/// Aktiv = in den letzten 5 Minuten Verkehr.
pub const ACTIVE_SECS: u64 = 300;

/// Länge/Breite -> Kartenposition.
pub fn px(lon: f32, lat: f32) -> (f32, f32) {
    ((lon + 180.0) * S, (TOP - lat) * S)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct View {
    pub x: f32,
    pub y: f32,
    pub w: f32,
}

impl View {
    pub fn world() -> Self {
        Self {
            x: 0.0,
            y: 0.0,
            w: W,
        }
    }
    pub fn h(&self) -> f32 {
        self.w * H / W
    }
    pub fn clamp(mut self) -> Self {
        self.w = self.w.clamp(100.0, W);
        self.x = self.x.clamp(0.0, W - self.w);
        self.y = self.y.clamp(0.0, H - self.h());
        self
    }
    /// Ausschnitt um einen Punkt (Länge, Breite) mit Breite `w` Karteneinheiten.
    pub fn centered(lon: f32, lat: f32, w: f32) -> Self {
        let w = w.clamp(100.0, W);
        let (cx, cy) = px(lon, lat);
        Self {
            x: cx - w / 2.0,
            y: cy - w * H / W / 2.0,
            w,
        }
        .clamp()
    }
    /// Mittelpunkt als (Länge, Breite).
    pub fn center(&self) -> (f32, f32) {
        let (cx, cy) = (self.x + self.w / 2.0, self.y + self.h() / 2.0);
        (cx / S - 180.0, TOP - cy / S)
    }
    pub fn zoomed(&self, factor: f32) -> Self {
        let (lon, lat) = self.center();
        Self::centered(lon, lat, self.w / factor)
    }
    pub fn panned(&self, dx: f32, dy: f32) -> Self {
        Self {
            x: self.x + dx * self.w,
            y: self.y + dy * self.h(),
            w: self.w,
        }
        .clamp()
    }
    fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x && x <= self.x + self.w && y >= self.y && y <= self.y + self.h()
    }
}

pub struct Target {
    pub key: String,
    pub label: String,
    pub lat: f32,
    pub lon: f32,
    pub n: u64,
    /// Sekunden seit dem letzten Verkehr.
    pub age: u64,
}

pub struct Client {
    pub names: Vec<String>,
    pub city: String,
    pub lat: f32,
    pub lon: f32,
    /// Nur das Land bekannt (grob).
    pub coarse: bool,
    pub age: u64,
}

pub struct Scene<'a> {
    pub view: View,
    /// Breite des Kartenfelds im Browser in Pixeln (für feste Schrift- und Punktgrößen).
    pub bw: f32,
    pub server: Option<(&'a str, f32, f32)>,
    pub targets: &'a [Target],
    pub clients: &'a [Client],
    pub sel_dev: Option<&'a str>,
    pub sel_target: Option<&'a str>,
    /// Link-Anfang mit allen Parametern, z. B. `/map?h=24&amp;w=420`. Auswahl wird angehängt.
    pub link: &'a str,
}

/// Verblassen: aktiv = 1, danach bis auf 0,35 nach einem Tag.
pub fn fade(age: u64) -> f32 {
    if age <= ACTIVE_SECS {
        1.0
    } else {
        (1.0 - 0.65 * ((age as f32 / 300.0).ln() / (86400.0f32 / 300.0).ln())).clamp(0.35, 1.0)
    }
}

pub fn urlenc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            let _ = write!(o, "%{b:02X}");
        }
    }
    o
}

/// Großkreis-Bogen als SVG-Pfad. An der Datumsgrenze wird der Pfad unterbrochen.
fn arc(a: (f32, f32), b: (f32, f32), n: usize) -> String {
    let r = std::f64::consts::PI / 180.0;
    let (la1, lo1, la2, lo2) = (
        a.0 as f64 * r,
        a.1 as f64 * r,
        b.0 as f64 * r,
        b.1 as f64 * r,
    );
    let d = 2.0
        * (((la2 - la1) / 2.0).sin().powi(2)
            + la1.cos() * la2.cos() * ((lo2 - lo1) / 2.0).sin().powi(2))
        .sqrt()
        .asin();
    if d < 1e-6 {
        return String::new();
    }
    let mut out = String::new();
    let mut prev: Option<f64> = None;
    for i in 0..=n {
        let f = i as f64 / n as f64;
        let (aa, bb) = (((1.0 - f) * d).sin() / d.sin(), (f * d).sin() / d.sin());
        let x = aa * la1.cos() * lo1.cos() + bb * la2.cos() * lo2.cos();
        let y = aa * la1.cos() * lo1.sin() + bb * la2.cos() * lo2.sin();
        let z = aa * la1.sin() + bb * la2.sin();
        let la = z.atan2(x.hypot(y)) / r;
        let lo = y.atan2(x) / r;
        let (px_, py_) = px(lo as f32, la as f32);
        let cmd = if prev.is_none_or(|p| (lo - p).abs() > 180.0) {
            'M'
        } else {
            'L'
        };
        let _ = write!(out, "{cmd}{px_:.1} {py_:.1}");
        prev = Some(lo);
    }
    out
}

struct Placer {
    boxes: Vec<[f32; 4]>,
    out: String,
    fs: f32,
    k: f32,
    view: View,
}

impl Placer {
    fn hit(&self, r: &[f32; 4]) -> bool {
        self.boxes
            .iter()
            .any(|q| r[0] < q[2] && r[2] > q[0] && r[1] < q[3] && r[3] > q[1])
    }
    /// Label greedy platzieren: rechts, links, oben, unten. Ohne Platz bleibt es weg (der Tooltip bleibt).
    fn label(&mut self, x: f32, y: f32, rad: f32, text: &str, cls: &str, force: bool) -> bool {
        if !self.view.contains(x, y) {
            return false;
        }
        let tw = text.chars().count() as f32 * self.fs * 0.62;
        let th = self.fs * 1.2;
        let g = rad + 4.0 / self.k;
        let cand = [
            (x + g, y + th / 3.0),
            (x - g - tw, y + th / 3.0),
            (x - tw / 2.0, y - g - th * 0.2),
            (x - tw / 2.0, y + g + th),
        ];
        for (cx, cy) in cand {
            let r = [cx - 2.0, cy - th, cx + tw + 2.0, cy + th * 0.3];
            if !self.hit(&r) || force {
                self.boxes.push(r);
                let _ = write!(
                    self.out,
                    "<text x=\"{cx:.1}\" y=\"{cy:.1}\" font-size=\"{}\" class=\"lb {cls}\">{}</text>",
                    self.fs.round(),
                    esc(text)
                );
                return true;
            }
        }
        false
    }
}

fn dist(a: (f32, f32), b: (f32, f32)) -> f32 {
    ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)).sqrt()
}

/// Die ganze Karte als `<svg>`.
pub fn render(sc: &Scene) -> String {
    let v = sc.view;
    let vh = v.h();
    let k = sc.bw / v.w;
    let fs = (12.0 / k).round();
    let pitch = 10.0 / k;
    let mut svg = String::with_capacity(60_000);
    let _ = write!(
        svg,
        "<svg viewBox=\"{:.1} {:.1} {:.1} {:.1}\" class=\"map\" role=\"img\" aria-label=\"Weltkarte: Ostrich-Server, Verbindungen von den Geräten zum Server und vom Server zu den erreichten Servern. Die Zahlen stehen in der Tabelle darunter.\">",
        v.x, v.y, v.w, vh
    );
    // Land: Punktraster, auf die Küsten zugeschnitten. Dreimal verschoben wegen der Datumsgrenze.
    let _ = write!(
        svg,
        "<defs><path id=\"ld\" class=\"ve\" d=\"{LAND}\"/><clipPath id=\"lc\"><use href=\"#ld\" x=\"-{W}\"/><use href=\"#ld\"/><use href=\"#ld\" x=\"{W}\"/></clipPath><pattern id=\"dp\" width=\"{pitch:.2}\" height=\"{pitch:.2}\" patternUnits=\"userSpaceOnUse\"><circle cx=\"{:.2}\" cy=\"{:.2}\" r=\"{:.2}\" fill=\"#6f6f6f\"/></pattern></defs>",
        pitch / 2.0,
        pitch / 2.0,
        1.1 / k
    );
    let _ = write!(
        svg,
        "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{vh:.1}\" fill=\"url(#dp)\" clip-path=\"url(#lc)\"/>",
        v.x, v.y, v.w
    );
    let _ = write!(
        svg,
        "<g class=\"coast{}\"><use href=\"#ld\" x=\"-{W}\"/><use href=\"#ld\"/><use href=\"#ld\" x=\"{W}\"/></g>",
        if v.w <= 700.0 { " z" } else { "" }
    );
    if v.w <= 700.0 {
        let _ = write!(svg, "<path d=\"{BORDERS}\" class=\"bord\"/>");
    }

    let mut pl = Placer {
        boxes: vec![],
        out: String::new(),
        fs,
        k,
        view: v,
    };
    let (mut arcs, mut nodes) = (String::new(), String::new());
    let server = sc.server.map(|(n, la, lo)| (n, la, lo, px(lo, la)));
    let r0 = (7.0 / k).round();
    if let Some((name, _, _, p)) = server {
        pl.label(
            p.0,
            p.1,
            r0 + 4.0 / k,
            &format!("OSTRICH · {}", name.to_uppercase()),
            "sv",
            true,
        );
    }
    // Geräte -> Server (gestrichelt, außer aktiv)
    for c in sc.clients {
        if let Some((_, sla, slo, _)) = server {
            let act = c.age <= ACTIVE_SECS;
            let _ = write!(
                arcs,
                "<path d=\"{}\" class=\"a cl {}\"{}/>",
                arc((c.lat, c.lon), (sla, slo), 20),
                if act { "hot" } else { "old" },
                if act {
                    String::new()
                } else {
                    format!(" opacity=\"{:.2}\"", fade(c.age))
                }
            );
        }
    }
    let wide = sc.bw >= 640.0;
    let mut pts: Vec<(f32, f32)> = server.iter().map(|s| s.3).collect();
    for c in sc.clients {
        let p = px(c.lon, c.lat);
        pts.push(p);
        let h = (5.0 / k).round();
        let sel = sc.sel_dev.is_some_and(|d| c.names.iter().any(|n| n == d));
        let first = c.names.first().map(String::as_str).unwrap_or("");
        let href = format!("{}&amp;dev={}", sc.link, urlenc(first));
        if c.coarse {
            let _ = write!(
                nodes,
                "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"{:.0}\" class=\"rough\"/>",
                p.0,
                p.1,
                (26.0 / k).round()
            );
        }
        let _ = write!(
            nodes,
            "<a href=\"{href}\"><rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.0}\" height=\"{:.0}\" class=\"c{}\"><title>{} ({}{})</title></rect></a>",
            p.0 - h,
            p.1 - h,
            2.0 * h,
            2.0 * h,
            if sel { " sel" } else { "" },
            esc(&c.names.join(", ")),
            esc(&if c.city.is_empty() { "Land".to_string() } else { c.city.clone() }),
            if c.coarse { ", nur grob" } else { "" }
        );
        if wide {
            let text = match c.names.len() {
                0 => String::new(),
                1 => c.names[0].clone(),
                n => format!("{} +{}", c.names[0], n - 1),
            };
            pl.label(
                p.0,
                p.1,
                h,
                &format!("{text}{}", if c.coarse { " ~" } else { "" }),
                "c",
                false,
            );
        }
    }
    let mut order: Vec<&Target> = sc.targets.iter().collect();
    order.sort_by_key(|t| std::cmp::Reverse(t.n));
    let mx = order.first().map(|t| t.n).unwrap_or(1).max(1) as f32;
    for t in &order {
        let p = px(t.lon, t.lat);
        pts.push(p);
        let act = t.age <= ACTIVE_SECS;
        if let Some((_, sla, slo, _)) = server {
            let _ = write!(
                arcs,
                "<path d=\"{}\" class=\"a {}\"{}/>",
                arc((sla, slo), (t.lat, t.lon), 40),
                if act { "hot" } else { "old" },
                if act {
                    String::new()
                } else {
                    format!(" opacity=\"{:.2}\"", fade(t.age))
                }
            );
        }
        let r = ((4.0 + 5.0 * (t.n as f32 / mx).sqrt()) / k).round();
        let sel = sc.sel_target == Some(t.key.as_str());
        let _ = write!(
            nodes,
            "<a href=\"{}&amp;ort={}\"><circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"{r:.0}\" class=\"t{}{}\"><title>{}: {} Anfragen</title></circle></a>",
            sc.link,
            urlenc(&t.key),
            p.0,
            p.1,
            if act { " hot" } else { "" },
            if sel { " sel" } else { "" },
            esc(&t.label),
            t.n
        );
        if wide || act {
            pl.label(p.0, p.1, r, &t.label, "", false);
        }
    }
    if let Some((name, _, _, p)) = server {
        let _ = write!(
            nodes,
            "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"{:.0}\" class=\"sr\"/><circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"{r0:.0}\" class=\"sv\"><title>Ostrich-Server: {}</title></circle>",
            p.0,
            p.1,
            (14.0 / k).round(),
            p.0,
            p.1,
            esc(name)
        );
    }
    // Große Städte: nur beim Reinzoomen, höchstens vier, nur nahe an einem Punkt und ohne Überdeckung.
    if v.w <= 700.0 {
        let mut shown = 0;
        for (name, la, lo) in CITIES {
            if shown >= 4 {
                break;
            }
            let p = px(*lo, *la);
            if !v.contains(p.0, p.1) {
                continue;
            }
            let near = pts.iter().map(|q| dist(*q, p) * k).fold(f32::MAX, f32::min);
            if !(10.0..90.0).contains(&near) {
                continue;
            }
            let (tw, th) = (name.chars().count() as f32 * fs * 0.58 * 0.9, fs);
            let (x, y) = (p.0 + 5.0 / k, p.1 + 3.0 / k);
            let r = [x - 2.0, y - th, x + tw + 2.0, y + th * 0.3];
            if pl.hit(&r) {
                continue;
            }
            pl.boxes.push(r);
            shown += 1;
            let _ = write!(
                pl.out,
                "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"{:.1}\" class=\"cty\"/><text x=\"{x:.1}\" y=\"{y:.1}\" font-size=\"{}\" class=\"lb ct\">{}</text>",
                p.0,
                p.1,
                2.0 / k,
                (fs * 0.9).round(),
                esc(name)
            );
        }
    }
    svg.push_str(&arcs);
    svg.push_str(&nodes);
    svg.push_str(&pl.out);
    svg.push_str("</svg>");
    svg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projection_and_view() {
        let (x, y) = px(0.0, 84.0);
        assert_eq!((x, y), (900.0, 0.0));
        let (x, y) = px(-180.0, -58.0);
        assert_eq!((x, y), (0.0, 710.0));
        let v = View::centered(12.0, 50.0, 420.0);
        assert!(v.x >= 0.0 && v.x + v.w <= W && v.y >= 0.0 && v.y + v.h() <= H);
        let (lon, lat) = v.center();
        assert!((lon - 12.0).abs() < 0.5 && (lat - 50.0).abs() < 0.5);
        assert_eq!(View::world().zoomed(0.5), View::world()); // nicht über die Welt hinaus
        assert!(View::world().zoomed(4.0).w < 500.0);
    }

    #[test]
    fn fading() {
        assert_eq!(fade(10), 1.0);
        assert_eq!(fade(300), 1.0);
        assert!(fade(3600) < 1.0 && fade(3600) > fade(80_000));
        assert!((fade(86_400) - 0.35).abs() < 0.01);
    }

    #[test]
    fn arcs_split_at_dateline() {
        // Tokio -> Los Angeles läuft über den Pazifik: genau eine Unterbrechung ('M' zweimal)
        let p = arc((35.7, 139.7), (34.0, -118.2), 40);
        assert_eq!(p.matches('M').count(), 2);
        assert_eq!(arc((50.0, 8.0), (50.0, 8.0), 10), "");
    }

    #[test]
    fn render_has_nodes_links_and_escapes() {
        let t = [Target {
            key: "Ashburn|US".into(),
            label: "Ashburn".into(),
            lat: 39.0,
            lon: -77.5,
            n: 5,
            age: 10,
        }];
        let c = [Client {
            names: vec!["mac<book".into()],
            city: "Berlin".into(),
            lat: 52.5,
            lon: 13.4,
            coarse: true,
            age: 4000,
        }];
        let s = render(&Scene {
            view: View::world(),
            bw: 980.0,
            server: Some(("Falkenstein", 50.5, 12.4)),
            targets: &t,
            clients: &c,
            sel_dev: None,
            sel_target: Some("Ashburn|US"),
            link: "/map?h=24",
        });
        assert!(s.contains("ort=Ashburn%7CUS"));
        assert!(s.contains("OSTRICH · FALKENSTEIN"));
        assert!(s.contains("class=\"a cl old\""));
        assert!(s.contains("class=\"a hot\""));
        assert!(s.contains("mac&lt;book"));
        assert!(!s.contains("mac<book"));
        assert!(s.contains("class=\"rough\""));
    }
}
