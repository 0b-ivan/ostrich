//! Weltkarte als Punktraster (144 x 57 Zellen, Breite 84 bis -58 Grad). Reines SVG, kein JavaScript.
use std::sync::OnceLock;

pub const COLS: usize = 144;
pub const ROWS: usize = 57;
const TOP: f32 = 84.0;
const BOT: f32 = -58.0;

const LAND: [&str; ROWS] = [
    "0000000000be03fe00000000000000000000",
    "0000000035f7ffff80000016000600000000",
    "00000011278fffff00024000000000000000",
    "0000007ebf007fff80000001001ff801e000",
    "000003c48b003ffa0000000408fffff08000",
    "01f8003e67703ff8000070011bffffffff00",
    "3ffffffffffffffffffc00f0040000000000",
    "dffffffffffffffffff84300000000000000",
    "03ffffffe0080e00001effffffffffffffff",
    "07fbffffc0700200013e4ffffffffffffc40",
    "00601fffe07e000000073fffffffffff0180",
    "00001ffffe7f00000218fffffffffffc0380",
    "000007fffeffc0000fbfffffffffffff8200",
    "000007fffffd0000027fffffffffffff4000",
    "000003fffffcc00001ffffffffffffff0000",
    "000003ffffff000000fff7e7fffffffe0000",
    "000003fffff000000f8de067fffffff8c000",
    "000003ffffc000000f12dff7ffffff608000",
    "000001ffff8000000f041ff3ffffff100000",
    "000000ffff80000003f067ffffffff170000",
    "0000007fff0000000ffc83ffffffff180000",
    "0000001ff20000000fffffffffffff800000",
    "0000002f810000001ffffbf7ffffff000000",
    "00000017800000003ffffdfa9fffff000000",
    "00000003830000007ffffcff0ffffc000000",
    "00000003884000003ffffeff07e7e0000000",
    "00000001f80000003ffffe7c0783e0800000",
    "000000001c0000027fffff780301f0800000",
    "00000000060000007fffffc00301f0800000",
    "00000000023f00003ffffff0030120400000",
    "00000000017f00001ffffff0008000200000",
    "00000000007fe0000f3fffe0000283000000",
    "00000000007ff000000fffe0000106000000",
    "0000000000fff000000fff8000008e000000",
    "0000000000fffc00000fff000000ce810000",
    "0000000001ffff800007ff0000004001c000",
    "0000000000ffffc00007ff0000001801e000",
    "00000000007fffc00007ff00000000401000",
    "00000000007fff800007ff000000000c0000",
    "00000000003fff000007ff100000002c4000",
    "00000000001fff000007fe300000007fc000",
    "00000000000fff000007fc30000000ffe000",
    "00000000000ffe000003fc60000003fff000",
    "00000000000ff8000003fc20000007fff800",
    "00000000000ff8000003f800000003fff800",
    "00000000001ff0000001f000000003fff800",
    "00000000001fe0000001f000000003e7f800",
    "00000000001fc0000000000000000201f000",
    "00000000001f80000000000000000000f000",
    "00000000001e000000000000000000000002",
    "00000000003e000000000000000000002004",
    "00000000001c000000000000000000000010",
    "00000000003c000000000000000000000000",
    "000000000038000000000000000000000000",
    "000000000038000000000000000000000000",
    "00000000000c004000000000000000000000",
    "000000000000000000000000000000000000",
];

/// SVG-Pfad aller Land-Punkte (einmal berechnet).
pub fn land_path() -> &'static str {
    static P: OnceLock<String> = OnceLock::new();
    P.get_or_init(|| {
        let mut d = String::new();
        for (r, row) in LAND.iter().enumerate() {
            let bits: Vec<u8> = row
                .bytes()
                .flat_map(|c| {
                    let v = (c as char).to_digit(16).unwrap_or(0) as u8;
                    (0..4).rev().map(move |i| (v >> i) & 1)
                })
                .collect();
            for (c, b) in bits.iter().enumerate().take(COLS) {
                if *b == 1 {
                    d.push_str(&format!(
                        "M{:.2} {:.2}h.6v.6h-.6z",
                        c as f32 + 0.2,
                        r as f32 + 0.2
                    ));
                }
            }
        }
        d
    })
}

/// Breite/Länge -> Position im Raster (Zelleneinheiten).
pub fn position(lat: f32, lon: f32) -> (f32, f32) {
    (
        (lon + 180.0) / 360.0 * COLS as f32,
        (TOP - lat) / (TOP - BOT) * ROWS as f32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grid() {
        assert!(LAND.iter().all(|r| r.len() == COLS / 4));
        assert!(land_path().len() > 1000);
        let (x, y) = position(51.0, 10.0);
        assert!((x - 76.0).abs() < 1.0 && y > 10.0 && y < 30.0);
    }
}
