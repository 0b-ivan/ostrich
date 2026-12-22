//! Geschätzte eingesparte Datenmenge. **Das ist eine Schätzung, keine Messung**: DNS sieht keine Bytes.
//!
//! Gezählt werden nur Anfragen, die eine Werbe- oder Tracker-Liste blockiert hat (eigene Listen und die
//! Kategorie „Werbung und Tracker“). Dienste, Erwachsenes, Glücksspiel und Sicherheit zählen nicht mit, denn
//! sie sparen nicht gezielt Daten, und ihr Umfang schwankt zu stark. Jede blockierte Anfrage steht für die
//! Anfragen, die danach nicht mehr kommen: ein Zählpixel hat Bytes, ein Werbebanner mit Bild einige zehn
//! KiB, ein Video-Werbemittel mehr. Die Spanne ist eine Annahme, nicht gemessen.

/// Annahme je blockierter Werbe-/Tracker-Anfrage in Bytes: untere Grenze, Mittelwert, obere Grenze.
pub const PER_BLOCK: (u64, u64, u64) = (3 << 10, 20 << 10, 60 << 10);

/// (unten, Mitte, oben) in Bytes für diese Zahl blockierter Werbe-/Tracker-Anfragen.
pub fn estimate(ads: u64) -> (u64, u64, u64) {
    (ads * PER_BLOCK.0, ads * PER_BLOCK.1, ads * PER_BLOCK.2)
}

/// Kurzform für enge Stellen: (Mittelwert, Spanne), z. B. („≈ 240 KiB“, „24 KiB–720 KiB“). Bei null „–“.
pub fn short(ads: u64) -> (String, String) {
    if ads == 0 {
        return ("–".into(), String::new());
    }
    let (lo, mid, hi) = estimate(ads);
    (
        format!("≈\u{a0}{}", crate::views::bytes_round(mid)),
        format!(
            "Spanne {}–{}",
            crate::views::bytes_round(lo),
            crate::views::bytes_round(hi)
        ),
    )
}

/// Gerundeter Schätzwert, z. B. „≈ 12 MiB“ (die Spanne steht bei `short`). Bei null Anfragen „–“.
pub fn text(ads: u64) -> String {
    if ads == 0 {
        return "–".into();
    }
    let (lo, mid, hi) = estimate(ads);
    // Nur der Schätzwert: Die Spanne steht in der Kachel darüber.
    let _ = (lo, hi);
    format!("≈\u{a0}{}", crate::views::bytes_round(mid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schaetzung_hat_spanne() {
        let (lo, mid, hi) = estimate(1000);
        assert!(lo < mid && mid < hi);
        assert_eq!(mid, 1000 * 20 * 1024);
        assert_eq!(text(0), "–");
        assert!(text(10).starts_with("≈\u{a0}"));
    }
}
