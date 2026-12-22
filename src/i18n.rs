//! Sprachen der Oberfläche: Deutsch (Quelltext) und Englisch (Katalog `i18n/en.tsv`).
//!
//! Der deutsche Text steht im Quelltext und ist zugleich der Schlüssel. Deutsch gibt ihn unverändert zurück,
//! Englisch schlägt ihn im Katalog nach. Fehlt er dort, bleibt der deutsche Text stehen; der Test
//! `katalog_passt_zum_quelltext` verhindert, dass das unbemerkt bleibt.
//!
//! - `tx("Text")`: ein Text.
//! - `txh("<p>Text</p>")`: ein statisches HTML-Stück, jeder Textteil und `title`, `aria-label`, `placeholder`,
//!   `alt` einzeln übersetzt.
//! - `txk("Text")`: dasselbe in `const`-Tabellen, übersetzt wird bei der Ausgabe mit `tx(text)`.
//! - `txf("Text {0} von {1}", &[&a, &b])`: Text mit Platzhaltern (nummeriert, damit die Reihenfolge im
//!   Englischen anders sein darf).

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::LazyLock;

/// Sprachen der Oberfläche.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    De,
    En,
}

impl Lang {
    pub const ALL: [Lang; 2] = [Lang::De, Lang::En];

    pub fn code(self) -> &'static str {
        match self {
            Lang::De => "de",
            Lang::En => "en",
        }
    }

    /// Name der Sprache in ihr selbst.
    pub fn name(self) -> &'static str {
        match self {
            Lang::De => "Deutsch",
            Lang::En => "English",
        }
    }

    pub fn parse(s: &str) -> Option<Lang> {
        match s.trim().to_ascii_lowercase().as_str() {
            "de" => Some(Lang::De),
            "en" => Some(Lang::En),
            _ => None,
        }
    }

    /// Sprache aus `Accept-Language`: die Sprache mit dem höchsten Gewicht, die wir kennen. Nennt der Browser
    /// nur andere Sprachen, gilt Englisch; fehlt die Kopfzeile ganz, Deutsch.
    pub fn from_accept(header: Option<&str>) -> Lang {
        let Some(h) = header.map(str::trim).filter(|h| !h.is_empty()) else {
            return Lang::De;
        };
        let mut best: Option<(f32, Lang)> = None;
        for part in h.split(',') {
            let mut it = part.split(';');
            let tag = it.next().unwrap_or("").trim();
            let q = it
                .find_map(|p| p.trim().strip_prefix("q="))
                .and_then(|v| v.trim().parse::<f32>().ok())
                .unwrap_or(1.0);
            let primary = tag.split('-').next().unwrap_or("");
            if let Some(l) = Lang::parse(primary)
                && q > 0.0
                && best.is_none_or(|(bq, _)| q > bq)
            {
                best = Some((q, l));
            }
        }
        best.map_or(Lang::En, |(_, l)| l)
    }
}

tokio::task_local! {
    /// Sprache der laufenden Anfrage.
    static LANG: Lang;
}

/// Führt `fut` mit der Sprache `lang` aus.
pub async fn with_lang<F: Future>(lang: Lang, fut: F) -> F::Output {
    LANG.scope(lang, fut).await
}

/// Sprache der laufenden Anfrage (Deutsch, wenn keine gesetzt ist).
pub fn lang() -> Lang {
    LANG.try_with(|l| *l).unwrap_or_default()
}

const EN_SRC: &str = include_str!("i18n/en.tsv");

/// Katalog Deutsch → Englisch. Zeilen: `deutsch<TAB>english`, `#` beginnt einen Kommentar.
pub fn catalog_entries(src: &str) -> impl Iterator<Item = (&str, &str)> {
    src.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('\t'))
}

static EN: LazyLock<HashMap<&'static str, &'static str>> =
    LazyLock::new(|| catalog_entries(EN_SRC).collect());

/// Text in der Sprache der Anfrage.
pub fn tx(de: &'static str) -> &'static str {
    match lang() {
        Lang::De => de,
        Lang::En => EN.get(de).copied().unwrap_or(de),
    }
}

/// Markiert einen deutschen Text in einer `const`-Tabelle als übersetzbar; übersetzt wird erst bei der Ausgabe mit
/// `tx(text)`.
pub const fn txk(de: &'static str) -> &'static str {
    de
}

/// Text mit nummerierten Platzhaltern `{0}`, `{1}` …
pub fn txf(de: &'static str, args: &[&dyn Display]) -> String {
    let mut out = String::new();
    let mut rest = tx(de);
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        match tail.find('}') {
            Some(j) => {
                match tail[..j].parse::<usize>().ok().and_then(|n| args.get(n)) {
                    Some(a) => out.push_str(&a.to_string()),
                    None => out.push_str(&rest[i..i + j + 2]),
                }
                rest = &tail[j + 1..];
            }
            None => {
                out.push_str(&rest[i..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Tausendertrenner der Sprache der Anfrage.
pub fn thousands() -> char {
    match lang() {
        Lang::De => '.',
        Lang::En => ',',
    }
}

/// Dezimalzahl in der Schreibweise der Sprache der Anfrage (`format!` liefert immer den Punkt).
pub fn dec(s: String) -> String {
    match lang() {
        Lang::De => s.replace('.', ","),
        Lang::En => s,
    }
}

/// Attribute, deren Wert Text für Menschen ist.
const TEXT_ATTRS: [&str; 4] = ["title", "aria-label", "placeholder", "alt"];

/// Ein Stück eines HTML-Textes: Text (übersetzbar) oder Markup (bleibt).
#[derive(Debug, PartialEq)]
pub enum Part<'a> {
    Markup(&'a str),
    Text(&'a str),
}

fn has_letters(s: &str) -> bool {
    s.chars().filter(|c| c.is_alphabetic()).count() >= 2
}

/// Zerlegt HTML in Markup und Text. Der Wert eines Textattributs (siehe `TEXT_ATTRS`) zählt als Text.
pub fn parts(html: &str) -> Vec<Part<'_>> {
    let mut out = Vec::new();
    let b = html.as_bytes();
    let (mut i, mut text_start) = (0, 0);
    while i < b.len() {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        if text_start < i {
            out.push(Part::Text(&html[text_start..i]));
        }
        // Tag bis zum schließenden '>' (Anführungszeichen beachten).
        let tag_start = i;
        let mut j = i + 1;
        let mut quote = 0u8;
        while j < b.len() {
            match (quote, b[j]) {
                (0, b'"' | b'\'') => quote = b[j],
                (q, c) if q != 0 && c == q => quote = 0,
                (0, b'>') => break,
                _ => {}
            }
            j += 1;
        }
        let tag_end = (j + 1).min(b.len());
        split_tag(&html[tag_start..tag_end], &mut out);
        i = tag_end;
        text_start = i;
    }
    if text_start < b.len() {
        out.push(Part::Text(&html[text_start..]));
    }
    out
}

/// Ein Tag: Markup, nur der Wert eines Textattributs als Text.
fn split_tag<'a>(tag: &'a str, out: &mut Vec<Part<'a>>) {
    let mut last = 0;
    for attr in TEXT_ATTRS {
        let needle = format!(" {attr}=\"");
        if let Some(p) = tag.find(&needle) {
            let v0 = p + needle.len();
            if let Some(len) = tag[v0..].find('"')
                && last <= v0
            {
                out.push(Part::Markup(&tag[last..v0]));
                out.push(Part::Text(&tag[v0..v0 + len]));
                last = v0 + len;
            }
        }
    }
    out.push(Part::Markup(&tag[last..]));
}

/// Die Textteile eines HTML-Stücks, die übersetzt werden müssen (getrimmt, nur mit Buchstaben).
pub fn segments(html: &str) -> Vec<&str> {
    parts(html)
        .into_iter()
        .filter_map(|p| match p {
            Part::Text(s) if has_letters(s.trim()) => Some(s.trim()),
            _ => None,
        })
        .collect()
}

/// Statisches HTML in der Sprache der Anfrage: jeder Textteil einzeln nachgeschlagen.
pub fn txh(html: &'static str) -> String {
    if lang() == Lang::De {
        return html.to_string();
    }
    let mut out = String::with_capacity(html.len() + 32);
    for p in parts(html) {
        match p {
            Part::Markup(m) => out.push_str(m),
            Part::Text(s) => {
                let core = s.trim();
                match EN.get(core).filter(|_| has_letters(core)) {
                    Some(en) => {
                        let start = s.find(core).unwrap_or(0);
                        out.push_str(&s[..start]);
                        out.push_str(en);
                        out.push_str(&s[start + core.len()..]);
                    }
                    None => out.push_str(s),
                }
            }
        }
    }
    out
}

/// Text aus einer Rust-Zeichenkette im Quelltext (ohne die äußeren Anführungszeichen) zurück in den Wert.
fn unescape(src: &str) -> String {
    let mut out = String::new();
    let mut it = src.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('\\') => out.push('\\'),
            Some('\n') => {
                while it.peek().is_some_and(|c| c.is_whitespace()) {
                    it.next();
                }
            }
            Some('u') => {
                let mut hex = String::new();
                for h in it.by_ref() {
                    if h == '}' {
                        break;
                    }
                    if h != '{' {
                        hex.push(h);
                    }
                }
                if let Some(ch) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    out.push(ch);
                }
            }
            Some(o) => {
                out.push('\\');
                out.push(o);
            }
            None => {}
        }
    }
    out
}

/// Schlüssel, die der Quelltext verwendet: Argumente von `tx("…")`, `txf("…", …)` (ganzer Text) und `txh("…")`
/// (Textteile). Für den Katalog-Test.
pub fn keys_in_source(src: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let b = src.as_bytes();
    for (name, whole) in [
        ("tx(", true),
        ("txk(", true),
        ("txf(", true),
        ("txh(", false),
    ] {
        let mut from = 0;
        while let Some(p) = src[from..].find(name) {
            let at = from + p;
            from = at + name.len();
            let prev = src[..at].chars().next_back();
            if prev.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.') {
                continue;
            }
            // Zwischen `(` und dem Text darf Leerraum stehen (rustfmt bricht lange Aufrufe um).
            let mut start = from;
            while start < b.len() && b[start].is_ascii_whitespace() {
                start += 1;
            }
            if b.get(start) != Some(&b'"') {
                continue;
            }
            start += 1;
            let mut j = start;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            let lit = unescape(&src[start..j.min(b.len())]);
            if whole {
                keys.push(lit);
            } else {
                keys.extend(segments(&lit).into_iter().map(String::from));
            }
            from = j.min(b.len());
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nummerierte Platzhalter eines Textes, sortiert (für den Vergleich von Deutsch und Englisch).
    fn placeholders(s: &str) -> Vec<String> {
        let mut v: Vec<String> = s
            .split('{')
            .skip(1)
            .filter_map(|p| p.split_once('}').map(|(n, _)| n.to_string()))
            .filter(|n| n.parse::<usize>().is_ok())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn accept_language() {
        assert_eq!(Lang::from_accept(None), Lang::De);
        assert_eq!(Lang::from_accept(Some("de-DE,de;q=0.9,en;q=0.8")), Lang::De);
        assert_eq!(Lang::from_accept(Some("en-US,en;q=0.9,de;q=0.5")), Lang::En);
        assert_eq!(Lang::from_accept(Some("fr-FR,fr;q=0.9,de;q=0.3")), Lang::De);
        assert_eq!(Lang::from_accept(Some("fr-FR,fr;q=0.9")), Lang::En);
        assert_eq!(Lang::from_accept(Some("en;q=0,de;q=0.1")), Lang::De);
    }

    #[test]
    fn teile_und_segmente() {
        let h = "<p title=\"Hallo Welt\">Guten Tag <b>Du</b> {}</p><input placeholder=\"Suche\" value=\"x\">";
        assert_eq!(segments(h), ["Hallo Welt", "Guten Tag", "Du", "Suche"]);
        let joined: String = parts(h)
            .iter()
            .map(|p| match p {
                Part::Markup(s) | Part::Text(s) => *s,
            })
            .collect();
        assert_eq!(joined, h);
    }

    #[test]
    fn platzhalter() {
        assert_eq!(txf("a {1} b {0} {7}", &[&"x", &"y"]), "a y b x {7}");
    }

    /// Jeder Text im Quelltext steht im Katalog, jeder Katalogeintrag wird benutzt, die Platzhalter stimmen.
    #[test]
    fn katalog_passt_zum_quelltext() {
        // Alle Quelldateien, auch die in Unterordnern (z. B. `src/admin/`).
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    files(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs")
                    && p.file_name().is_some_and(|n| n != "i18n.rs")
                {
                    out.push(p);
                }
            }
        }
        let mut all = vec![];
        files(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut all,
        );
        let mut used = std::collections::BTreeSet::new();
        for p in all {
            used.extend(keys_in_source(&std::fs::read_to_string(p).unwrap()));
        }
        let cat: HashMap<&str, &str> = catalog_entries(EN_SRC).collect();
        assert_eq!(
            cat.len(),
            catalog_entries(EN_SRC).count(),
            "doppelter Schlüssel im Katalog"
        );
        let missing: Vec<_> = used
            .iter()
            .filter(|k| !cat.contains_key(k.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "Übersetzung fehlt in src/i18n/en.tsv:\n{}",
            missing
                .iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
        let extra: Vec<_> = cat.keys().filter(|k| !used.contains(**k)).collect();
        assert!(
            extra.is_empty(),
            "Überzählig in src/i18n/en.tsv:\n{}",
            extra.iter().map(|k| **k).collect::<Vec<_>>().join("\n")
        );
        for (de, en) in &cat {
            assert!(!en.trim().is_empty(), "leere Übersetzung: {de}");
            assert_eq!(
                placeholders(de),
                placeholders(en),
                "Platzhalter verschieden: {de}"
            );
        }
    }
}
