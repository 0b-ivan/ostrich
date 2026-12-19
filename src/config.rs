use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Adresse des DoH-Listeners.
    pub listen: String,
    /// Zertifikat und Schlüssel (PEM). Ohne beides: Klartext-HTTP (nur für Tests/Reverse-Proxy).
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// DoH-Upstream.
    pub upstream: String,
    /// Verzeichnis für heruntergeladene Listen.
    pub data_dir: PathBuf,
    /// Blocklisten: URL (http/https) oder lokaler Pfad.
    pub lists: Vec<String>,
    /// Update-Intervall der Listen in Stunden.
    pub list_update_hours: u64,
    /// Immer erlaubte Domains (inkl. Subdomains).
    pub allow: Vec<String>,
    /// Immer geblockte Domains (inkl. Subdomains).
    pub deny: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8443".into(),
            tls_cert: None,
            tls_key: None,
            upstream: "https://dns.quad9.net/dns-query".into(),
            data_dir: "/data".into(),
            lists: vec![],
            list_update_hours: 24,
            allow: vec![],
            deny: vec![],
        }
    }
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(s) => toml::from_str(&s).map_err(|e| format!("{path}: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{path}: {e}")),
        }
    }
}
