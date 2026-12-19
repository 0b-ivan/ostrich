use serde::Deserialize;
use crate::querylog::LogMode;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Adresse des DoH-Listeners.
    pub listen: String,
    /// Zertifikat und Schlüssel (PEM). Ohne beides: Klartext-HTTP (nur für Tests/Reverse-Proxy).
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// DoT-Listener (Port 853). Leer = aus. Braucht TLS und `dot_domain`.
    pub dot_listen: String,
    /// Basisdomain für die Geräteerkennung per SNI: `<gerät>.<dot_domain>` (Wildcard-Zertifikat nötig).
    pub dot_domain: String,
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
    /// Admin-UI lokal (Passwort-Login). Leer = aus.
    pub admin_listen: String,
    pub admin_user: String,
    /// Admin-UI hinter Cloudflare Access (JWT-Prüfung statt Login). Leer = aus.
    pub access_listen: String,
    /// z. B. `meinteam.cloudflareaccess.com`
    pub access_team: String,
    /// Application-Audience-Tag der Access-Anwendung.
    pub access_aud: String,
    /// Query-Log: aus / geblockt / alles.
    pub log_mode: LogMode,
    /// Aufbewahrung der Tagesdateien in Tagen.
    pub log_retention_days: u64,
    /// Einträge im RAM-Ringpuffer (für die UI).
    pub log_ring: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8443".into(),
            tls_cert: None,
            tls_key: None,
            dot_listen: String::new(),
            dot_domain: String::new(),
            upstream: "https://dns.quad9.net/dns-query".into(),
            data_dir: "/data".into(),
            lists: vec![],
            list_update_hours: 24,
            allow: vec![],
            deny: vec![],
            admin_listen: "127.0.0.1:8080".into(),
            admin_user: "admin".into(),
            access_listen: String::new(),
            access_team: String::new(),
            access_aud: String::new(),
            log_mode: LogMode::Alles,
            log_retention_days: 7,
            log_ring: 2000,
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
