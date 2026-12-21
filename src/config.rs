use crate::querylog::LogMode;
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Adresse des DoH-Listeners.
    pub listen: String,
    /// ACME (Let's Encrypt, DNS-01 über Cloudflare): Zertifikat für `acme_domain` und `*.acme_domain`.
    /// Leer = aus. Das Cloudflare-Token kommt aus der Umgebungsvariable `CLOUDFLARE_API_TOKEN`.
    pub acme_domain: String,
    pub acme_email: String,
    /// `production` (Standard), `staging` oder eine Verzeichnis-URL.
    pub acme_directory: String,
    /// Zertifikat und Schlüssel (PEM). Ohne beides: Klartext-HTTP (nur für Tests/Reverse-Proxy).
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// DoT-Listener (Port 853). Leer = aus. Braucht TLS und `dot_domain`.
    pub dot_listen: String,
    /// Basisdomain für die Geräteerkennung per SNI: `<gerät>.<dot_domain>` (Wildcard-Zertifikat nötig).
    pub dot_domain: String,
    /// DoQ-Listener (RFC 9250, UDP, üblich Port 853). Leer = aus. Braucht TLS und `dot_domain`.
    pub doq_listen: String,
    /// Klassisches DNS (UDP+TCP). Leer = aus, z. B. "127.0.0.1:53" oder "192.168.1.2:53".
    pub dns_listen: String,
    /// Erlaubte Clients für Port 53 (CIDR). Leer = Loopback und private Netze.
    pub dns_allow: Vec<String>,
    /// Reverse-Proxys (CIDR), deren `X-Forwarded-For` für die Adresse des Clients gilt. Leer = Loopback und
    /// private Netze (Caddy, nginx, Traefik im selben Host oder Docker-Netz). Von allen anderen Adressen
    /// zählt immer die echte Verbindungsadresse.
    pub trusted_proxies: Vec<String>,
    /// DoH-Upstream.
    pub upstream: String,
    /// Ausweich-Upstreams (DoH-URLs), der Reihe nach, wenn `upstream` ausfällt. Leer = keine.
    pub upstream_fallback: Vec<String>,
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
    /// Bearer-Token für `/metrics` (Prometheus) auf dem Admin-Port. Leer = `/metrics` aus (404).
    pub metrics_token: String,
    /// Token für die REST-API (`/api/v1/`, Bearer). Mindestens 32 Zeichen, sonst ist die API aus.
    pub api_token: String,
    /// Folge-Node: Adresse des Haupt-Nodes (z. B. `https://dns.example.org`). Leer = dies ist ein Haupt-Node.
    pub sync_from: String,
    /// `api_token` des Haupt-Nodes.
    pub sync_token: String,
    pub sync_interval_secs: u64,
    /// Antwort-Cache: maximale Einträge (0 = aus).
    pub cache_size: usize,
    /// Zeitzone für die Anzeige, z. B. `Europe/Berlin` (Datei aus tzdata) oder ein POSIX-String wie
    /// `CET-1CEST,M3.5.0,M10.5.0/3`. Leer = Umgebungsvariable TZ, sonst UTC. Gespeichert wird immer UTC.
    pub timezone: String,
    /// Serve-Stale: abgelaufene Antworten so viele Stunden nach Ablauf noch ausliefern (0 = aus).
    pub serve_stale_hours: u64,
    /// Nach dem Start so viele der meistgefragten Domains (letzte 7 Tage, aus der eigenen Statistik) vorab
    /// auflösen (0 = aus).
    pub preheat_top: usize,
    /// Prefetch: höchstens so viele Erneuerungen im Hintergrund gleichzeitig (0 = aus).
    pub prefetch_max: usize,
    /// Antworten mit privaten Adressen für öffentliche Namen verwerfen (DNS-Rebinding).
    pub rebinding_protection: bool,
    /// Anfragen pro Sekunde und Client-Adresse (Spitze kurz bis das Doppelte); darüber wird mit REFUSED geantwortet. 0 = aus.
    pub rate_limit_ip: u32,
    /// Dasselbe pro Gerät (Gerätekennung im Pfad bzw. SNI). 0 = aus.
    pub rate_limit_device: u32,
    /// Zonen, in denen private Adressen erlaubt sind.
    pub local_zones: Vec<String>,
    /// Anmeldung per OpenID Connect (z. B. Authentik), zusätzlich zum Passwort. Aussteller-Adresse (Discovery).
    pub oidc_issuer: String,
    pub oidc_client_id: String,
    /// Gruppe im ID-Token, die Admin wird; Gruppe für normale Nutzer. Wer in keiner steht, kommt nicht herein.
    pub oidc_admin_group: String,
    pub oidc_user_group: String,
    /// Name des Gruppen-Claims im ID-Token (Vorgabe `groups`).
    pub oidc_groups_claim: String,
    /// Angeforderte Bereiche (Vorgabe `openid profile email`).
    pub oidc_scopes: String,
    /// Rücksprung-Adresse, wenn sie von `https://<Host>/login/oidc/callback` abweicht.
    pub oidc_redirect_url: String,
    /// Lokaler Resolver (Unbound), der mitläuft, vorgewärmt und mit dem aktiven Upstream verglichen wird.
    /// Leer = aus. Ostrich empfiehlt den Wechsel, schaltet aber nie selbst um.
    pub shadow_upstream: String,
    /// Auf neue Version prüfen (GitHub-Releases, alle 6 Std.). In den Meldungen abschaltbar.
    pub update_check: bool,
    /// Weltkarte für die Standorte der Zielserver einschalten.
    pub map_enabled: bool,
    /// Eigene Quelle für die Standort-Datenbank (gzip-CSV). Leer = DB-IP Lite City, aktueller Monat.
    pub map_db_url: String,
    /// Eigener Standort für die Karte (Überschreibung). Leer = aus der IP von `public_host` ermitteln.
    pub server_lat: Option<f32>,
    pub server_lon: Option<f32>,
    /// Name des Standorts auf der Karte. Leer = Stadt aus der Standort-Datenbank.
    pub server_name: String,
    /// Öffentlicher Hostname für die angezeigte DoH-Adresse, z. B. `dns.example.com`.
    pub public_host: String,
    /// Öffentlicher Port der DoH-Adresse. 0 = automatisch: der Port von `listen`, wenn Ostrich auf allen
    /// Adressen lauscht (direkt erreichbar), sonst 443/80 (hinter einem Reverse-Proxy).
    pub public_port: u16,
    /// Dienste-Datenbank im Log (Dienst, Firma, Zweck) aus AdGuards companiesdb laden.
    pub services_db: bool,
    /// Eigene Quelle für die companiesdb (Ordner mit `trackers.json` und `companies.json`). Leer = GitHub.
    pub services_url: String,
    /// KI-Einordnung unbekannter Domains. Aus, bis `ai_model` gesetzt ist.
    pub ai_enabled: bool,
    /// OpenAI-kompatibler Endpunkt (ohne `/chat/completions`), z. B. OpenRouter oder ein Ollama unter `/v1`.
    pub ai_url: String,
    /// Modellname beim Anbieter.
    pub ai_model: String,
    /// API-Schlüssel. Leer = Umgebungsvariable `OSTRICH_AI_KEY`, für ein lokales Ollama nicht nötig.
    pub ai_key: String,
    /// Tagesbudget in Token. Ist es verbraucht, ruht die KI bis zum nächsten Tag (UTC).
    pub ai_daily_tokens: u64,
    /// Tagesbudget in Anfragen.
    pub ai_daily_requests: u32,
    /// Domains je Anfrage.
    pub ai_batch: usize,
    /// So oft muss eine Domain im Log vorkommen, bevor die KI gefragt wird.
    pub ai_min_hits: u32,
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
            acme_domain: String::new(),
            acme_email: String::new(),
            acme_directory: String::new(),
            dns_listen: String::new(),
            dns_allow: vec![],
            trusted_proxies: vec![],
            dot_listen: String::new(),
            dot_domain: String::new(),
            doq_listen: String::new(),
            upstream: "https://dns.quad9.net/dns-query".into(),
            upstream_fallback: vec![],
            data_dir: "/data".into(),
            lists: vec![],
            list_update_hours: 24,
            allow: vec![],
            deny: vec![],
            admin_listen: "127.0.0.1:8080".into(),
            admin_user: "admin".into(),
            metrics_token: String::new(),
            api_token: String::new(),
            sync_from: String::new(),
            sync_token: String::new(),
            sync_interval_secs: 60,
            oidc_issuer: String::new(),
            oidc_client_id: String::new(),
            oidc_admin_group: String::new(),
            oidc_user_group: String::new(),
            oidc_groups_claim: "groups".into(),
            oidc_scopes: String::new(),
            oidc_redirect_url: String::new(),
            shadow_upstream: "dns://127.0.0.1:5335".into(),
            update_check: true,
            map_enabled: false,
            map_db_url: String::new(),
            server_lat: None,
            server_lon: None,
            server_name: String::new(),
            public_host: String::new(),
            public_port: 0,
            cache_size: 4096,
            timezone: String::new(),
            serve_stale_hours: 24,
            prefetch_max: 4,
            preheat_top: 500,
            rebinding_protection: true,
            rate_limit_ip: 100,
            rate_limit_device: 100,
            local_zones: crate::inspect::default_zones(),
            services_db: true,
            services_url: String::new(),
            ai_enabled: false,
            ai_url: "https://openrouter.ai/api/v1".into(),
            ai_model: String::new(),
            ai_key: String::new(),
            ai_daily_tokens: 20_000,
            ai_daily_requests: 40,
            ai_batch: 30,
            ai_min_hits: 3,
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
