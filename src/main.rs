use arc_swap::ArcSwap;
use ostrich::{
    admin,
    app::{App, compile_profiles},
    auth::{Sessions, hash_password, random_hex},
    config::Config,
    net,
    querylog::{QueryLog, now_secs},
    resolver::Resolver,
    state::{ListSrc, Rule, RuleKind, State, Store},
    upstream,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[tokio::main]
async fn main() {
    // `ostrich ctl …`: Kommandozeile für die REST-API (kein Server).
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("ctl") {
        if let Err(e) = ostrich::ctl::run(args[1..].to_vec()).await {
            eprintln!("fehler: {e}");
            std::process::exit(1);
        }
        return;
    }
    // `ostrich state-export <Datenverzeichnis> <Datei.toml>`: Zustand als TOML (Rückweg, Sicherung).
    if args.first().map(String::as_str) == Some("state-export") {
        let (Some(dir), Some(out)) = (args.get(1), args.get(2)) else {
            eprintln!("Aufruf: ostrich state-export <Datenverzeichnis> <Datei.toml>");
            std::process::exit(2);
        };
        if let Err(e) = ostrich::state::export_toml(dir.as_ref(), out.as_ref()) {
            eprintln!("fehler: {e}");
            std::process::exit(1);
        }
        return;
    }
    // `ostrich state-import <Datenverzeichnis> <Datei.toml>`: Zustand aus TOML einspielen (Ostrich beenden).
    if args.first().map(String::as_str) == Some("state-import") {
        let (Some(dir), Some(file)) = (args.get(1), args.get(2)) else {
            eprintln!("Aufruf: ostrich state-import <Datenverzeichnis> <Datei.toml>");
            std::process::exit(2);
        };
        if let Err(e) = ostrich::state::import_toml(dir.as_ref(), file.as_ref()) {
            eprintln!("fehler: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(e) = run().await {
        eprintln!("fehler: {e}");
        std::process::exit(1);
    }
}

/// Erststart: Zustand aus der Config übernehmen.
fn seed(cfg: &Config) -> State {
    let mut st = State::default();
    // Neue Installation: Bedrohungsfeeds an (Malware, Phishing, Betrug).
    st.std_mut().categories.push("malware".into());
    for url in &cfg.lists {
        st.std_mut().lists.push(ListSrc {
            name: ostrich::state::list_name_from_url(url),
            url: url.clone(),
            enabled: true,
        });
    }
    for d in &cfg.allow {
        st.std_mut().rules.push(Rule {
            kind: RuleKind::Allow,
            pattern: d.clone(),
        });
    }
    for d in &cfg.deny {
        st.std_mut().rules.push(Rule {
            kind: RuleKind::Deny,
            pattern: d.clone(),
        });
    }
    st
}

/// Schreibt `text` in eine neue Datei, die nur der Besitzer lesen kann.
fn write_secret(path: &std::path::Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("{path:?}: {e}"))
}

async fn run() -> Result<(), String> {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("ostrich {} ({})", ostrich::VERSION, ostrich::COMMIT);
        return Ok(());
    }
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/data/ostrich.toml".into());
    let cfg = Config::load(&path)?;
    if let Some(w) = ostrich::tz::init(&cfg.timezone) {
        eprintln!("{w}");
    }
    let client = upstream::https_client();

    ostrich::oidc::init_secret(&cfg.data_dir);
    let store = Store::open(&cfg.data_dir, seed(&cfg))?;
    if store.snapshot().admin_hash.is_none() {
        match std::env::var("OSTRICH_ADMIN_PASSWORD") {
            Ok(pw) => store.update(|s| s.admin_hash = Some(hash_password(&pw)))?,
            Err(_) => {
                // Das Passwort kommt nicht ins Betriebslog (das landet oft in Log-Sammlern), sondern in eine Datei,
                // die nur der Betreiber lesen kann. Sie verschwindet, sobald das Passwort geändert wird.
                let pw = random_hex(8);
                store.update(|s| s.admin_hash = Some(hash_password(&pw)))?;
                let file = ostrich::admin::first_password_file(&cfg.data_dir);
                write_secret(
                    &file,
                    &format!("Benutzer: {}\nPasswort: {pw}\n", cfg.admin_user),
                )?;
                eprintln!(
                    "Erstes Admin-Passwort für \"{}\" liegt in {} (nach dem Ändern des Passworts wird die Datei gelöscht)",
                    cfg.admin_user,
                    file.display()
                );
            }
        }
    }

    // Einstellungen: Wert aus der Oberfläche (Datenbank) vor Wert aus der Config.
    let st = store.snapshot();
    let log_mode = st.log_mode.unwrap_or(cfg.log_mode);
    let retention = st.log_retention_days.unwrap_or(cfg.log_retention_days);
    let slug = match st.slug.clone() {
        Some(s) => s,
        None => {
            let s = ostrich::live::new_slug();
            let s2 = s.clone();
            store.update(|st| st.slug = Some(s2))?;
            s
        }
    };
    let now = now_secs();
    let old = st
        .old_slug
        .clone()
        .filter(|_| st.old_slug_until > now)
        .map(|o| (o, st.old_slug_until));
    let live = ostrich::live::Live::new(
        st.block_response.unwrap_or_default(),
        retention,
        ostrich::live::Slugs {
            current: slug.clone(),
            old,
        },
    );
    live.set_keys(
        st.devices
            .iter()
            .map(|d| (d.hash.clone(), d.name.clone()))
            .collect(),
    );
    live.set_legacy(!st.legacy_off);
    let geo = Arc::new(ostrich::geo::GeoHandle::new(
        st.map_enabled.unwrap_or(cfg.map_enabled),
    ));
    let svc = ostrich::services::Services::new(&cfg.data_dir);
    let stats = Arc::new(ostrich::stats::Stats::open(Some(
        cfg.data_dir.join("stats.json"),
    )));
    stats.prune(now, 30);
    {
        let stats = stats.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(300)).await;
                if let Err(e) = stats.save() {
                    eprintln!("statistik: {e}");
                }
                stats.prune(now_secs(), 30);
            }
        });
    }

    let logdb = Arc::new(ostrich::logdb::LogDb::new(cfg.data_dir.join("log.db")));
    match logdb.init(&cfg.data_dir.join("log")) {
        Ok(0) => {}
        Ok(n) => eprintln!(
            "Log: {n} Einträge aus den alten Tagesdateien übernommen (data/log/*.imported, kann gelöscht werden)"
        ),
        Err(e) => return Err(e),
    }
    let log = Arc::new(QueryLog::with_store(log_mode, cfg.log_ring, logdb));
    log.prune(now, retention);
    {
        let (log, live) = (log.clone(), live.clone());
        tokio::spawn(async move {
            let mut n = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                // Schreiben blockiert kurz: nicht auf den Tokio-Threads, die DNS beantworten.
                let l = log.clone();
                if let Ok(Err(e)) = tokio::task::spawn_blocking(move || l.flush()).await {
                    eprintln!("log: {e}");
                }
                n += 1;
                if n.is_multiple_of(8640) {
                    let (l, days) = (log.clone(), live.retention_days());
                    let _ = tokio::task::spawn_blocking(move || l.prune(now_secs(), days)).await; // täglich
                }
            }
        });
    }

    let profiles = Arc::new(ArcSwap::from_pointee(compile_profiles(
        &store.snapshot(),
        &Default::default(),
        cfg.rebinding_protection,
        &cfg.local_zones,
    )));
    // Upstream: Wert aus der Oberfläche (Datenbank) vor Wert aus der Config.
    let st = store.snapshot();
    let upstream = upstream::Upstream::with_fallbacks(
        client.clone(),
        st.upstream.clone().unwrap_or_else(|| cfg.upstream.clone()),
        st.upstream_fallback
            .clone()
            .unwrap_or_else(|| cfg.upstream_fallback.clone()),
    );
    let cache = Arc::new(
        ostrich::cache::Cache::new(cfg.cache_size)
            .with_stale(Duration::from_secs(cfg.serve_stale_hours * 3600)),
    );
    ostrich::sysinfo::start();
    let app = Arc::new(App {
        upstream: upstream.clone(),
        cache: cache.clone(),
        cfg: cfg.clone(),
        store,
        profiles: profiles.clone(),
        log: log.clone(),
        live: live.clone(),
        stats: stats.clone(),
        geo: geo.clone(),
        svc: svc.clone(),
        client: client.clone(),
        sessions: Sessions::default(),
        list_status: Mutex::new(vec![]),
        sets: Mutex::new(Default::default()),
        watch: Default::default(),
        notify: Default::default(),
        oidc: Default::default(),
    });
    app.reload_lists().await;
    if geo.enabled() {
        tokio::spawn(ostrich::geo::load_in_background(
            geo.clone(),
            cfg.clone(),
            client.clone(),
        ));
    }

    if cfg.services_db {
        let base = if cfg.services_url.is_empty() {
            ostrich::services::ADGUARD_BASE.to_string()
        } else {
            cfg.services_url.clone()
        };
        tokio::spawn(
            svc.clone()
                .run_catalog(cfg.data_dir.clone(), base, client.clone()),
        );
    }
    tokio::spawn(ostrich::ai::run(app.clone()));
    tokio::spawn(ostrich::trial::run(app.clone()));
    tokio::spawn(ostrich::anomaly::run(app.clone()));

    // Listen-Updates: neue Menge bauen, dann atomar tauschen.
    if cfg.list_update_hours > 0 {
        let app2 = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(app2.cfg.list_update_hours * 3600)).await;
                app2.reload_lists().await;
            }
        });
    }

    let resolver = Arc::new(Resolver {
        log: log.clone(),
        live: live.clone(),
        stats: stats.clone(),
        geo: geo.clone(),
        cache,
        prefetch: Arc::new(tokio::sync::Semaphore::new(cfg.prefetch_max)),
        rate: ostrich::ratelimit::RateLimit::new(cfg.rate_limit_ip, cfg.rate_limit_device),
        check_memo: Default::default(),
        trusted_proxies: ostrich::acl::Acl::parse(&if cfg.trusted_proxies.is_empty() {
            ostrich::acl::default_nets()
        } else {
            cfg.trusted_proxies.clone()
        })
        .map_err(|e| format!("trusted_proxies: {e}"))?,
        profiles,
        upstream,
    });

    // Cache: beim Start von der Platte laden, alle 10 Minuten und beim Beenden sichern.
    let cache_file = cfg.data_dir.join("cache.json");
    if cfg.cache_size > 0 {
        if let Some(items) = std::fs::read_to_string(&cache_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
        {
            let n = resolver.cache.import(items, Instant::now(), now_secs());
            eprintln!("cache: {n} Einträge von der Platte geladen");
        }
        let (res, file) = (resolver.clone(), cache_file.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(600)).await;
                save_cache(&res, &file);
            }
        });
    }
    // Vorwärmen: meistgefragte Domains der letzten 7 Tage aus der eigenen Statistik.
    if cfg.preheat_top > 0 && cfg.cache_size > 0 {
        let (res, stats, top) = (resolver.clone(), stats.clone(), cfg.preheat_top);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let names: Vec<String> =
                ostrich::stats::top(&stats.summary(now_secs(), 7).top_allowed, top)
                    .into_iter()
                    .map(|(n, _)| n)
                    .filter(|n| n.contains('.'))
                    .collect();
            let total = names.len();
            let started = res.preheat(names).await;
            res.cache.note_preheat(started, total);
            eprintln!("cache: {started} Anfragen für {total} beliebte Domains vorab gestellt");
        });
    }

    ostrich::watch::spawn(app.clone());
    ostrich::notify::spawn(app.clone(), resolver.clone());

    // TLS: eigene Dateien oder ACME (Zertifikat unter data/tls/).
    let (cert, key) = if !cfg.acme_domain.is_empty() {
        ostrich::acme::ensure(&cfg, &client).await?;
        let p = ostrich::acme::paths(&cfg);
        (Some(p.cert), Some(p.key))
    } else {
        (cfg.tls_cert.clone(), cfg.tls_key.clone())
    };
    let tls = match (&cert, &key) {
        (Some(c), Some(k)) => Some(Arc::new(ostrich::tls::TlsSet::load(c, k)?)),
        (None, None) => {
            eprintln!("WARNUNG: kein TLS konfiguriert, DoH nur über Klartext-HTTP");
            None
        }
        _ => return Err("tls_cert und tls_key nur zusammen".into()),
    };
    let doh = tokio::net::TcpListener::bind(&cfg.listen)
        .await
        .map_err(|e| format!("{}: {e}", cfg.listen))?;
    eprintln!(
        "DoH lauscht auf {} ({})",
        cfg.listen,
        if tls.is_some() { "https" } else { "http" }
    );
    eprintln!(
        "DoH-Pfad: /dns-query/<schlüssel> (Schlüssel je Gerät unter „Geräte“, der gemeinsame Schlüssel unter „Einstellungen“)"
    );
    let mut tasks = vec![tokio::spawn(net::serve(doh, tls.clone(), resolver.clone()))];
    if let Some(t) = &tls {
        tasks.push(tokio::spawn(ostrich::acme::renew_loop(
            cfg.clone(),
            client.clone(),
            t.clone(),
        )));
    }

    if !cfg.dns_listen.is_empty() {
        let nets = if cfg.dns_allow.is_empty() {
            ostrich::acl::default_nets()
        } else {
            cfg.dns_allow.clone()
        };
        let acl = ostrich::acl::Acl::parse(&nets)?;
        let udp = tokio::net::UdpSocket::bind(&cfg.dns_listen)
            .await
            .map_err(|e| format!("UDP {}: {e}", cfg.dns_listen))?;
        let tcp = tokio::net::TcpListener::bind(&cfg.dns_listen)
            .await
            .map_err(|e| format!("TCP {}: {e}", cfg.dns_listen))?;
        eprintln!(
            "DNS (UDP/TCP) lauscht auf {}, erlaubt: {}",
            cfg.dns_listen,
            nets.join(", ")
        );
        tasks.push(tokio::spawn(ostrich::dns53::serve_udp(
            udp,
            resolver.clone(),
            acl.clone(),
        )));
        tasks.push(tokio::spawn(ostrich::dns53::serve_tcp(
            tcp,
            resolver.clone(),
            acl,
        )));
    }

    if !cfg.dot_listen.is_empty() {
        let Some(tls) = tls.clone() else {
            return Err("dot_listen braucht TLS (tls_cert/tls_key oder acme_domain)".into());
        };
        if cfg.dot_domain.is_empty() {
            return Err("dot_listen braucht dot_domain".into());
        }
        let l = tokio::net::TcpListener::bind(&cfg.dot_listen)
            .await
            .map_err(|e| format!("{}: {e}", cfg.dot_listen))?;
        eprintln!(
            "DoT lauscht auf {} (Geräte: <name>.{})",
            cfg.dot_listen, cfg.dot_domain
        );
        tasks.push(tokio::spawn(net::serve_dot(
            l,
            tls,
            resolver.clone(),
            cfg.dot_domain.clone(),
        )));
    }

    if !cfg.doq_listen.is_empty() {
        let Some(tls) = tls.clone() else {
            return Err("doq_listen braucht TLS (tls_cert/tls_key oder acme_domain)".into());
        };
        if cfg.dot_domain.is_empty() {
            return Err("doq_listen braucht dot_domain".into());
        }
        let endpoint = ostrich::doq::bind(&cfg.doq_listen, &tls)?;
        eprintln!(
            "DoQ lauscht auf UDP {} (Geräte: <name>.{})",
            cfg.doq_listen, cfg.dot_domain
        );
        tasks.push(tokio::spawn(ostrich::doq::serve(
            endpoint,
            tls,
            resolver.clone(),
            cfg.dot_domain.clone(),
        )));
    }

    // admin_listen: eine Adresse oder mehrere, durch Komma getrennt (z. B. "127.0.0.1:8090,172.27.0.1:8090").
    for addr in cfg
        .admin_listen
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
    {
        let l = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("{addr}: {e}"))?;
        eprintln!("Admin lokal auf http://{addr}");
        tasks.push(tokio::spawn(admin::serve(l, app.clone())));
    }
    if !cfg.sync_from.is_empty() {
        if cfg.sync_token.len() < 32 {
            return Err("sync_from gesetzt, aber sync_token fehlt (mindestens 32 Zeichen)".into());
        }
        eprintln!("Folge-Node: Einstellungen von {}", cfg.sync_from);
        tasks.push(tokio::spawn(ostrich::sync::run(app.clone())));
    }
    // Container-Stopp sendet SIGTERM: Log und Statistik vorher sichern.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    let _ = log.flush();
    let _ = stats.save();
    if cfg.cache_size > 0 {
        save_cache(&resolver, &cache_file);
    }
    for t in tasks {
        t.abort();
    }
    Ok(())
}

/// Cache atomar sichern (tmp + rename).
fn save_cache(res: &Resolver, file: &std::path::Path) {
    let items = res.cache.export(Instant::now(), now_secs());
    let Ok(json) = serde_json::to_string(&items) else {
        return;
    };
    let tmp = file.with_extension("tmp");
    if std::fs::write(&tmp, json).is_ok() {
        let _ = std::fs::rename(&tmp, file);
    }
}
