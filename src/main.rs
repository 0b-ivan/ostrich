use arc_swap::ArcSwap;
use ostrich::{
    admin::{self, Mode},
    app::{build_filter, App},
    auth::{hash_password, random_hex, Sessions},
    config::Config,
    filter::DomainSet,
    net,
    querylog::{now_secs, QueryLog},
    resolver::Resolver,
    state::{ListSrc, Rule, RuleKind, State, Store},
    upstream,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("fehler: {e}");
        std::process::exit(1);
    }
}

/// Erststart: Zustand aus der Config übernehmen.
fn seed(cfg: &Config) -> State {
    let mut st = State::default();
    for (i, url) in cfg.lists.iter().enumerate() {
        let name = url.split('/').nth(2).filter(|h| !h.is_empty()).unwrap_or("Liste").to_string();
        st.lists.push(ListSrc { name: format!("{name} {}", i + 1), url: url.clone(), enabled: true });
    }
    for d in &cfg.allow {
        st.rules.push(Rule { kind: RuleKind::Allow, pattern: d.clone() });
    }
    for d in &cfg.deny {
        st.rules.push(Rule { kind: RuleKind::Deny, pattern: d.clone() });
    }
    st
}

async fn run() -> Result<(), String> {
    let path = std::env::args().nth(1).unwrap_or_else(|| "/data/ostrich.toml".into());
    let cfg = Config::load(&path)?;
    let client = upstream::https_client();

    let store = Store::open(cfg.data_dir.join("state.toml"), seed(&cfg))?;
    if store.snapshot().admin_hash.is_none() {
        match std::env::var("OSTRICH_ADMIN_PASSWORD") {
            Ok(pw) => store.update(|s| s.admin_hash = Some(hash_password(&pw)))?,
            Err(_) => {
                let pw = random_hex(8);
                store.update(|s| s.admin_hash = Some(hash_password(&pw)))?;
                eprintln!("ADMIN-LOGIN: Benutzer \"{}\", Passwort \"{pw}\" (nur jetzt sichtbar)", cfg.admin_user);
            }
        }
    }

    let log = Arc::new(QueryLog::new(cfg.log_mode, cfg.log_ring, cfg.data_dir.join("log")));
    log.prune(now_secs(), cfg.log_retention_days);
    {
        let (log, days) = (log.clone(), cfg.log_retention_days);
        tokio::spawn(async move {
            let mut n = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                if let Err(e) = log.flush() {
                    eprintln!("log: {e}");
                }
                n += 1;
                if n % 8640 == 0 {
                    log.prune(now_secs(), days); // täglich
                }
            }
        });
    }

    let filter = Arc::new(ArcSwap::from_pointee(build_filter(&store.snapshot(), Arc::new(DomainSet::new()))));
    let app = Arc::new(App {
        cfg: cfg.clone(),
        store,
        filter: filter.clone(),
        log: log.clone(),
        client: client.clone(),
        sessions: Sessions::default(),
        list_status: Mutex::new(vec![]),
        jwks: Mutex::new((0, String::new())),
    });
    app.reload_lists().await;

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
        filter,
        upstream: upstream::Upstream::new(client.clone(), cfg.upstream.clone()),
    });

    let tls = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(c), Some(k)) => Some(net::tls_acceptor(c, k, &["h2", "http/1.1"])?),
        (None, None) => {
            eprintln!("WARNUNG: kein TLS konfiguriert, DoH nur über Klartext-HTTP");
            None
        }
        _ => return Err("tls_cert und tls_key nur zusammen".into()),
    };
    let doh = tokio::net::TcpListener::bind(&cfg.listen).await.map_err(|e| format!("{}: {e}", cfg.listen))?;
    eprintln!("DoH lauscht auf {} ({})", cfg.listen, if tls.is_some() { "https" } else { "http" });
    let mut tasks = vec![tokio::spawn(net::serve(doh, tls, resolver.clone()))];

    if !cfg.dot_listen.is_empty() {
        let (Some(c), Some(k)) = (&cfg.tls_cert, &cfg.tls_key) else {
            return Err("dot_listen braucht tls_cert und tls_key".into());
        };
        if cfg.dot_domain.is_empty() {
            return Err("dot_listen braucht dot_domain".into());
        }
        let acc = net::tls_acceptor(c, k, &["dot"])?;
        let l = tokio::net::TcpListener::bind(&cfg.dot_listen).await.map_err(|e| format!("{}: {e}", cfg.dot_listen))?;
        eprintln!("DoT lauscht auf {} (Geräte: <name>.{})", cfg.dot_listen, cfg.dot_domain);
        tasks.push(tokio::spawn(net::serve_dot(l, acc, resolver.clone(), cfg.dot_domain.clone())));
    }

    if !cfg.admin_listen.is_empty() {
        let l = tokio::net::TcpListener::bind(&cfg.admin_listen).await.map_err(|e| format!("{}: {e}", cfg.admin_listen))?;
        eprintln!("Admin lokal auf http://{}", cfg.admin_listen);
        tasks.push(tokio::spawn(admin::serve(l, app.clone(), Mode::Local)));
    }
    if !cfg.access_listen.is_empty() {
        if cfg.access_team.is_empty() || cfg.access_aud.is_empty() {
            return Err("access_listen braucht access_team und access_aud".into());
        }
        let l = tokio::net::TcpListener::bind(&cfg.access_listen).await.map_err(|e| format!("{}: {e}", cfg.access_listen))?;
        eprintln!("Admin (Cloudflare Access) auf {}", cfg.access_listen);
        tasks.push(tokio::spawn(admin::serve(l, app.clone(), Mode::Access)));
    }

    let _ = tokio::signal::ctrl_c().await;
    let _ = log.flush();
    for t in tasks {
        t.abort();
    }
    Ok(())
}
