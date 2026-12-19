use arc_swap::ArcSwap;
use ostrich::{config::Config, lists, net, resolver::Resolver, upstream};
use std::sync::Arc;
use std::time::Duration;

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("fehler: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let path = std::env::args().nth(1).unwrap_or_else(|| "/data/ostrich.toml".into());
    let cfg = Config::load(&path)?;
    let client = upstream::https_client();

    let filter = Arc::new(ArcSwap::from_pointee(lists::build_filter(&cfg, &client).await));
    let resolver = Arc::new(Resolver {
        filter: filter.clone(),
        upstream: upstream::Upstream::new(client.clone(), cfg.upstream.clone()),
    });

    // Listen-Updates: neuen Filter bauen, dann atomar tauschen.
    if cfg.list_update_hours > 0 && !cfg.lists.is_empty() {
        let (cfg2, client2, filter2) = (cfg.clone(), client.clone(), filter.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(cfg2.list_update_hours * 3600)).await;
                filter2.store(Arc::new(lists::build_filter(&cfg2, &client2).await));
            }
        });
    }

    let tls = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(c), Some(k)) => Some(net::tls_acceptor(c, k)?),
        (None, None) => {
            eprintln!("WARNUNG: kein TLS konfiguriert, nur Klartext-HTTP");
            None
        }
        _ => return Err("tls_cert und tls_key nur zusammen".into()),
    };
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await.map_err(|e| format!("{}: {e}", cfg.listen))?;
    eprintln!("ostrich lauscht auf {} ({})", cfg.listen, if tls.is_some() { "https" } else { "http" });
    tokio::select! {
        _ = net::serve(listener, tls, resolver) => {},
        _ = tokio::signal::ctrl_c() => {},
    }
    Ok(())
}
