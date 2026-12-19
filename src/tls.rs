//! TLS-Konfiguration mit Hot-Reload: Zertifikat neu laden, ohne Listener neu zu starten.
use arc_swap::ArcSwap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[allow(deprecated)]
pub fn server_config(
    cert: &Path,
    key: &Path,
    alpn: &[&str],
) -> Result<rustls::ServerConfig, String> {
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(
        std::fs::File::open(cert).map_err(|e| format!("{cert:?}: {e}"))?,
    ))
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| e.to_string())?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(
        std::fs::File::open(key).map_err(|e| format!("{key:?}: {e}"))?,
    ))
    .map_err(|e| e.to_string())?
    .ok_or("kein privater Schlüssel gefunden")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
    Ok(cfg)
}

/// Zwei Konfigurationen (DoH: h2/http1.1, DoT: ALPN "dot"), beide austauschbar.
pub struct TlsSet {
    pub doh: ArcSwap<rustls::ServerConfig>,
    pub dot: ArcSwap<rustls::ServerConfig>,
    cert: PathBuf,
    key: PathBuf,
}

impl TlsSet {
    pub fn load(cert: &Path, key: &Path) -> Result<Self, String> {
        Ok(Self {
            doh: ArcSwap::from_pointee(server_config(cert, key, &["h2", "http/1.1"])?),
            dot: ArcSwap::from_pointee(server_config(cert, key, &["dot"])?),
            cert: cert.into(),
            key: key.into(),
        })
    }

    /// Bei Fehler bleibt die alte Konfiguration aktiv.
    pub fn reload(&self) -> Result<(), String> {
        self.doh.store(Arc::new(server_config(
            &self.cert,
            &self.key,
            &["h2", "http/1.1"],
        )?));
        self.dot
            .store(Arc::new(server_config(&self.cert, &self.key, &["dot"])?));
        Ok(())
    }
}

/// Ablaufdatum (Unix-Sekunden) des ersten Zertifikats einer PEM-Datei.
pub fn cert_not_after(pem_path: &Path) -> Result<u64, String> {
    let data = std::fs::read(pem_path).map_err(|e| format!("{pem_path:?}: {e}"))?;
    let der = rustls_pemfile::certs(&mut &data[..])
        .next()
        .ok_or("kein Zertifikat")?
        .map_err(|e| e.to_string())?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).map_err(|e| e.to_string())?;
    u64::try_from(cert.validity().not_after.timestamp()).map_err(|_| "Datum".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_cert(dir: &Path, name: &str) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![name.into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        std::fs::write(dir.join("c.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("k.pem"), key.serialize_pem()).unwrap();
    }

    #[test]
    fn reload_keeps_old_config_on_error() {
        let dir = std::env::temp_dir().join(format!("ostrich-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        write_cert(&dir, "a.test");
        let set = TlsSet::load(&dir.join("c.pem"), &dir.join("k.pem")).unwrap();
        let before = set.doh.load_full();
        write_cert(&dir, "b.test");
        set.reload().unwrap();
        assert!(!Arc::ptr_eq(&before, &set.doh.load_full()));
        let current = set.doh.load_full();
        std::fs::write(dir.join("c.pem"), "kaputt").unwrap();
        assert!(set.reload().is_err());
        assert!(Arc::ptr_eq(&current, &set.doh.load_full()));
        assert_eq!(set.dot.load().alpn_protocols, vec![b"dot".to_vec()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
