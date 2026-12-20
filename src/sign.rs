//! Signiert Apple-Konfigurationsprofile (CMS/PKCS#7 SignedData, Inhalt eingebettet) mit dem TLS-Zertifikat.
//! iOS und macOS zeigen so „Verifiziert“ mit dem Domainnamen statt „Nicht signiert“. Die Signatur wird bei
//! jedem Abruf neu erzeugt, ein Zertifikatswechsel braucht daher nichts Besonderes. Schlägt sie fehl
//! (kein Zertifikat, unbekannter Schlüsseltyp), liefert der Aufrufer das Profil unsigniert aus.
use crate::config::Config;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, RSA_PKCS1_SHA256,
    RsaKeyPair,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::path::Path;

// Kennungen (OIDs) als Inhaltsbytes des DER-Werts.
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = body.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let b = n.to_be_bytes();
        let skip = b.iter().take_while(|x| **x == 0).count();
        v.push(0x80 | (b.len() - skip) as u8);
        v.extend_from_slice(&b[skip..]);
    }
    v.extend_from_slice(body);
    v
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &cat(parts))
}

fn oid(o: &[u8]) -> Vec<u8> {
    tlv(0x06, o)
}

/// AlgorithmIdentifier mit oder ohne NULL-Parameter.
fn alg(o: &[u8], null: bool) -> Vec<u8> {
    if null {
        seq(&[&oid(o), &[0x05, 0x00]])
    } else {
        seq(&[&oid(o)])
    }
}

enum Key {
    P256(EcdsaKeyPair),
    P384(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

impl Key {
    fn parse(pem: &Path) -> Result<Self, String> {
        let der = PrivateKeyDer::from_pem_file(pem).map_err(|_| "Schlüsseldatei nicht lesbar")?;
        let rng = SystemRandom::new();
        let bytes = der.secret_der();
        if let Ok(k) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, bytes, &rng) {
            return Ok(Self::P256(k));
        }
        if let Ok(k) = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, bytes, &rng) {
            return Ok(Self::P384(k));
        }
        if let Ok(k) = RsaKeyPair::from_pkcs8(bytes).or_else(|_| RsaKeyPair::from_der(bytes)) {
            return Ok(Self::Rsa(k));
        }
        Err("Schlüsseltyp wird nicht unterstützt (erwartet: ECDSA P-256/P-384 oder RSA)".into())
    }

    /// (Hash-OID, Signatur-OID, mit NULL-Parameter, Hashverfahren)
    fn algs(
        &self,
    ) -> (
        &'static [u8],
        &'static [u8],
        bool,
        &'static ring::digest::Algorithm,
    ) {
        match self {
            Self::P256(_) => (OID_SHA256, OID_ECDSA_SHA256, false, &ring::digest::SHA256),
            Self::P384(_) => (OID_SHA384, OID_ECDSA_SHA384, false, &ring::digest::SHA384),
            Self::Rsa(_) => (OID_SHA256, OID_RSA_SHA256, true, &ring::digest::SHA256),
        }
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        let rng = SystemRandom::new();
        match self {
            Self::P256(k) | Self::P384(k) => k
                .sign(&rng, msg)
                .map(|s| s.as_ref().to_vec())
                .map_err(|e| e.to_string()),
            Self::Rsa(k) => {
                let mut sig = vec![0u8; k.public().modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, msg, &mut sig)
                    .map_err(|e| e.to_string())?;
                Ok(sig)
            }
        }
    }
}

/// Zertifikat und Schlüssel, die der Server selbst für TLS nutzt (ACME oder eigene Dateien).
fn tls_files(cfg: &Config) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    if !cfg.acme_domain.is_empty() {
        let p = crate::acme::paths(cfg);
        return Some((p.cert, p.key));
    }
    Some((cfg.tls_cert.clone()?, cfg.tls_key.clone()?))
}

/// Signiert ein Profil mit dem TLS-Zertifikat. Ohne Zertifikat oder bei einem Fehler kommt das Profil
/// unverändert zurück: ein unsigniertes Profil ist besser als gar keins.
pub fn sign_or_plain(cfg: &Config, xml: String) -> Vec<u8> {
    let Some((cert, key)) = tls_files(cfg) else {
        return xml.into_bytes();
    };
    match sign_profile(xml.as_bytes(), &cert, &key) {
        Ok(der) => der,
        Err(e) => {
            eprintln!("profil: Signatur fehlgeschlagen, liefere unsigniert aus ({e})");
            xml.into_bytes()
        }
    }
}

/// Signiert `content` und gibt ein DER-kodiertes CMS-SignedData zurück. `chain_pem` ist die Kette
/// (Blatt zuerst), `key_pem` der zugehörige private Schlüssel.
pub fn sign_profile(content: &[u8], chain_pem: &Path, key_pem: &Path) -> Result<Vec<u8>, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(chain_pem)
        .map_err(|_| "Zertifikatsdatei nicht lesbar")?
        .collect::<Result<_, _>>()
        .map_err(|_| "Zertifikatsdatei nicht lesbar")?;
    let leaf = chain.first().ok_or("Zertifikatskette leer")?;
    let (_, x509) =
        x509_parser::parse_x509_certificate(leaf).map_err(|_| "Zertifikat nicht lesbar")?;
    let key = Key::parse(key_pem)?;
    let (hash_oid, sig_oid, null, digest_alg) = key.algs();

    // SignerIdentifier: Aussteller (roh) und Seriennummer des Blattzertifikats.
    let issuer = x509.issuer().as_raw();
    let serial = tlv(0x02, x509.raw_serial());
    let sid = seq(&[issuer, &serial]);

    // Signierte Attribute, DER-sortiert (SET OF).
    let digest = ring::digest::digest(digest_alg, content);
    let attr = |o: &[u8], val: &[u8]| seq(&[&oid(o), &tlv(0x31, val)]);
    let mut attrs = [
        attr(OID_CONTENT_TYPE, &oid(OID_DATA)),
        attr(OID_MESSAGE_DIGEST, &tlv(0x04, digest.as_ref())),
    ];
    attrs.sort();
    let attrs_body = attrs.concat();
    // Signiert wird die Kodierung als SET (0x31); im SignerInfo steht sie als [0] IMPLICIT (0xA0).
    let sig = key.sign(&tlv(0x31, &attrs_body))?;

    let signer_info = seq(&[
        &[0x02, 0x01, 0x01],
        &sid,
        &alg(hash_oid, true),
        &tlv(0xa0, &attrs_body),
        &alg(sig_oid, null),
        &tlv(0x04, &sig),
    ]);
    let certs: Vec<u8> = chain.iter().flat_map(|c| c.as_ref().to_vec()).collect();
    let signed_data = seq(&[
        &[0x02, 0x01, 0x01],
        &tlv(0x31, &alg(hash_oid, true)),
        &seq(&[&oid(OID_DATA), &tlv(0xa0, &tlv(0x04, content))]),
        &tlv(0xa0, &certs),
        &tlv(0x31, &signer_info),
    ]);
    Ok(seq(&[&oid(OID_SIGNED_DATA), &tlv(0xa0, &signed_data)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn write_pair(dir: &Path, kp: &rcgen::KeyPair) {
        let cert = rcgen::CertificateParams::new(vec!["dns.test".into()])
            .unwrap()
            .self_signed(kp)
            .unwrap();
        std::fs::write(dir.join("c.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("k.pem"), kp.serialize_pem()).unwrap();
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ostrich-sign-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn der_length_forms() {
        assert_eq!(tlv(4, &[1; 3])[..2], [4, 3]);
        assert_eq!(tlv(4, &[0; 200])[..3], [4, 0x81, 200]);
        assert_eq!(tlv(4, &vec![0; 300])[..4], [4, 0x82, 1, 44]);
    }

    #[test]
    fn missing_files_are_errors() {
        let d = tmp("missing");
        assert!(sign_profile(b"x", &d.join("a"), &d.join("b")).is_err());
    }

    /// Prüft mit `openssl`, falls vorhanden: Signatur gültig und Inhalt unverändert.
    #[test]
    fn verifies_with_openssl() {
        if Command::new("openssl").arg("version").output().is_err() {
            return;
        }
        for (name, kp) in [
            ("p256", rcgen::KeyPair::generate().unwrap()),
            (
                "p384",
                rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap(),
            ),
        ] {
            let d = tmp(name);
            write_pair(&d, &kp);
            let content = "<plist>\u{fc}bung</plist>\n".repeat(20);
            let der = sign_profile(content.as_bytes(), &d.join("c.pem"), &d.join("k.pem")).unwrap();
            std::fs::write(d.join("p.mobileconfig"), &der).unwrap();
            let out = Command::new("openssl")
                .args(["smime", "-verify", "-inform", "DER", "-noverify", "-in"])
                .arg(d.join("p.mobileconfig"))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(out.stdout, content.as_bytes(), "{name}");
        }
    }
}
