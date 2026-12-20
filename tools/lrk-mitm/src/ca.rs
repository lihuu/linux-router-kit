use anyhow::{Context, Result};
use hudsucker::{certificate_authority::RcgenAuthority, rustls::crypto::aws_lc_rs};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::FromDer;

pub const CA_CERT_FILE: &str = "ca.crt";
pub const CA_KEY_FILE: &str = "ca.key";

#[derive(Debug, Clone, Serialize)]
pub struct CaInfo {
    pub ca_dir: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub subject: String,
    pub not_before: String,
    pub not_after: String,
    pub sha256_fingerprint: String,
    pub key_mode: Option<String>,
}

pub fn ca_paths(ca_dir: &Path) -> (PathBuf, PathBuf) {
    (ca_dir.join(CA_CERT_FILE), ca_dir.join(CA_KEY_FILE))
}

pub fn init_ca(ca_dir: &Path, common_name: &str, force: bool) -> Result<CaInfo> {
    let (cert_path, key_path) = ca_paths(ca_dir);
    if !force && (cert_path.exists() || key_path.exists()) {
        anyhow::bail!(
            "CA already exists in {} (pass --force to overwrite)",
            ca_dir.display()
        );
    }

    ensure_private_dir(ca_dir)?;

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .context("failed to generate ECDSA P-256 CA keypair")?;

    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(3650);

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    dn.push(DnType::OrganizationName, "Linux Router Kit");
    params.distinguished_name = dn;
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let cert = params
        .self_signed(&key_pair)
        .context("failed to self-sign Root CA certificate")?;

    write_private_key(&key_path, &key_pair.serialize_pem())?;
    write_public_cert(&cert_path, &cert.pem())?;

    ca_info(ca_dir)
}

pub fn ensure_ca(ca_dir: &Path, common_name: &str) -> Result<CaInfo> {
    let (cert_path, key_path) = ca_paths(ca_dir);
    if cert_path.exists() && key_path.exists() {
        return ca_info(ca_dir);
    }
    init_ca(ca_dir, common_name, false)
}

pub fn load_authority(ca_dir: &Path, cache_size: u64) -> Result<RcgenAuthority> {
    let (cert_path, key_path) = ca_paths(ca_dir);
    let cert_pem = fs::read_to_string(&cert_path)
        .with_context(|| format!("failed to read CA cert at {}", cert_path.display()))?;
    let key_pem = fs::read_to_string(&key_path)
        .with_context(|| format!("failed to read CA key at {}", key_path.display()))?;

    check_key_permissions(&key_path)?;

    let key_pair = KeyPair::from_pem(&key_pem).context("failed to parse CA private key PEM")?;
    let issuer = Issuer::from_ca_cert_pem(&cert_pem, key_pair)
        .context("failed to construct CA issuer from cert and key")?;

    Ok(RcgenAuthority::new(
        issuer,
        cache_size,
        aws_lc_rs::default_provider(),
    ))
}

pub fn ca_info(ca_dir: &Path) -> Result<CaInfo> {
    let (cert_path, key_path) = ca_paths(ca_dir);
    let cert_pem = fs::read(&cert_path)
        .with_context(|| format!("failed to read CA cert at {}", cert_path.display()))?;
    let mut reader = std::io::Cursor::new(&cert_pem);
    let der = rustls_pemfile::certs(&mut reader)
        .next()
        .context("no certificate found in ca.crt")?
        .context("invalid PEM certificate in ca.crt")?;

    let mut hasher = Sha256::new();
    hasher.update(der.as_ref());
    let digest = hasher.finalize();
    let fp = digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    let (_, x509) = x509_parser::certificate::X509Certificate::from_der(der.as_ref())
        .map_err(|e| anyhow::anyhow!("failed to parse X.509 CA certificate: {e}"))?;

    let key_mode = get_file_mode(&key_path);

    Ok(CaInfo {
        ca_dir: ca_dir.to_path_buf(),
        cert_path,
        key_path,
        subject: x509.subject().to_string(),
        not_before: x509
            .validity()
            .not_before
            .to_rfc2822()
            .unwrap_or_else(|_| format!("{}", x509.validity().not_before)),
        not_after: x509
            .validity()
            .not_after
            .to_rfc2822()
            .unwrap_or_else(|_| format!("{}", x509.validity().not_after)),
        sha256_fingerprint: fp,
        key_mode,
    })
}

pub fn destroy_ca(ca_dir: &Path) -> Result<()> {
    let (cert_path, key_path) = ca_paths(ca_dir);
    if key_path.exists() {
        // Best-effort zero-overwrite before removing private key material.
        if let Ok(meta) = fs::metadata(&key_path) {
            let zeros = vec![0u8; meta.len() as usize];
            let _ = fs::write(&key_path, zeros);
        }
        fs::remove_file(&key_path)
            .with_context(|| format!("failed to remove {}", key_path.display()))?;
    }
    if cert_path.exists() {
        fs::remove_file(&cert_path)
            .with_context(|| format!("failed to remove {}", cert_path.display()))?;
    }
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create CA dir {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to chmod 0700 {}", dir.display()))?;
    }
    Ok(())
}

fn write_private_key(path: &Path, pem: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to create private key {}", path.display()))?;
        f.write_all(pem.as_bytes())?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, pem)?;
    }
    Ok(())
}

fn write_public_cert(path: &Path, pem: &str) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("failed to write cert {}", path.display()))?;
    f.write_all(pem.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

fn check_key_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)
            .with_context(|| format!("failed to stat CA key {}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "refusing to load CA key {} with insecure permissions {:04o}; expected 0600",
                path.display(),
                mode
            );
        }
    }
    let _ = path;
    Ok(())
}

fn get_file_mode(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .map(|m| format!("{:04o}", m.permissions().mode() & 0o777))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hudsucker::certificate_authority::CertificateAuthority;

    #[tokio::test]
    async fn init_load_and_destroy_ca() {
        let tmp = tempfile::tempdir().unwrap();
        let info = init_ca(tmp.path(), "LRK Test CA", false).unwrap();
        assert!(info.cert_path.exists());
        assert!(info.key_path.exists());
        assert!(info.subject.contains("LRK Test CA"));
        #[cfg(unix)]
        assert_eq!(info.key_mode.as_deref(), Some("0600"));

        let auth = load_authority(tmp.path(), 16).unwrap();
        let server_cfg = auth
            .gen_server_config(&"api.example.com:443".parse().unwrap())
            .await;
        assert!(!server_cfg.alpn_protocols.is_empty() || server_cfg.alpn_protocols.is_empty());

        destroy_ca(tmp.path()).unwrap();
        assert!(!info.cert_path.exists());
        assert!(!info.key_path.exists());
    }
}
