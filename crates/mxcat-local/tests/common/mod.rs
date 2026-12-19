// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Disposable test certificate fixtures created only in temporary directories.

#![allow(dead_code)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, date_time_ymd,
};

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).expect("random");
        let path = std::env::temp_dir().join(format!(
            "mxcat-local-{tag}-{}-{}",
            std::process::id(),
            hex::encode(bytes)
        ));
        fs::create_dir(&path).expect("create temp dir");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub struct TestCa {
    pub cert_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl TestCa {
    pub fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "mxcat disposable test CA");
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2090, 1, 1);
        let key = KeyPair::generate().expect("ca key");
        let cert = params.self_signed(&key).expect("ca cert");
        let cert_pem = cert.pem();
        let issuer = Issuer::new(params, key);
        Self { cert_pem, issuer }
    }

    pub fn write_identity(
        &self,
        dir: &Path,
        san: &str,
        usages: &[ExtendedKeyUsagePurpose],
        peer_names: &[&str],
        validity: Validity,
    ) -> PathBuf {
        let mut params = CertificateParams::new(vec![san.to_owned()]).expect("leaf params");
        params.distinguished_name.push(DnType::CommonName, san);
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = usages.to_vec();
        params.use_authority_key_identifier_extension = true;
        let (not_before, not_after) = match validity {
            Validity::Valid => (date_time_ymd(2020, 1, 1), date_time_ymd(2090, 1, 1)),
            Validity::Expired => (date_time_ymd(2000, 1, 1), date_time_ymd(2001, 1, 1)),
            Validity::NotYetValid => (date_time_ymd(2090, 1, 1), date_time_ymd(2091, 1, 1)),
        };
        params.not_before = not_before;
        params.not_after = not_after;
        let key = KeyPair::generate().expect("leaf key");
        let cert = params.signed_by(&key, &self.issuer).expect("leaf cert");
        let key_pem = key.serialize_pem();
        fs::create_dir_all(dir).expect("create identity dir");
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod identity dir");
        write_file(&dir.join("ca.pem"), self.cert_pem.as_bytes());
        write_file(&dir.join("cert.pem"), cert.pem().as_bytes());
        write_file(&dir.join("key.pem"), key_pem.as_bytes());
        let mut peer_text = String::new();
        for name in peer_names {
            peer_text.push_str(name);
            peer_text.push('\n');
        }
        write_file(&dir.join("peer-name"), peer_text.as_bytes());
        dir.to_path_buf()
    }
}

#[derive(Clone, Copy)]
pub enum Validity {
    Valid,
    Expired,
    NotYetValid,
}

pub fn write_file(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .expect("open fixture file");
    file.write_all(bytes).expect("write fixture file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod fixture file");
}

pub struct Lab {
    pub _temp: TempDir,
    pub root: PathBuf,
    pub listener_dir: PathBuf,
    pub connector_dir: PathBuf,
    pub listener_san: String,
    pub connector_san: String,
    pub ca: TestCa,
    pub connector_fingerprint: mxcat_local::Fingerprint,
}

impl Lab {
    pub fn new() -> Self {
        let ca = TestCa::new();
        let temp = TempDir::new("lab");
        let root = temp.path().to_path_buf();
        let listener_san = "listener.mxcat.test".to_owned();
        let connector_san = "connector.mxcat.test".to_owned();
        let listener_dir = root.join("listener");
        let connector_dir = root.join("connector");
        ca.write_identity(
            &listener_dir,
            &listener_san,
            &[ExtendedKeyUsagePurpose::ServerAuth],
            &[&connector_san],
            Validity::Valid,
        );
        ca.write_identity(
            &connector_dir,
            &connector_san,
            &[ExtendedKeyUsagePurpose::ClientAuth],
            &[&listener_san],
            Validity::Valid,
        );
        let connector_fingerprint = mxcat_local::Identity::load(&connector_dir)
            .expect("connector identity")
            .fingerprint();
        Self {
            _temp: temp,
            root,
            listener_dir,
            connector_dir,
            listener_san,
            connector_san,
            ca,
            connector_fingerprint,
        }
    }
}
