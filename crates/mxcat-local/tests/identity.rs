// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use common::{Lab, TempDir, TestCa, Validity, write_file};
use mxcat_local::{
    CertUsage, Identity, IdentityError, LocalError, PEER_NAME_FILE, parse_peer_names,
    verify_peer_certificate,
};
use rcgen::ExtendedKeyUsagePurpose;

#[test]
fn valid_fixture_loads_with_san_usage_validity_and_fingerprint() {
    let lab = Lab::new();
    let listener = Identity::load(&lab.listener_dir).expect("listener identity");
    assert_eq!(
        listener.peer_names(),
        std::slice::from_ref(&lab.connector_san)
    );
    assert_eq!(listener.expected_server_name().unwrap(), lab.connector_san);
    let info = listener.leaf_info();
    assert_eq!(info.dns_sans, vec![lab.listener_san.clone()]);
    assert!(info.server_auth && !info.client_auth);
    assert!(info.currently_valid);
    assert!(!info.is_ca);
    listener.validate_for_usage(CertUsage::Server).unwrap();
    assert!(matches!(
        listener.validate_for_usage(CertUsage::Client),
        Err(LocalError::Identity(IdentityError::WrongExtendedKeyUsage(
            _
        )))
    ));

    let connector = Identity::load(&lab.connector_dir).expect("connector identity");
    assert_eq!(connector.expected_server_name().unwrap(), lab.listener_san);
    connector.validate_for_usage(CertUsage::Client).unwrap();
    assert_eq!(connector.fingerprint(), lab.connector_fingerprint);
    assert_ne!(listener.fingerprint(), connector.fingerprint());
    assert_eq!(listener.fingerprint().to_hex().len(), 64);
}

#[test]
fn rejects_group_or_world_directory_and_key_permissions() {
    let lab = Lab::new();
    fs::set_permissions(&lab.listener_dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        Identity::load(&lab.listener_dir),
        Err(IdentityError::UnsafePermissions { .. })
    ));
    fs::set_permissions(&lab.listener_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(
        lab.listener_dir.join("key.pem"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    assert!(matches!(
        Identity::load(&lab.listener_dir),
        Err(IdentityError::UnsafePermissions {
            file: "key.pem",
            ..
        })
    ));
    fs::set_permissions(
        lab.listener_dir.join("key.pem"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::set_permissions(
        lab.listener_dir.join("cert.pem"),
        fs::Permissions::from_mode(0o620),
    )
    .unwrap();
    assert!(matches!(
        Identity::load(&lab.listener_dir),
        Err(IdentityError::UnsafePermissions {
            file: "cert.pem",
            ..
        })
    ));
}

#[test]
fn rejects_symlink_directory_and_entries() {
    let lab = Lab::new();
    let temp = TempDir::new("symlink");
    let linked_dir = temp.path().join("linked");
    symlink(&lab.listener_dir, &linked_dir).unwrap();
    assert_eq!(
        Identity::load(&linked_dir).unwrap_err(),
        IdentityError::Symlink("identity directory")
    );

    let real_dir = temp.path().join("real");
    let ca = TestCa::new();
    ca.write_identity(
        &real_dir,
        "listener.mxcat.test",
        &[ExtendedKeyUsagePurpose::ServerAuth],
        &["connector.mxcat.test"],
        Validity::Valid,
    );
    let real_key = real_dir.join("key.pem");
    let moved_key = temp.path().join("real-key.pem");
    fs::rename(&real_key, &moved_key).unwrap();
    symlink(&moved_key, &real_key).unwrap();
    assert_eq!(
        Identity::load(&real_dir).unwrap_err(),
        IdentityError::Symlink("key.pem")
    );

    let real_cert = real_dir.join("cert.pem");
    let moved_cert = temp.path().join("real-cert.pem");
    fs::remove_file(&real_key).unwrap();
    fs::rename(&real_cert, &moved_cert).unwrap();
    symlink(&moved_cert, &real_cert).unwrap();
    fs::copy(&moved_key, &real_key).unwrap();
    fs::set_permissions(&real_key, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        Identity::load(&real_dir).unwrap_err(),
        IdentityError::Symlink("cert.pem")
    );
}

fn relative_path_from_cwd(target: &std::path::Path) -> std::path::PathBuf {
    let cwd = std::env::current_dir().unwrap();
    let cwd_components = cwd.components().collect::<Vec<_>>();
    let target_components = target.components().collect::<Vec<_>>();
    let common = cwd_components
        .iter()
        .zip(&target_components)
        .take_while(|(left, right)| left == right)
        .count();
    let mut relative = std::path::PathBuf::new();
    for _ in common..cwd_components.len() {
        relative.push("..");
    }
    for component in &target_components[common..] {
        relative.push(component.as_os_str());
    }
    relative
}

#[test]
fn rejects_symlink_root_through_trailing_slash_or_dot_for_absolute_and_relative_paths() {
    let lab = Lab::new();
    let temp = TempDir::new("symlink-forms");
    let linked = temp.path().join("link");
    symlink(&lab.listener_dir, &linked).unwrap();

    let absolute = linked.clone();
    let relative = relative_path_from_cwd(&absolute);
    for base in [absolute, relative] {
        assert_eq!(
            Identity::load(&base).unwrap_err(),
            IdentityError::Symlink("identity directory")
        );
        let mut with_dot = base.clone().into_os_string();
        with_dot.push("/.");
        assert_eq!(
            Identity::load(std::path::PathBuf::from(with_dot)).unwrap_err(),
            IdentityError::Symlink("identity directory")
        );
        let mut with_slash = base.into_os_string();
        with_slash.push("/");
        assert_eq!(
            Identity::load(std::path::PathBuf::from(with_slash)).unwrap_err(),
            IdentityError::Symlink("identity directory")
        );
    }

    let absolute = lab.listener_dir.clone();
    let relative = relative_path_from_cwd(&absolute);
    for base in [absolute, relative] {
        Identity::load(&base).expect("plain identity directory loads");
        let mut with_dot = base.clone().into_os_string();
        with_dot.push("/.");
        Identity::load(std::path::PathBuf::from(with_dot))
            .expect("plain identity directory with dot loads");
        let mut with_slash = base.into_os_string();
        with_slash.push("/");
        Identity::load(std::path::PathBuf::from(with_slash))
            .expect("plain identity directory with trailing slash loads");
    }
}

#[test]
fn rejects_missing_files_and_non_directory() {
    let lab = Lab::new();
    let temp = TempDir::new("missing");
    fs::remove_file(lab.listener_dir.join(PEER_NAME_FILE)).unwrap();
    assert_eq!(
        Identity::load(&lab.listener_dir).unwrap_err(),
        IdentityError::Missing(PEER_NAME_FILE)
    );
    assert_eq!(
        Identity::load(temp.path().join("absent")).unwrap_err(),
        IdentityError::Missing("identity directory")
    );
    let file = temp.path().join("file");
    write_file(&file, b"x");
    assert_eq!(
        Identity::load(&file).unwrap_err(),
        IdentityError::NotDirectory
    );
}

#[test]
fn rejects_expired_not_yet_valid_wrong_eku_and_bad_san() {
    let ca = TestCa::new();
    let temp = TempDir::new("certs");
    let expired = temp.path().join("expired");
    ca.write_identity(
        &expired,
        "connector.mxcat.test",
        &[ExtendedKeyUsagePurpose::ClientAuth],
        &["listener.mxcat.test"],
        Validity::Expired,
    );
    assert_eq!(
        Identity::load(&expired).unwrap_err(),
        IdentityError::Expired
    );

    let not_yet = temp.path().join("notyet");
    ca.write_identity(
        &not_yet,
        "connector.mxcat.test",
        &[ExtendedKeyUsagePurpose::ClientAuth],
        &["listener.mxcat.test"],
        Validity::NotYetValid,
    );
    assert_eq!(
        Identity::load(&not_yet).unwrap_err(),
        IdentityError::Expired
    );

    let wrong_eku = temp.path().join("wrongeku");
    ca.write_identity(
        &wrong_eku,
        "connector.mxcat.test",
        &[ExtendedKeyUsagePurpose::ServerAuth],
        &["listener.mxcat.test"],
        Validity::Valid,
    );
    let identity = Identity::load(&wrong_eku).unwrap();
    assert!(matches!(
        identity.validate_for_usage(CertUsage::Client),
        Err(LocalError::Identity(IdentityError::WrongExtendedKeyUsage(
            _
        )))
    ));

    let lab = Lab::new();
    let connector = Identity::load(&lab.connector_dir).unwrap();
    let der = connector.leaf_certificate();
    // Wrong peer-name configuration cannot match the certificate SAN.
    assert!(matches!(
        verify_peer_certificate(der, CertUsage::Client, &["other.mxcat.test".to_owned()]),
        Err(LocalError::Identity(IdentityError::SanMismatch))
    ));
    let expected = vec![lab.connector_san.clone()];
    let peer = verify_peer_certificate(der, CertUsage::Client, &expected).unwrap();
    assert_eq!(peer.name, lab.connector_san);
    assert_eq!(peer.fingerprint, lab.connector_fingerprint);
    assert!(matches!(
        verify_peer_certificate(der, CertUsage::Server, &expected),
        Err(LocalError::Identity(IdentityError::WrongExtendedKeyUsage(
            _
        )))
    ));
}

#[test]
fn peer_name_file_supports_lists_and_rejects_bad_lines() {
    let names = parse_peer_names(b"Connector.Mxcat.Test\nsecond.mxcat.test\n").unwrap();
    assert_eq!(
        names,
        vec![
            "connector.mxcat.test".to_owned(),
            "second.mxcat.test".to_owned()
        ]
    );
    assert!(parse_peer_names(b"").is_err());
    assert!(parse_peer_names(b"a.mxcat.test\n\n").is_err());
    assert!(parse_peer_names(b"*.mxcat.test\n").is_err());
    assert!(parse_peer_names(b"connector.mxcat.test..\n").is_err());
    assert_eq!(
        parse_peer_names(b"connector.mxcat.test.\n").unwrap(),
        vec!["connector.mxcat.test".to_owned()]
    );
    assert!(parse_peer_names(b"ip 127.0.0.1\n").is_err());
    assert!(parse_peer_names(b"a.mxcat.test\na.mxcat.test\n").is_err());
    let max_names = (0..32)
        .map(|i| format!("peer{i}.mxcat.test"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        parse_peer_names(max_names.as_bytes())
            .expect("32 names")
            .len(),
        32
    );
    let too_many = (0..33)
        .map(|i| format!("peer{i}.mxcat.test"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(parse_peer_names(too_many.as_bytes()).is_err());
}

#[test]
fn leaf_san_rejects_multiple_trailing_dots_and_accepts_single_root_dot() {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    let ca = TestCa::new();
    let temp = TempDir::new("san-dots");
    let allowed = vec!["connector.mxcat.test".to_owned()];

    let bad_dir = temp.path().join("multiple-dots");
    ca.write_identity(
        &bad_dir,
        "connector.mxcat.test..",
        &[ExtendedKeyUsagePurpose::ClientAuth],
        &["listener.mxcat.test"],
        Validity::Valid,
    );
    let bad_der = CertificateDer::from_pem_file(bad_dir.join("cert.pem")).unwrap();
    assert!(matches!(
        verify_peer_certificate(&bad_der, CertUsage::Client, &allowed),
        Err(LocalError::Identity(IdentityError::InvalidCertificate(
            "cert.pem"
        )))
    ));
    assert_eq!(
        Identity::load(&bad_dir).unwrap_err(),
        IdentityError::InvalidCertificate("cert.pem")
    );

    let good_dir = temp.path().join("single-dot");
    ca.write_identity(
        &good_dir,
        "connector.mxcat.test.",
        &[ExtendedKeyUsagePurpose::ClientAuth],
        &["listener.mxcat.test"],
        Validity::Valid,
    );
    let good_der = CertificateDer::from_pem_file(good_dir.join("cert.pem")).unwrap();
    let peer = verify_peer_certificate(&good_der, CertUsage::Client, &allowed).unwrap();
    assert_eq!(peer.name, "connector.mxcat.test");
    Identity::load(&good_dir).unwrap();
}

#[test]
fn no_private_key_material_in_debug_or_error_text() {
    let lab = Lab::new();
    let identity = Identity::load(&lab.listener_dir).unwrap();
    let debug = format!("{identity:?}");
    assert!(!debug.contains("PRIVATE KEY"));
    assert!(!debug.to_ascii_lowercase().contains("secretkey([redacted])"));
    assert!(debug.contains("[redacted]"));

    let temp = TempDir::new("badkey");
    let dir = temp.path().join("bad");
    lab.ca.write_identity(
        &dir,
        "listener.mxcat.test",
        &[ExtendedKeyUsagePurpose::ServerAuth],
        &["connector.mxcat.test"],
        Validity::Valid,
    );
    let marker = "SECRET_KEY_MARKER_ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    write_file(
        &dir.join("key.pem"),
        format!("-----BEGIN PRIVATE KEY-----\n{marker}\n-----END PRIVATE KEY-----\n").as_bytes(),
    );
    fs::set_permissions(dir.join("key.pem"), fs::Permissions::from_mode(0o600)).unwrap();
    let err = match Identity::load(&dir) {
        Ok(_) => panic!("invalid key must fail"),
        Err(err) => err,
    };
    let text = format!("{err} {err:?}");
    assert!(!text.contains(marker));
    assert!(!text.contains("PRIVATE KEY"));
}
