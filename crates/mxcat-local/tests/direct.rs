// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use common::{Lab, TempDir, TestCa, Validity, write_file};
use mxcat_local::{
    DIRECT_RETRY_INITIAL, DIRECT_RETRY_MAX, DirectBackoff, DirectClient, DirectListener,
    DiscoveryOffer, Envelope, EnvelopeKind, ListenerConfig, LocalError, ServiceConfig, Session,
    fresh_session_id, validate_bind_endpoint, validate_peer_endpoint,
};
use mxcat_protocol::{
    Availability, DtlsFingerprint, FingerprintAlgorithm, IceCandidate, IceGeneration, Port,
    SdpText, ServiceMode, ServiceName,
};
use rcgen::ExtendedKeyUsagePurpose;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, sleep, timeout};

fn service(name: &str) -> ServiceName {
    ServiceName::new(name).unwrap()
}

fn config(lab: &Lab, mode: ServiceMode) -> ListenerConfig {
    let mut service_config = ServiceConfig::new(service("foo"), Port::new(18080).unwrap(), mode);
    if mode == ServiceMode::Multi {
        service_config.max_clients = 2;
    }
    ListenerConfig::new(
        &lab.listener_dir,
        "127.0.0.1:0".parse().unwrap(),
        service_config,
    )
}

fn deadline(ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(ms)
}

fn fingerprint() -> DtlsFingerprint {
    let value = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
    DtlsFingerprint::new(FingerprintAlgorithm::Sha256, &value).unwrap()
}

fn candidate() -> IceCandidate {
    IceCandidate::new("candidate:1 1 udp 2122260223 127.0.0.1 12345 typ host").unwrap()
}

fn rtc_offer(session: &Session) -> Envelope {
    let mut envelope = Envelope::new(EnvelopeKind::RtcOffer, session.service().clone()).unwrap();
    envelope.session = Some(session.session_id().clone());
    envelope.attempt = Some(session.attempt_id().clone());
    envelope.dtls_fingerprints = Some(vec![fingerprint()]);
    envelope.sdp = Some(SdpText::new("v=0\r\ns=mxcat\r\n").unwrap());
    envelope
}

fn rtc_answer(session: &Session) -> Envelope {
    let mut envelope = Envelope::new(EnvelopeKind::RtcAnswer, session.service().clone()).unwrap();
    envelope.session = Some(session.session_id().clone());
    envelope.attempt = Some(session.attempt_id().clone());
    envelope.dtls_fingerprints = Some(vec![fingerprint()]);
    envelope.sdp = Some(SdpText::new("v=0\r\ns=mxcat-answer\r\n").unwrap());
    envelope
}

fn ice_message(session: &Session, kind: EnvelopeKind, generation: u64) -> Envelope {
    let mut envelope = Envelope::new(kind, session.service().clone()).unwrap();
    envelope.session = Some(session.session_id().clone());
    envelope.attempt = Some(session.attempt_id().clone());
    envelope.ice_generation = Some(IceGeneration::new(generation));
    if kind == EnvelopeKind::Ice {
        envelope.candidates = Some(vec![candidate()]);
    }
    envelope
}

async fn accept_session(listener: &mut DirectListener) -> Session {
    timeout(Duration::from_secs(3), listener.accept_session())
        .await
        .expect("accept timeout")
        .expect("accept session")
}

#[tokio::test]
async fn direct_discovery_reserve_grant_signaling_after_ready_and_close() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let instance = listener.instance_id().clone();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();

    // Discovery returns one offer without claiming the exclusive slot.
    let offer: DiscoveryOffer = client
        .discover(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    assert_eq!(offer.service, service("foo"));
    assert_eq!(offer.port.get(), 18080);
    assert_eq!(offer.mode, ServiceMode::Exclusive);
    assert_eq!(offer.availability, Availability::Available);
    assert_eq!(offer.instance, instance);
    assert_eq!(listener.status().active_sessions, 0);

    // Reserve/grant keeps the exclusive slot bound to this connection.
    let mut client_session = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut listener_session = accept_session(&mut listener).await;
    assert_eq!(listener.status().active_sessions, 1);
    assert_eq!(client_session.peer().name, lab.listener_san);
    assert_eq!(listener_session.peer().name, lab.connector_san);
    assert_eq!(
        listener_session.peer_fingerprint(),
        lab.connector_fingerprint
    );
    assert_eq!(client_session.peer_fingerprint(), {
        let id = mxcat_local::Identity::load(&lab.listener_dir).unwrap();
        id.fingerprint()
    });
    assert_eq!(client_session.session_id(), listener_session.session_id());
    assert_eq!(client_session.attempt_id(), listener_session.attempt_id());
    assert_eq!(client_session.instance_id(), &instance);
    assert_eq!(client_session.service(), &service("foo"));
    assert_eq!(client_session.port(), Some(Port::new(18080).unwrap()));
    assert_eq!(client_session.mode(), Some(ServiceMode::Exclusive));

    // SDP and ICE flow over the same authenticated signaling stream after grant.
    let offer_msg = rtc_offer(&client_session);
    let offer_id = offer_msg.id.clone();
    client_session.send(&offer_msg).await.unwrap();
    let received = listener_session.recv().await.unwrap();
    assert_eq!(received.kind, EnvelopeKind::RtcOffer);
    assert_eq!(received.id, offer_id);
    let answer_msg = rtc_answer(&listener_session);
    listener_session.send(&answer_msg).await.unwrap();
    let received = client_session.recv().await.unwrap();
    assert_eq!(received.kind, EnvelopeKind::RtcAnswer);

    let ice = ice_message(&client_session, EnvelopeKind::Ice, 1);
    client_session.send(&ice).await.unwrap();
    assert_eq!(
        listener_session.recv().await.unwrap().kind,
        EnvelopeKind::Ice
    );
    let done = ice_message(&client_session, EnvelopeKind::IceDone, 1);
    client_session.send(&done).await.unwrap();
    assert_eq!(
        listener_session.recv().await.unwrap().kind,
        EnvelopeKind::IceDone
    );

    // Close releases the exclusive slot and the listener remains waiting.
    client_session.close().await.unwrap();
    let close = listener_session.recv().await.unwrap();
    assert_eq!(close.kind, EnvelopeKind::Close);
    assert!(listener_session.is_closed());
    assert_eq!(listener.status().active_sessions, 0);

    // A second connector can now acquire the slot.
    let client2 = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let client2_session = client2
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut listener2 = accept_session(&mut listener).await;
    assert_ne!(client2_session.session_id(), listener_session.session_id());
    client2_session.close().await.unwrap();
    let _ = listener2.recv().await.unwrap();
    listener.shutdown().await;
}

#[tokio::test]
async fn exclusive_busy_returns_retry_and_releases_after_close() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let first = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut first_listener = accept_session(&mut listener).await;

    let err = client
        .connect(address, &service("foo"), deadline(500))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        LocalError::Busy {
            retry_after_ms: 5000
        }
    );
    assert_eq!(listener.status().active_sessions, 1);

    first.close().await.unwrap();
    assert_eq!(
        first_listener.recv().await.unwrap().kind,
        EnvelopeKind::Close
    );
    assert_eq!(listener.status().active_sessions, 0);

    let second = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut second_listener = accept_session(&mut listener).await;
    second.close().await.unwrap();
    let _ = second_listener.recv().await.unwrap();
    listener.shutdown().await;
}

#[tokio::test]
async fn multi_capacity_busy_and_fingerprint_revocation() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Multi))
        .await
        .unwrap();
    let address = listener.local_addr();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();

    // Second connector identity uses the same trusted SAN but different key.
    let other_ca = &lab.ca;
    let other_dir: PathBuf = lab.root.join("connector-2");
    other_ca.write_identity(
        &other_dir,
        &lab.connector_san,
        &[ExtendedKeyUsagePurpose::ClientAuth],
        &[&lab.listener_san],
        Validity::Valid,
    );
    let client2 = DirectClient::from_identity_dir(&other_dir).unwrap();
    let fp1 = client.own_fingerprint();
    let fp2 = client2.own_fingerprint();
    assert_ne!(fp1, fp2);

    let _s1 = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut l1 = accept_session(&mut listener).await;
    let mut s2 = client2
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut l2 = accept_session(&mut listener).await;
    assert_eq!(listener.status().active_sessions, 2);

    let err = client
        .connect(address, &service("foo"), deadline(500))
        .await
        .unwrap_err();
    assert!(matches!(err, LocalError::Busy { .. }));

    // Revoke only connector 1's verified fingerprint.
    listener.revoke(fp1);
    let err = l1.recv().await.unwrap_err();
    assert_eq!(err, LocalError::Revoked);
    assert_eq!(listener.status().active_sessions, 1);
    drop(l1);

    // A fresh handshake from the revoked fingerprint is rejected.
    let err = client
        .connect(address, &service("foo"), deadline(400))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        LocalError::Timeout(_) | LocalError::ConnectionClosed
    ));

    // The non-revoked connector continues using the same signaling stream.
    let offer = rtc_offer(&s2);
    s2.send(&offer).await.unwrap();
    assert_eq!(l2.recv().await.unwrap().kind, EnvelopeKind::RtcOffer);
    listener.shutdown().await;
}

#[tokio::test]
async fn cancel_releases_attempt_and_capacity() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let mut session = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut listener_session = accept_session(&mut listener).await;
    assert_eq!(listener.status().active_sessions, 1);

    let mut cancel = Envelope::new(EnvelopeKind::Cancel, session.service().clone()).unwrap();
    cancel.attempt = Some(session.attempt_id().clone());
    session.send(&cancel).await.unwrap();
    let received = listener_session.recv().await.unwrap();
    assert_eq!(received.kind, EnvelopeKind::Cancel);
    assert!(listener_session.is_closed());
    assert_eq!(listener.status().active_sessions, 0);

    let next = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut next_listener = accept_session(&mut listener).await;
    next.close().await.unwrap();
    let _ = next_listener.recv().await.unwrap();
    listener.shutdown().await;
}

#[tokio::test]
async fn wrong_session_binding_breaks_session_without_peer_switch() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let mut session = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut listener_session = accept_session(&mut listener).await;

    let mut wrong = rtc_offer(&session);
    wrong.session = Some(fresh_session_id().unwrap());
    let err = session.send(&wrong).await.unwrap_err();
    assert!(matches!(err, LocalError::UnexpectedEnvelope(_)));
    // The bound session remains intact and still accepts valid envelopes.
    assert_eq!(listener.status().active_sessions, 1);
    let offer = rtc_offer(&session);
    session.send(&offer).await.unwrap();
    assert_eq!(
        listener_session.recv().await.unwrap().kind,
        EnvelopeKind::RtcOffer
    );
    listener.shutdown().await;
}

#[tokio::test]
async fn unknown_service_is_refused_without_offer() {
    let lab = Lab::new();
    let listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let err = client
        .discover(address, &service("bar"), deadline(500))
        .await
        .unwrap_err();
    assert_eq!(err, LocalError::NoSuchService);
    let err = client
        .connect(address, &service("bar"), deadline(500))
        .await
        .unwrap_err();
    assert_eq!(err, LocalError::NoSuchService);
    assert_eq!(listener.status().active_sessions, 0);
    listener.shutdown().await;
}

#[tokio::test]
async fn wrong_ca_wrong_san_wrong_name_and_wrong_role_fail_without_service_info() {
    let lab = Lab::new();
    let listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();

    // Different CA.
    let other_ca = TestCa::new();
    let wrong_ca_dir = lab.root.join("wrong-ca");
    other_ca.write_identity(
        &wrong_ca_dir,
        &lab.connector_san,
        &[ExtendedKeyUsagePurpose::ClientAuth],
        &[&lab.listener_san],
        Validity::Valid,
    );
    let wrong_ca_client = DirectClient::from_identity_dir(&wrong_ca_dir).unwrap();
    assert!(
        wrong_ca_client
            .discover(address, &service("foo"), deadline(500))
            .await
            .is_err()
    );
    assert_eq!(listener.status().active_sessions, 0);

    // Same CA, client SAN not allowed by listener peer-name.
    let wrong_san_dir = lab.root.join("wrong-san");
    lab.ca.write_identity(
        &wrong_san_dir,
        "evil.mxcat.test",
        &[ExtendedKeyUsagePurpose::ClientAuth],
        &[&lab.listener_san],
        Validity::Valid,
    );
    let wrong_san_client = DirectClient::from_identity_dir(&wrong_san_dir).unwrap();
    assert!(
        wrong_san_client
            .discover(address, &service("foo"), deadline(400))
            .await
            .is_err()
    );
    assert_eq!(listener.status().active_sessions, 0);

    // Connector expects a listener name not present in the listener SAN.
    let wrong_name_dir = lab.root.join("wrong-name");
    lab.ca.write_identity(
        &wrong_name_dir,
        &lab.connector_san,
        &[ExtendedKeyUsagePurpose::ClientAuth],
        &["other.mxcat.test"],
        Validity::Valid,
    );
    let wrong_name_client = DirectClient::from_identity_dir(&wrong_name_dir).unwrap();
    let err = wrong_name_client
        .discover(address, &service("foo"), deadline(400))
        .await
        .unwrap_err();
    assert!(matches!(err, LocalError::Tls(_)));
    assert_eq!(listener.status().active_sessions, 0);

    // Wrong role certificates fail configuration immediately.
    let wrong_role_listener = lab.root.join("wrong-role-listener");
    lab.ca.write_identity(
        &wrong_role_listener,
        &lab.listener_san,
        &[ExtendedKeyUsagePurpose::ClientAuth],
        &[&lab.connector_san],
        Validity::Valid,
    );
    let mut bad_config = config(&lab, ServiceMode::Exclusive);
    bad_config.identity_dir = wrong_role_listener;
    assert!(matches!(
        DirectListener::bind(bad_config).await,
        Err(LocalError::Identity(_))
    ));

    let wrong_role_connector = lab.root.join("wrong-role-connector");
    lab.ca.write_identity(
        &wrong_role_connector,
        &lab.connector_san,
        &[ExtendedKeyUsagePurpose::ServerAuth],
        &[&lab.listener_san],
        Validity::Valid,
    );
    assert!(matches!(
        DirectClient::from_identity_dir(&wrong_role_connector),
        Err(LocalError::Identity(_))
    ));
    listener.shutdown().await;
}

#[tokio::test]
async fn endpoint_policy_rejects_wildcard_public_multicast_and_zero_port() {
    let wildcard: SocketAddr = "0.0.0.0:19000".parse().unwrap();
    let broadcast: SocketAddr = "255.255.255.255:19000".parse().unwrap();
    let multicast: SocketAddr = "224.0.0.251:19000".parse().unwrap();
    let public: SocketAddr = "8.8.8.8:19000".parse().unwrap();
    let loopback: SocketAddr = "127.0.0.1:19000".parse().unwrap();
    let private: SocketAddr = "10.77.0.1:19000".parse().unwrap();
    assert!(validate_bind_endpoint(wildcard).is_err());
    assert!(validate_bind_endpoint(broadcast).is_err());
    assert!(validate_bind_endpoint(multicast).is_err());
    assert!(validate_bind_endpoint(public).is_err());
    assert!(validate_bind_endpoint("127.0.0.1:0".parse().unwrap()).is_ok());
    assert!(validate_bind_endpoint(loopback).is_ok());
    assert!(validate_bind_endpoint(private).is_ok());
    assert!(validate_peer_endpoint("127.0.0.1:0".parse().unwrap()).is_err());
    assert!(validate_peer_endpoint(public).is_err());
    assert!(validate_peer_endpoint(loopback).is_ok());
    assert_eq!(
        mxcat_local::interface_ipv4("mxcat-no-such-interface"),
        Err(mxcat_local::InterfaceError::NotFound)
    );

    let lab = Lab::new();
    let mut cfg = config(&lab, ServiceMode::Exclusive);
    cfg.bind = wildcard;
    assert!(matches!(
        DirectListener::bind(cfg).await,
        Err(LocalError::EndpointRejected(_))
    ));
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    assert!(matches!(
        client
            .discover(wildcard, &service("foo"), deadline(200))
            .await,
        Err(LocalError::EndpointRejected(_))
    ));
}

#[tokio::test(start_paused = true)]
async fn tls_handshake_deadline_is_five_seconds() {
    let lab = Lab::new();
    let connector_identity = mxcat_local::Identity::load(&lab.connector_dir).unwrap();
    let (connector, server_name, expected) =
        mxcat_local::tls::build_client_tls(&connector_identity).unwrap();
    let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = raw_listener.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        let (tcp, _) = raw_listener.accept().await.unwrap();
        sleep(Duration::from_secs(60)).await;
        drop(tcp);
    });
    let tcp = TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    let result = mxcat_local::tls::connect_tls(&connector, &server_name, &expected, tcp).await;
    let err = match result {
        Ok(_) => panic!("handshake must time out"),
        Err(err) => err,
    };
    assert_eq!(err, LocalError::Timeout("TLS handshake"));
    assert!(started.elapsed() >= Duration::from_secs(5));
    hold.abort();

    let listener_identity = mxcat_local::Identity::load(&lab.listener_dir).unwrap();
    let acceptor = mxcat_local::tls::build_server_tls(&listener_identity).unwrap();
    let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = raw_listener.local_addr().unwrap();
    let hold_client = tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        sleep(Duration::from_secs(60)).await;
        drop(tcp);
    });
    let (server_tcp, _) = raw_listener.accept().await.unwrap();
    let names = vec![lab.connector_san.clone()];
    let result = mxcat_local::tls::accept_tls(&acceptor, server_tcp, &names).await;
    let err = match result {
        Ok(_) => panic!("accept must time out"),
        Err(err) => err,
    };
    assert_eq!(err, LocalError::Timeout("TLS handshake"));
    hold_client.abort();
}

#[tokio::test]
async fn pending_handshake_cap_rejects_excess_connections() {
    let lab = Lab::new();
    let mut cfg = config(&lab, ServiceMode::Exclusive);
    cfg.max_pending_handshakes = 2;
    let listener = DirectListener::bind(cfg).await.unwrap();
    let address = listener.local_addr();

    let raw1 = TcpStream::connect(address).await.unwrap();
    let raw2 = TcpStream::connect(address).await.unwrap();
    // Wait until both accepted connections are pending handshakes.
    let wait_status = async {
        loop {
            if listener.status().pending_handshakes >= 2 {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(2), wait_status)
        .await
        .expect("pending handshakes");
    let raw3 = TcpStream::connect(address).await.unwrap();
    let wait_reject = async {
        loop {
            if listener.status().pending_handshake_rejections >= 1 {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(2), wait_reject)
        .await
        .expect("rejection");

    drop(raw1);
    drop(raw2);
    drop(raw3);
    let wait_clear = async {
        loop {
            if listener.status().pending_handshakes == 0 {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(2), wait_clear)
        .await
        .expect("permits released");

    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let offer = client
        .discover(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    assert_eq!(offer.service, service("foo"));
    listener.shutdown().await;
}

#[test]
fn direct_backoff_is_bounded_between_100ms_and_1s() {
    let mut backoff = DirectBackoff::new();
    let delays = (0..6).map(|_| backoff.next_delay()).collect::<Vec<_>>();
    assert_eq!(
        delays,
        vec![
            Duration::from_millis(100),
            Duration::from_millis(200),
            Duration::from_millis(400),
            Duration::from_millis(800),
            DIRECT_RETRY_MAX,
            DIRECT_RETRY_MAX,
        ]
    );
    assert_eq!(DIRECT_RETRY_INITIAL, Duration::from_millis(100));
    assert_eq!(DIRECT_RETRY_MAX, Duration::from_secs(1));
    assert!(
        delays
            .iter()
            .all(|d| *d >= DIRECT_RETRY_INITIAL && *d <= DIRECT_RETRY_MAX)
    );
}

#[tokio::test]
async fn connector_started_before_listener_retries_until_granted() {
    let lab = Lab::new();
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);

    let listener_task = tokio::spawn({
        let listener_dir = lab.listener_dir.clone();
        async move {
            sleep(Duration::from_millis(250)).await;
            let mut cfg = ListenerConfig::new(
                listener_dir,
                address,
                ServiceConfig::new(
                    service("foo"),
                    Port::new(18080).unwrap(),
                    ServiceMode::Exclusive,
                ),
            );
            cfg.bind = address;
            DirectListener::bind(cfg).await.unwrap()
        }
    });
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let session = client
        .connect(address, &service("foo"), deadline(3000))
        .await
        .unwrap();
    let mut listener = listener_task.await.unwrap();
    let mut listener_session = accept_session(&mut listener).await;
    session.close().await.unwrap();
    let _ = listener_session.recv().await.unwrap();
    listener.shutdown().await;
}

#[test]
fn invalid_identity_fails_immediately_before_retry_logic() {
    let temp = TempDir::new("invalid-id");
    let dir = temp.path().join("missing-key");
    fs_create_dir_0700(&dir);
    write_file(&dir.join("ca.pem"), b"not a cert");
    write_file(&dir.join("cert.pem"), b"not a cert");
    write_file(&dir.join("key.pem"), b"not a key");
    write_file(&dir.join("peer-name"), b"listener.mxcat.test\n");
    let started = std::time::Instant::now();
    let err = match DirectClient::from_identity_dir(&dir) {
        Ok(_) => panic!("invalid identity must fail"),
        Err(err) => err,
    };
    assert!(matches!(err, LocalError::Identity(_)));
    assert!(started.elapsed() < Duration::from_millis(500));
}

fn fs_create_dir_0700(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn listener_shutdown_cancels_sessions_and_releases_port() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let mut client_session = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut listener_session = accept_session(&mut listener).await;
    listener.shutdown().await;
    let err = timeout(Duration::from_secs(2), listener_session.recv())
        .await
        .expect("shutdown wake")
        .unwrap_err();
    assert_eq!(err, LocalError::Shutdown);
    drop(listener_session);
    // Port is released after shutdown.
    let rebound = TcpListener::bind(address).await.unwrap();
    drop(rebound);
    // Client observes the transport closing after the listener side drops.
    let err = timeout(Duration::from_secs(2), client_session.recv())
        .await
        .expect("client wake")
        .unwrap_err();
    assert!(matches!(
        err,
        LocalError::ConnectionClosed | LocalError::Frame(_)
    ));
}

#[tokio::test]
async fn wrong_alpn_is_rejected_before_any_envelope() {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use std::sync::Arc;

    let lab = Lab::new();
    let listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let ca = CertificateDer::pem_file_iter(lab.connector_dir.join("ca.pem"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let chain = CertificateDer::pem_file_iter(lab.connector_dir.join("cert.pem"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(lab.connector_dir.join("key.pem")).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    let (added, invalid) = roots.add_parsable_certificates(ca);
    assert!(added > 0 && invalid == 0);
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .unwrap();
    tls.alpn_protocols = vec![b"mxcat-signal/2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let tcp = TcpStream::connect(address).await.unwrap();
    let server_name = ServerName::try_from(lab.listener_san.clone()).unwrap();
    let result = connector.connect(server_name, tcp).await;
    assert!(result.is_err());
    assert_eq!(listener.status().active_sessions, 0);
    listener.shutdown().await;
}
