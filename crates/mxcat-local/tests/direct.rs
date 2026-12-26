// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{Lab, TempDir, TestCa, Validity, write_file};
use mxcat_local::{
    DIRECT_RETRY_INITIAL, DIRECT_RETRY_MAX, DirectBackoff, DirectClient, DirectListener,
    DiscoveryOffer, Envelope, EnvelopeKind, ListenerConfig, LocalError, ServiceConfig, Session,
    SignalChannel, fresh_instance_id, fresh_request_id, fresh_session_id, validate_bind_endpoint,
    validate_peer_endpoint,
};
use mxcat_protocol::{
    Availability, DtlsFingerprint, FingerprintAlgorithm, IceCandidate, IceGeneration, Port,
    RefusalReason, RequestId, SdpText, ServiceMode, ServiceName,
};
use rcgen::ExtendedKeyUsagePurpose;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Barrier;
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
async fn wrong_session_binding_preserves_bound_session() {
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
    let link_local_v4: SocketAddr = "169.254.10.20:19000".parse().unwrap();
    assert!(validate_bind_endpoint(link_local_v4).is_ok());
    assert!(validate_peer_endpoint(link_local_v4).is_ok());
    let link_local_v6: SocketAddr = "[fe80::1]:19000".parse().unwrap();
    let scoped_link_local_v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        19000,
        0,
        2,
    ));
    assert!(validate_bind_endpoint(link_local_v6).is_err());
    assert!(validate_bind_endpoint(scoped_link_local_v6).is_err());
    assert!(validate_peer_endpoint(link_local_v6).is_err());
    assert!(validate_peer_endpoint(scoped_link_local_v6).is_err());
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

    let missing = TempDir::new("oversized-listener-config")
        .path()
        .join("missing-identity");
    let oversized_service = ServiceConfig::new(
        service("foo"),
        Port::new(18080).unwrap(),
        ServiceMode::Exclusive,
    );
    let mut cfg = ListenerConfig::new(
        &missing,
        "127.0.0.1:0".parse().unwrap(),
        oversized_service.clone(),
    );
    cfg.max_sessions = usize::MAX;
    assert!(matches!(
        DirectListener::bind(cfg).await,
        Err(LocalError::EndpointRejected(_))
    ));
    let mut cfg = ListenerConfig::new(&missing, "127.0.0.1:0".parse().unwrap(), oversized_service);
    cfg.max_pending_handshakes = usize::MAX;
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

#[tokio::test(start_paused = true)]
async fn client_attempt_timeout_is_bounded_by_caller_deadline() {
    let lab = Lab::new();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = raw_listener.local_addr().unwrap();
    let stall = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = raw_listener.accept().await {
            held.push(tcp);
        }
    });

    let started = Instant::now();
    let discover = client
        .discover_with_peer(address, &service("foo"), deadline(250))
        .await;
    assert!(
        matches!(discover, Err(LocalError::Timeout("startup"))),
        "{discover:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "discover exceeded caller deadline: {:?}",
        started.elapsed()
    );

    let started = Instant::now();
    let connect = client
        .connect(address, &service("foo"), deadline(250))
        .await;
    assert!(
        matches!(connect, Err(LocalError::Timeout("startup"))),
        "{connect:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "connect exceeded caller deadline: {:?}",
        started.elapsed()
    );

    stall.abort();
    let _ = stall.await;
}

#[tokio::test(start_paused = true)]
async fn discover_attempt_timeout_covers_offer_stall() {
    let lab = Lab::new();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let (address, server) = spawn_scripted_tls_server(&lab, |mut channel| {
        Box::pin(async move {
            let discover = channel.recv().await.unwrap();
            assert_eq!(discover.kind, EnvelopeKind::Discover);
            sleep(Duration::from_secs(60)).await;
        })
    })
    .await;

    let started = Instant::now();
    let result = client
        .discover_with_peer(address, &service("foo"), deadline(250))
        .await;
    assert!(
        matches!(result, Err(LocalError::Timeout("startup"))),
        "{result:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "discover offer stall exceeded caller deadline: {:?}",
        started.elapsed()
    );
    server.abort();
    let _ = server.await;
}

#[tokio::test(start_paused = true)]
async fn connect_attempt_timeout_covers_reserve_grant_stall() {
    let lab = Lab::new();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let (address, server) = spawn_scripted_tls_server(&lab, |mut channel| {
        Box::pin(async move {
            let discover = channel.recv().await.unwrap();
            assert_eq!(discover.kind, EnvelopeKind::Discover);
            let offer_instance = fresh_instance_id().unwrap();
            let mut offer = Envelope::new(EnvelopeKind::Offer, service("foo")).unwrap();
            offer.request_id = Some(RequestId::from(discover.id.clone()));
            offer.instance = Some(offer_instance);
            offer.port = Some(Port::new(18080).unwrap());
            offer.mode = Some(ServiceMode::Exclusive);
            offer.availability = Some(Availability::Available);
            channel.send(&offer).await.unwrap();
            let reserve = channel.recv().await.unwrap();
            assert_eq!(reserve.kind, EnvelopeKind::Reserve);
            sleep(Duration::from_secs(60)).await;
        })
    })
    .await;

    let started = Instant::now();
    let result = client
        .connect(address, &service("foo"), deadline(250))
        .await;
    assert!(
        matches!(result, Err(LocalError::Timeout("startup"))),
        "{result:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "reserve/grant stall exceeded caller deadline: {:?}",
        started.elapsed()
    );
    server.abort();
    let _ = server.await;
}

#[tokio::test(start_paused = true)]
async fn client_deadline_bounds_tls_handshake_for_discover_and_connect() {
    let lab = Lab::new();
    let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = raw_listener.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((tcp, _)) = raw_listener.accept().await else {
                break;
            };
            held.push(tcp);
        }
    });
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();

    let started = Instant::now();
    let discover = client.discover(addr, &service("foo"), deadline(300)).await;
    assert!(
        matches!(discover, Err(LocalError::Timeout("startup"))),
        "discover must fail at caller deadline: {discover:?}"
    );
    assert_eq!(started.elapsed(), Duration::from_millis(300));

    let started = Instant::now();
    let connect = client.connect(addr, &service("foo"), deadline(300)).await;
    assert!(
        matches!(connect, Err(LocalError::Timeout("startup"))),
        "connect must fail at caller deadline: {connect:?}"
    );
    assert_eq!(started.elapsed(), Duration::from_millis(300));
    hold.abort();
}

#[tokio::test]
async fn client_deadline_bounds_stalled_discover_exchange() {
    let lab = Lab::new();
    let (addr, server) = spawn_scripted_tls_server(&lab, |mut channel| {
        Box::pin(async move {
            let _ = channel.recv().await;
            sleep(Duration::from_secs(30)).await;
        })
    })
    .await;
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let started = Instant::now();
    let result = client.discover(addr, &service("foo"), deadline(600)).await;
    let elapsed = started.elapsed();
    assert!(
        matches!(result, Err(LocalError::Timeout("startup"))),
        "stalled discover must fail at caller deadline: {result:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "stalled discover exceeded caller deadline: {elapsed:?}"
    );
    server.abort();
}

#[tokio::test]
async fn client_deadline_bounds_stalled_reserve_exchange() {
    let lab = Lab::new();
    let instance = fresh_instance_id().unwrap();
    let (addr, server) = spawn_scripted_tls_server(&lab, move |mut channel| {
        Box::pin(async move {
            let Ok(discover) = channel.recv().await else {
                return;
            };
            let mut offer = Envelope::new(EnvelopeKind::Offer, discover.service.clone()).unwrap();
            offer.request_id = Some(RequestId::from(discover.id.clone()));
            offer.instance = Some(instance);
            offer.port = Some(Port::new(18080).unwrap());
            offer.mode = Some(ServiceMode::Exclusive);
            offer.availability = Some(Availability::Available);
            if channel.send(&offer).await.is_err() {
                return;
            }
            let _ = channel.recv().await;
            sleep(Duration::from_secs(30)).await;
        })
    })
    .await;
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let started = Instant::now();
    let result = client.connect(addr, &service("foo"), deadline(600)).await;
    let elapsed = started.elapsed();
    assert!(
        matches!(result, Err(LocalError::Timeout("startup"))),
        "stalled reserve must fail at caller deadline: {result:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "stalled reserve exceeded caller deadline: {elapsed:?}"
    );
    server.abort();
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
fn default_pending_handshake_limit_matches_protocol_constant() {
    assert_eq!(
        mxcat_local::DEFAULT_MAX_PENDING_HANDSHAKES,
        mxcat_protocol::MAX_PENDING_SIGNAL_HANDSHAKES
    );
}

#[tokio::test]
async fn listener_rejects_lease_shorter_than_three_heartbeats() {
    let lab = Lab::new();
    let mut cfg = config(&lab, ServiceMode::Exclusive);
    cfg.heartbeat_ms = 20_000;
    cfg.lease_timeout_ms = 59_999;
    assert!(matches!(
        DirectListener::bind(cfg).await,
        Err(LocalError::EndpointRejected("invalid lease timeout"))
    ));

    let mut accepted = config(&lab, ServiceMode::Exclusive);
    accepted.heartbeat_ms = 20_000;
    accepted.lease_timeout_ms = 60_000;
    let listener = DirectListener::bind(accepted).await.unwrap();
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

fn raw_tls_connector_without_alpn(lab: &Lab) -> tokio_rustls::TlsConnector {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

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
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .unwrap();
    assert!(tls.alpn_protocols.is_empty());
    tokio_rustls::TlsConnector::from(Arc::new(tls))
}

fn raw_tls_acceptor_without_alpn(lab: &Lab) -> tokio_rustls::TlsAcceptor {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    let ca = CertificateDer::pem_file_iter(lab.listener_dir.join("ca.pem"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let chain = CertificateDer::pem_file_iter(lab.listener_dir.join("cert.pem"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(lab.listener_dir.join("key.pem")).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    let (added, invalid) = roots.add_parsable_certificates(ca);
    assert!(added > 0 && invalid == 0);
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .unwrap();
    assert!(tls.alpn_protocols.is_empty());
    tokio_rustls::TlsAcceptor::from(Arc::new(tls))
}

#[tokio::test]
async fn missing_alpn_is_rejected_by_accept_tls_and_connect_tls() {
    use rustls_pki_types::ServerName;

    let lab = Lab::new();

    // accept_tls rejects a client that completes the handshake without ALPN.
    let raw = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = raw.local_addr().unwrap();
    let listener_identity = mxcat_local::Identity::load(&lab.listener_dir).unwrap();
    let acceptor = mxcat_local::tls::build_server_tls(&listener_identity).unwrap();
    let names = vec![lab.connector_san.clone()];
    let server = tokio::spawn(async move {
        let (tcp, _) = raw.accept().await.unwrap();
        mxcat_local::tls::accept_tls(&acceptor, tcp, &names).await
    });
    let connector = raw_tls_connector_without_alpn(&lab);
    let server_name = ServerName::try_from(lab.listener_san.clone()).unwrap();
    let tcp = TcpStream::connect(address).await.unwrap();
    let client = timeout(Duration::from_secs(2), connector.connect(server_name, tcp))
        .await
        .expect("raw client handshake deadline")
        .expect("raw client handshake without ALPN");
    assert!(client.get_ref().1.alpn_protocol().is_none());
    let result = timeout(Duration::from_secs(2), server)
        .await
        .expect("accept_tls deadline")
        .expect("join accept_tls task");
    let err = match result {
        Ok(_) => panic!("accept_tls must reject a missing ALPN"),
        Err(err) => err,
    };
    assert_eq!(err, LocalError::PeerRejected("ALPN mismatch"));
    drop(client);

    // connect_tls rejects a server that completes the handshake without ALPN.
    let raw = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = raw.local_addr().unwrap();
    let raw_acceptor = raw_tls_acceptor_without_alpn(&lab);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = raw.accept().await.unwrap();
        let stream = raw_acceptor
            .accept(tcp)
            .await
            .expect("raw server handshake without ALPN");
        assert!(stream.get_ref().1.alpn_protocol().is_none());
        let _ = done_rx.await;
        drop(stream);
    });
    let connector_identity = mxcat_local::Identity::load(&lab.connector_dir).unwrap();
    let (connector, server_name, expected) =
        mxcat_local::tls::build_client_tls(&connector_identity).unwrap();
    let tcp = TcpStream::connect(address).await.unwrap();
    let result = timeout(
        Duration::from_secs(2),
        mxcat_local::tls::connect_tls(&connector, &server_name, &expected, tcp),
    )
    .await
    .expect("connect_tls deadline");
    let err = match result {
        Ok(_) => panic!("connect_tls must reject a missing ALPN"),
        Err(err) => err,
    };
    assert_eq!(err, LocalError::PeerRejected("ALPN mismatch"));
    let _ = done_tx.send(());
    timeout(Duration::from_secs(2), server)
        .await
        .expect("raw server deadline")
        .expect("join raw server task");
}

async fn raw_tls_stream(lab: &Lab, address: SocketAddr) -> tokio_rustls::TlsStream<TcpStream> {
    let identity = mxcat_local::Identity::load(&lab.connector_dir).unwrap();
    let (connector, server_name, expected) = mxcat_local::tls::build_client_tls(&identity).unwrap();
    let tcp = TcpStream::connect(address).await.unwrap();
    let (stream, _peer) = mxcat_local::tls::connect_tls(&connector, &server_name, &expected, tcp)
        .await
        .unwrap();
    stream
}

async fn raw_tls_client(lab: &Lab, address: SocketAddr) -> SignalChannel {
    let identity = mxcat_local::Identity::load(&lab.connector_dir).unwrap();
    let (connector, server_name, expected) = mxcat_local::tls::build_client_tls(&identity).unwrap();
    let tcp = TcpStream::connect(address).await.unwrap();
    let (stream, peer) = mxcat_local::tls::connect_tls(&connector, &server_name, &expected, tcp)
        .await
        .unwrap();
    SignalChannel::new(stream, peer).unwrap()
}

async fn spawn_scripted_tls_server(
    lab: &Lab,
    handler: impl FnOnce(
        SignalChannel,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
    + Send
    + 'static,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let identity = mxcat_local::Identity::load(&lab.listener_dir).unwrap();
    let acceptor = mxcat_local::tls::build_server_tls(&identity).unwrap();
    let names = vec![lab.connector_san.clone()];
    let raw = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = raw.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (tcp, _) = raw.accept().await.unwrap();
        let (stream, peer) = mxcat_local::tls::accept_tls(&acceptor, tcp, &names)
            .await
            .unwrap();
        let channel = SignalChannel::new(stream, peer).unwrap();
        handler(channel).await;
    });
    (address, handle)
}

fn enable_abortive_close(tcp: &TcpStream) {
    let linger = nix::libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    nix::sys::socket::setsockopt(tcp, nix::sys::socket::sockopt::Linger, &linger)
        .expect("set SO_LINGER abortive close");
}

#[tokio::test]
async fn signal_channel_peer_reset_maps_to_connection_closed() {
    let lab = Lab::new();
    let listener_identity = mxcat_local::Identity::load(&lab.listener_dir).unwrap();
    let acceptor = mxcat_local::tls::build_server_tls(&listener_identity).unwrap();
    let names = vec![lab.connector_san.clone()];
    let raw = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = raw.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = raw.accept().await.unwrap();
        enable_abortive_close(&tcp);
        let (mut stream, _peer) = mxcat_local::tls::accept_tls(&acceptor, tcp, &names)
            .await
            .unwrap();
        let payload = mxcat_local::read_frame(&mut stream).await.unwrap();
        let discover = mxcat_local::decode_envelope(&payload).unwrap();
        assert_eq!(discover.kind, EnvelopeKind::Discover);
        // Drop with SO_LINGER(0) so the peer observes a TCP reset rather than
        // a clean TLS close_notify.
        drop(stream);
    });

    let mut channel = raw_tls_client(&lab, address).await;
    let discover = Envelope::discover(service("foo")).unwrap();
    channel.send(&discover).await.unwrap();
    let error = timeout(Duration::from_secs(2), channel.recv())
        .await
        .expect("peer reset must wake recv")
        .unwrap_err();
    assert_eq!(
        error,
        LocalError::ConnectionClosed,
        "peer reset must map to ConnectionClosed, not frame/protocol corruption"
    );
    timeout(Duration::from_secs(2), server)
        .await
        .expect("scripted server done")
        .expect("scripted server task");
}

#[tokio::test]
async fn tls_exporter_channel_binding_is_unique_per_connection_and_matches_peers() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Multi))
        .await
        .unwrap();
    let address = listener.local_addr();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();

    // Same certificate, listener instance, service and roles; only the TLS
    // handshake differs. Exported channel bindings must still be distinct.
    let first_client = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut first_listener = accept_session(&mut listener).await;
    let second_client = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut second_listener = accept_session(&mut listener).await;

    assert_eq!(
        first_client.channel_binding(),
        first_listener.channel_binding()
    );
    assert_eq!(
        second_client.channel_binding(),
        second_listener.channel_binding()
    );
    assert_ne!(
        first_client.channel_binding(),
        second_client.channel_binding()
    );
    assert_ne!(
        first_listener.channel_binding(),
        second_listener.channel_binding()
    );
    assert_ne!(first_client.channel_binding(), &[0u8; 32]);

    first_client.close().await.unwrap();
    second_client.close().await.unwrap();
    let _ = first_listener.recv().await;
    let _ = second_listener.recv().await;
    listener.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_serializes_with_reservation_and_removes_granted_sessions() {
    let lab = Lab::new();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let revoked = client.own_fingerprint();
    for round in 0..6u64 {
        let mut cfg = config(&lab, ServiceMode::Multi);
        cfg.service.max_clients = 16;
        cfg.max_sessions = 16;
        cfg.max_pending_handshakes = 16;
        let mut listener = DirectListener::bind(cfg).await.unwrap();
        let address = listener.local_addr();
        let tasks_count = 12usize;
        let barrier = Arc::new(Barrier::new(tasks_count + 1));
        let mut tasks = Vec::new();
        for _ in 0..tasks_count {
            let client = client.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                let _ = client
                    .connect(address, &service("foo"), deadline(400))
                    .await;
            }));
        }
        barrier.wait().await;
        match round % 4 {
            0 => tokio::task::yield_now().await,
            1 => sleep(Duration::from_millis(1)).await,
            2 => sleep(Duration::from_millis(3)).await,
            _ => sleep(Duration::from_millis(8)).await,
        }
        listener.revoke(revoked);
        assert_eq!(listener.status().active_sessions, 0, "round {round}");
        assert_eq!(listener.status().revoked_fingerprints, 1);
        let drain = timeout(Duration::from_millis(80), listener.accept_session()).await;
        match drain {
            Err(_) => {}
            Ok(Ok(mut session)) => {
                let err = session.recv().await.unwrap_err();
                assert!(matches!(
                    err,
                    LocalError::Revoked | LocalError::ConnectionClosed | LocalError::Shutdown
                ));
            }
            Ok(Err(LocalError::Shutdown)) => {}
            Ok(Err(other)) => panic!("unexpected accept error {other:?}"),
        }
        for task in tasks {
            let _ = timeout(Duration::from_secs(1), task).await;
        }
        listener.shutdown().await;
    }
}

#[tokio::test]
async fn send_cancel_marks_connector_session_closed_and_rejects_further_io() {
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

    let mut cancel = Envelope::new(EnvelopeKind::Cancel, session.service().clone()).unwrap();
    cancel.attempt = Some(session.attempt_id().clone());
    session.send(&cancel).await.unwrap();
    assert!(session.is_closed());
    let envelope = rtc_offer(&session);
    assert_eq!(
        session.send(&envelope).await.unwrap_err(),
        LocalError::ConnectionClosed
    );
    assert_eq!(
        session.recv().await.unwrap_err(),
        LocalError::ConnectionClosed
    );

    let received = listener_session.recv().await.unwrap();
    assert_eq!(received.kind, EnvelopeKind::Cancel);
    assert!(listener_session.is_closed());
    assert_eq!(listener.status().active_sessions, 0);
    listener.shutdown().await;
}

#[tokio::test]
async fn terminal_recv_frame_error_closes_tls_channel() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let mut stream = raw_tls_stream(&lab, address).await;
    let svc = service("foo");
    let discover = Envelope::discover(svc.clone()).unwrap();
    let discover_bytes = mxcat_local::encode_envelope(&discover).unwrap();
    mxcat_local::write_frame(&mut stream, &discover_bytes)
        .await
        .unwrap();
    let offer_payload = mxcat_local::read_frame(&mut stream).await.unwrap();
    let offer = mxcat_local::decode_envelope(&offer_payload).unwrap();
    assert_eq!(offer.kind, EnvelopeKind::Offer);
    let mut reserve = Envelope::new(EnvelopeKind::Reserve, svc).unwrap();
    reserve.request_id = Some(RequestId::from(offer.id.clone()));
    reserve.instance = offer.instance.clone();
    reserve.attempt = Some(mxcat_local::fresh_attempt_id().unwrap());
    let reserve_bytes = mxcat_local::encode_envelope(&reserve).unwrap();
    mxcat_local::write_frame(&mut stream, &reserve_bytes)
        .await
        .unwrap();
    let grant_payload = mxcat_local::read_frame(&mut stream).await.unwrap();
    let grant = mxcat_local::decode_envelope(&grant_payload).unwrap();
    assert_eq!(grant.kind, EnvelopeKind::Grant);

    let mut listener_session = accept_session(&mut listener).await;
    assert!(!listener_session.is_closed());

    // A zero-length frame triggers a terminal frame error while the peer keeps
    // its TLS connection open.
    stream.write_all(&[0u8; 4]).await.unwrap();
    stream.flush().await.unwrap();
    let err = timeout(Duration::from_secs(2), listener_session.recv())
        .await
        .expect("recv must fail on zero-length frame")
        .unwrap_err();
    assert!(
        matches!(err, LocalError::Frame(mxcat_local::FrameError::ZeroLength)),
        "{err:?}"
    );
    assert!(listener_session.is_closed());
    assert_eq!(listener.status().active_sessions, 0);

    // Keep the Session alive so closure proves the terminal error shut down the
    // TLS channel instead of relying on Session::drop.
    let peer_read = timeout(Duration::from_secs(2), mxcat_local::read_frame(&mut stream))
        .await
        .expect("peer must observe closed TLS channel");
    assert!(
        peer_read.is_err(),
        "peer must not read a frame after terminal session error: {peer_read:?}"
    );
    drop(listener_session);
    listener.shutdown().await;
}

#[tokio::test]
async fn listener_send_observes_revocation_without_recv() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let session = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut listener_session = accept_session(&mut listener).await;

    listener.revoke(client.own_fingerprint());
    assert_eq!(listener.status().active_sessions, 0);
    let envelope = rtc_answer(&listener_session);
    assert_eq!(
        listener_session.send(&envelope).await.unwrap_err(),
        LocalError::Revoked
    );
    assert!(listener_session.is_closed());
    drop(session);
    listener.shutdown().await;
}

#[tokio::test]
async fn pre_session_idle_client_is_bounded_and_connection_cap_is_enforced() {
    let lab = Lab::new();
    let mut cfg = config(&lab, ServiceMode::Exclusive);
    cfg.max_sessions = 1;
    cfg.handshake_limit_ms = 500;
    let listener = DirectListener::bind(cfg).await.unwrap();
    let address = listener.local_addr();
    let mut idle = raw_tls_client(&lab, address).await;
    timeout(Duration::from_secs(2), async {
        loop {
            if listener.status().pending_handshakes == 0 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("TLS handshake completion");
    assert_eq!(listener.status().active_sessions, 0);

    let identity = mxcat_local::Identity::load(&lab.connector_dir).unwrap();
    let (connector, server_name, expected) = mxcat_local::tls::build_client_tls(&identity).unwrap();
    let tcp = TcpStream::connect(address).await.unwrap();
    let second = timeout(
        Duration::from_secs(2),
        mxcat_local::tls::connect_tls(&connector, &server_name, &expected, tcp),
    )
    .await
    .expect("second TLS attempt must not hang");
    assert!(
        second.is_err(),
        "pre-session connection cap must reject excess clients"
    );
    assert!(listener.status().pending_handshake_rejections >= 1);

    let idle_close = timeout(Duration::from_secs(2), idle.recv())
        .await
        .expect("idle client must close at the pre-grant deadline");
    assert!(idle_close.is_err());
    assert_eq!(listener.status().active_sessions, 0);

    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let offer = client
        .discover(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    assert_eq!(offer.service, service("foo"));
    listener.shutdown().await;
}

#[tokio::test]
async fn listener_shutdown_aborts_idle_pre_session_connection_promptly() {
    let lab = Lab::new();
    let listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let mut idle = raw_tls_client(&lab, address).await;
    let started = Instant::now();
    listener.shutdown().await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "pre-session shutdown took {:?}",
        started.elapsed()
    );
    let closed = timeout(Duration::from_secs(2), idle.recv())
        .await
        .expect("idle client wake on shutdown");
    assert!(closed.is_err());
}

#[tokio::test]
async fn non_reading_pre_session_client_is_cleaned_up_within_deadline() {
    let lab = Lab::new();
    let mut cfg = config(&lab, ServiceMode::Exclusive);
    cfg.max_sessions = 1;
    cfg.handshake_limit_ms = 300;
    let listener = DirectListener::bind(cfg).await.unwrap();
    let address = listener.local_addr();
    let mut raw = raw_tls_client(&lab, address).await;
    let writer = tokio::spawn(async move {
        while let Ok(discover) = Envelope::discover(service("foo")) {
            if raw.send(&discover).await.is_err() {
                break;
            }
        }
    });
    sleep(Duration::from_millis(900)).await;
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let started = Instant::now();
    let offer = timeout(
        Duration::from_secs(2),
        client.discover(address, &service("foo"), deadline(1000)),
    )
    .await
    .expect("post-cleanup discover timeout")
    .unwrap();
    assert_eq!(offer.service, service("foo"));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "non-reading pre-session cleanup took {:?}",
        started.elapsed()
    );
    writer.abort();
    let _ = writer.await;
    listener.shutdown().await;
}

#[tokio::test]
async fn client_rejects_unbound_discover_busy_and_reject_responses() {
    let lab = Lab::new();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let svc = service("foo");

    let (address, server) = spawn_scripted_tls_server(&lab, |mut channel| {
        Box::pin(async move {
            let discover = channel.recv().await.unwrap();
            assert_eq!(discover.kind, EnvelopeKind::Discover);
            let mut busy = Envelope::new(EnvelopeKind::Busy, service("foo")).unwrap();
            busy.request_id = Some(fresh_request_id().unwrap());
            busy.instance = Some(fresh_instance_id().unwrap());
            busy.reason = Some(RefusalReason::Busy);
            busy.retry_after_ms = Some(mxcat_protocol::DurationMs::from_millis(100));
            channel.send(&busy).await.unwrap();
        })
    })
    .await;
    let err = client
        .discover(address, &svc, deadline(2000))
        .await
        .unwrap_err();
    assert!(matches!(err, LocalError::UnexpectedEnvelope(_)), "{err:?}");
    timeout(Duration::from_secs(1), server)
        .await
        .expect("scripted server timed out")
        .expect("scripted server task");

    let (address, server) = spawn_scripted_tls_server(&lab, |mut channel| {
        Box::pin(async move {
            let discover = channel.recv().await.unwrap();
            let mut reject = Envelope::new(EnvelopeKind::Reject, service("bar")).unwrap();
            reject.request_id = Some(RequestId::from(discover.id.clone()));
            reject.instance = Some(fresh_instance_id().unwrap());
            reject.reason = Some(RefusalReason::Denied);
            channel.send(&reject).await.unwrap();
        })
    })
    .await;
    let err = client
        .discover(address, &svc, deadline(2000))
        .await
        .unwrap_err();
    assert!(matches!(err, LocalError::UnexpectedEnvelope(_)), "{err:?}");
    timeout(Duration::from_secs(1), server)
        .await
        .expect("scripted server timed out")
        .expect("scripted server task");
}

#[tokio::test]
async fn client_rejects_unbound_reserve_busy_and_reject_responses() {
    let lab = Lab::new();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let svc = service("foo");

    let (address, server) = spawn_scripted_tls_server(&lab, |mut channel| {
        Box::pin(async move {
            let discover = channel.recv().await.unwrap();
            let offer_instance = fresh_instance_id().unwrap();
            let mut offer = Envelope::new(EnvelopeKind::Offer, service("foo")).unwrap();
            offer.request_id = Some(RequestId::from(discover.id.clone()));
            offer.instance = Some(offer_instance);
            offer.port = Some(Port::new(18080).unwrap());
            offer.mode = Some(ServiceMode::Exclusive);
            offer.availability = Some(Availability::Available);
            channel.send(&offer).await.unwrap();
            let reserve = channel.recv().await.unwrap();
            assert_eq!(reserve.kind, EnvelopeKind::Reserve);
            let mut busy = Envelope::new(EnvelopeKind::Busy, service("foo")).unwrap();
            busy.request_id = Some(RequestId::from(reserve.id.clone()));
            busy.instance = Some(fresh_instance_id().unwrap());
            busy.reason = Some(RefusalReason::Busy);
            channel.send(&busy).await.unwrap();
        })
    })
    .await;
    let err = client
        .connect(address, &svc, deadline(2000))
        .await
        .unwrap_err();
    assert!(matches!(err, LocalError::UnexpectedEnvelope(_)), "{err:?}");
    timeout(Duration::from_secs(1), server)
        .await
        .expect("scripted server timed out")
        .expect("scripted server task");

    let (address, server) = spawn_scripted_tls_server(&lab, |mut channel| {
        Box::pin(async move {
            let discover = channel.recv().await.unwrap();
            let offer_instance = fresh_instance_id().unwrap();
            let mut offer = Envelope::new(EnvelopeKind::Offer, service("foo")).unwrap();
            offer.request_id = Some(RequestId::from(discover.id.clone()));
            offer.instance = Some(offer_instance.clone());
            offer.port = Some(Port::new(18080).unwrap());
            offer.mode = Some(ServiceMode::Exclusive);
            offer.availability = Some(Availability::Available);
            channel.send(&offer).await.unwrap();
            let reserve = channel.recv().await.unwrap();
            assert_eq!(reserve.kind, EnvelopeKind::Reserve);
            let mut reject = Envelope::new(EnvelopeKind::Reject, service("foo")).unwrap();
            reject.request_id = Some(fresh_request_id().unwrap());
            reject.instance = Some(offer_instance);
            reject.reason = Some(RefusalReason::Denied);
            channel.send(&reject).await.unwrap();
        })
    })
    .await;
    let err = client
        .connect(address, &svc, deadline(2000))
        .await
        .unwrap_err();
    assert!(matches!(err, LocalError::UnexpectedEnvelope(_)), "{err:?}");
    timeout(Duration::from_secs(1), server)
        .await
        .expect("scripted server timed out")
        .expect("scripted server task");

    let (address, server) = spawn_scripted_tls_server(&lab, |mut channel| {
        Box::pin(async move {
            let discover = channel.recv().await.unwrap();
            let offer_instance = fresh_instance_id().unwrap();
            let mut offer = Envelope::new(EnvelopeKind::Offer, service("foo")).unwrap();
            offer.request_id = Some(RequestId::from(discover.id.clone()));
            offer.instance = Some(offer_instance);
            offer.port = Some(Port::new(18080).unwrap());
            offer.mode = Some(ServiceMode::Exclusive);
            offer.availability = Some(Availability::Available);
            channel.send(&offer).await.unwrap();
            let reserve = channel.recv().await.unwrap();
            assert_eq!(reserve.kind, EnvelopeKind::Reserve);
            let mut reject = Envelope::new(EnvelopeKind::Reject, service("foo")).unwrap();
            reject.request_id = Some(RequestId::from(reserve.id.clone()));
            reject.instance = Some(fresh_instance_id().unwrap());
            reject.reason = Some(RefusalReason::Denied);
            channel.send(&reject).await.unwrap();
        })
    })
    .await;
    let err = client
        .connect(address, &svc, deadline(2000))
        .await
        .unwrap_err();
    assert!(
        matches!(err, LocalError::UnexpectedEnvelope("refusal instance")),
        "{err:?}"
    );
    let _ = timeout(Duration::from_secs(1), server).await;
}

#[tokio::test]
async fn stale_instance_reserve_refusal_maps_to_stale_instance() {
    let lab = Lab::new();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let svc = service("foo");
    let current_instance = fresh_instance_id().unwrap();
    let (address, server) = spawn_scripted_tls_server(&lab, move |mut channel| {
        Box::pin(async move {
            let discover = channel.recv().await.unwrap();
            let offered_instance = fresh_instance_id().unwrap();
            assert_ne!(offered_instance, current_instance);
            let mut offer = Envelope::new(EnvelopeKind::Offer, service("foo")).unwrap();
            offer.request_id = Some(RequestId::from(discover.id.clone()));
            offer.instance = Some(offered_instance);
            offer.port = Some(Port::new(18080).unwrap());
            offer.mode = Some(ServiceMode::Exclusive);
            offer.availability = Some(Availability::Available);
            channel.send(&offer).await.unwrap();
            let reserve = channel.recv().await.unwrap();
            assert_eq!(reserve.kind, EnvelopeKind::Reserve);
            let mut reject = Envelope::new(EnvelopeKind::Reject, service("foo")).unwrap();
            reject.request_id = Some(RequestId::from(reserve.id.clone()));
            reject.instance = Some(current_instance);
            reject.reason = Some(RefusalReason::StaleInstance);
            channel.send(&reject).await.unwrap();
        })
    })
    .await;
    let err = client
        .connect(address, &svc, deadline(2000))
        .await
        .unwrap_err();
    assert_eq!(err, LocalError::StaleInstance);
    let _ = timeout(Duration::from_secs(1), server).await;

    let listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let mut raw = raw_tls_client(&lab, address).await;
    let discover = Envelope::discover(svc.clone()).unwrap();
    raw.send(&discover).await.unwrap();
    let offer = raw.recv().await.unwrap();
    let mut reserve = Envelope::new(EnvelopeKind::Reserve, svc).unwrap();
    reserve.request_id = Some(RequestId::from(offer.id.clone()));
    reserve.instance = Some(fresh_instance_id().unwrap());
    reserve.attempt = Some(mxcat_local::fresh_attempt_id().unwrap());
    raw.send(&reserve).await.unwrap();
    let reject = raw.recv().await.unwrap();
    assert_eq!(reject.kind, EnvelopeKind::Reject);
    assert_eq!(reject.reason, Some(RefusalReason::StaleInstance));
    assert_eq!(reject.request_id, Some(RequestId::from(reserve.id.clone())));
    assert_eq!(reject.instance.as_ref(), Some(listener.instance_id()));
    listener.shutdown().await;
}

#[tokio::test]
async fn pinned_connect_rejects_same_san_replayed_instance_with_different_key() {
    #[derive(Debug)]
    struct EvilListenerReport {
        connections: usize,
        frames_per_connection: Vec<Vec<EnvelopeKind>>,
        plain_reserve_seen: bool,
        plain_grant_sent: bool,
    }

    let lab = Lab::new();
    let listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let (offer, expected_peer) = client
        .discover_with_peer(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    listener.shutdown().await;

    let evil_dir = lab.root.join("evil-listener");
    lab.ca.write_identity(
        &evil_dir,
        &lab.listener_san,
        &[ExtendedKeyUsagePurpose::ServerAuth],
        &[&lab.connector_san],
        Validity::Valid,
    );
    let evil_identity = mxcat_local::Identity::load(&evil_dir).unwrap();
    assert_ne!(evil_identity.fingerprint(), expected_peer.fingerprint);
    let acceptor = mxcat_local::tls::build_server_tls(&evil_identity).unwrap();
    let names = vec![lab.connector_san.clone()];
    let raw = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evil_addr = raw.local_addr().unwrap();
    let expected_instance = offer.instance.clone();
    let replay_instance = offer.instance.clone();
    let service_name = service("foo");
    let server = tokio::spawn(async move {
        let mut report = EvilListenerReport {
            connections: 0,
            frames_per_connection: Vec::new(),
            plain_reserve_seen: false,
            plain_grant_sent: false,
        };

        // Connection 1: unpinned replay connection completes discover/offer and
        // reserve/grant, which demonstrates the server is otherwise functional.
        let (tcp, _) = timeout(Duration::from_secs(3), raw.accept())
            .await
            .expect("unpinned accept timed out")
            .expect("unpinned accept");
        report.connections += 1;
        report.frames_per_connection.push(Vec::new());
        let (mut stream, _peer) = timeout(
            Duration::from_secs(2),
            mxcat_local::tls::accept_tls(&acceptor, tcp, &names),
        )
        .await
        .expect("unpinned TLS accept timed out")
        .expect("unpinned TLS accept");
        let payload = mxcat_local::read_frame(&mut stream)
            .await
            .expect("unpinned discover frame");
        let discover = mxcat_local::decode_envelope(&payload).unwrap();
        assert_eq!(discover.kind, EnvelopeKind::Discover);
        report.frames_per_connection[0].push(discover.kind);
        let mut offer_env = Envelope::new(EnvelopeKind::Offer, service_name.clone()).unwrap();
        offer_env.request_id = Some(RequestId::from(discover.id.clone()));
        offer_env.instance = Some(replay_instance.clone());
        offer_env.port = Some(Port::new(18080).unwrap());
        offer_env.mode = Some(ServiceMode::Exclusive);
        offer_env.availability = Some(Availability::Available);
        let bytes = mxcat_local::encode_envelope(&offer_env).unwrap();
        mxcat_local::write_frame(&mut stream, &bytes).await.unwrap();
        let payload = mxcat_local::read_frame(&mut stream)
            .await
            .expect("unpinned reserve frame");
        let reserve = mxcat_local::decode_envelope(&payload).unwrap();
        assert_eq!(reserve.kind, EnvelopeKind::Reserve);
        report.frames_per_connection[0].push(reserve.kind);
        report.plain_reserve_seen = true;
        let mut grant = Envelope::new(EnvelopeKind::Grant, service_name.clone()).unwrap();
        grant.request_id = Some(RequestId::from(reserve.id.clone()));
        grant.instance = Some(replay_instance.clone());
        grant.attempt = reserve.attempt.clone();
        grant.session = Some(fresh_session_id().unwrap());
        grant.auth_method = Some(mxcat_local::LocalAuthMethod::CertificateV1);
        grant.handshake_limit_ms = Some(mxcat_protocol::DurationMs::from_millis(30_000));
        grant.heartbeat_ms = Some(mxcat_protocol::DurationMs::from_millis(20_000));
        grant.lease_timeout_ms = Some(mxcat_protocol::DurationMs::from_millis(120_000));
        let bytes = mxcat_local::encode_envelope(&grant).unwrap();
        mxcat_local::write_frame(&mut stream, &bytes).await.unwrap();
        report.plain_grant_sent = true;
        drop(stream);

        // Connection 2: the pinned connection must reject the certificate before
        // sending any frame (no Discover, Reserve or Grant request).
        let (tcp, _) = timeout(Duration::from_secs(3), raw.accept())
            .await
            .expect("pinned accept timed out")
            .expect("pinned accept");
        report.connections += 1;
        report.frames_per_connection.push(Vec::new());
        match timeout(
            Duration::from_secs(2),
            mxcat_local::tls::accept_tls(&acceptor, tcp, &names),
        )
        .await
        {
            Ok(Ok((mut stream, _peer))) => {
                match timeout(Duration::from_secs(2), mxcat_local::read_frame(&mut stream)).await {
                    Ok(Ok(payload)) => {
                        let envelope = mxcat_local::decode_envelope(&payload).unwrap();
                        report.frames_per_connection[1].push(envelope.kind);
                    }
                    Ok(Err(_)) => {}
                    Err(_) => panic!("pinned connection stayed open without a frame or close"),
                }
            }
            Ok(Err(_)) => {}
            Err(_) => panic!("pinned TLS accept timed out"),
        }
        report
    });

    // Without pinning, a trusted certificate with the same SAN that replays the
    // discovered instance is accepted.
    let plain = client
        .connect(evil_addr, &service("foo"), deadline(2000))
        .await
        .expect("unpinned replay connection");
    assert_eq!(plain.instance_id(), &expected_instance);
    assert_eq!(plain.peer().fingerprint, evil_identity.fingerprint());
    drop(plain);

    // Pinning to the probed certificate rejects the replayed instance.
    let pinned = client
        .connect_pinned(evil_addr, &service("foo"), deadline(2000), &expected_peer)
        .await;
    assert!(
        matches!(pinned, Err(LocalError::PeerRejected(_))),
        "pinned connect must reject a different key: {pinned:?}"
    );
    let report = timeout(Duration::from_secs(3), server)
        .await
        .expect("evil listener timed out")
        .expect("evil listener task");
    assert_eq!(report.connections, 2, "{report:?}");
    assert!(report.plain_reserve_seen, "{report:?}");
    assert!(report.plain_grant_sent, "{report:?}");
    assert_eq!(
        report.frames_per_connection[0],
        vec![EnvelopeKind::Discover, EnvelopeKind::Reserve],
        "unpinned replay flow must complete discovery and reserve: {report:?}"
    );
    assert!(
        report.frames_per_connection[1].is_empty(),
        "pinned connect must not send any frame before rejection: {report:?}"
    );
    assert!(
        !report.frames_per_connection[1]
            .iter()
            .any(|kind| matches!(kind, EnvelopeKind::Reserve | EnvelopeKind::Grant)),
        "pinned connect must not send Reserve or Grant: {report:?}"
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_session_recv_survives_split_frame_across_stats_tick() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let mut stream = raw_tls_stream(&lab, address).await;

    let svc = service("foo");
    let discover = Envelope::discover(svc.clone()).unwrap();
    let discover_bytes = mxcat_local::encode_envelope(&discover).unwrap();
    mxcat_local::write_frame(&mut stream, &discover_bytes)
        .await
        .unwrap();
    let offer_payload = mxcat_local::read_frame(&mut stream).await.unwrap();
    let offer = mxcat_local::decode_envelope(&offer_payload).unwrap();
    assert_eq!(offer.kind, EnvelopeKind::Offer);
    let mut reserve = Envelope::new(EnvelopeKind::Reserve, svc.clone()).unwrap();
    reserve.request_id = Some(RequestId::from(offer.id.clone()));
    reserve.instance = offer.instance.clone();
    reserve.attempt = Some(mxcat_local::fresh_attempt_id().unwrap());
    let reserve_bytes = mxcat_local::encode_envelope(&reserve).unwrap();
    mxcat_local::write_frame(&mut stream, &reserve_bytes)
        .await
        .unwrap();
    let grant_payload = mxcat_local::read_frame(&mut stream).await.unwrap();
    let grant = mxcat_local::decode_envelope(&grant_payload).unwrap();
    assert_eq!(grant.kind, EnvelopeKind::Grant);

    let mut listener_session = accept_session(&mut listener).await;
    let first = rtc_offer(&listener_session);
    let first_payload = mxcat_local::encode_envelope(&first).unwrap();
    let mut frame = Vec::with_capacity(4 + first_payload.len());
    frame.extend_from_slice(&(u32::try_from(first_payload.len()).unwrap()).to_be_bytes());
    frame.extend_from_slice(&first_payload);
    let (prefix, body) = frame.split_at(4);
    let prefix = prefix.to_vec();
    let body = body.to_vec();

    let second = ice_message(&listener_session, EnvelopeKind::IceDone, 1);
    let second_payload = mxcat_local::encode_envelope(&second).unwrap();
    let writer = tokio::spawn(async move {
        stream.write_all(&prefix).await.unwrap();
        stream.flush().await.unwrap();
        sleep(Duration::from_millis(150)).await;
        stream.write_all(&body).await.unwrap();
        stream.flush().await.unwrap();
        mxcat_local::write_frame(&mut stream, &second_payload)
            .await
            .unwrap();
        stream
    });

    let mut next_tick = Instant::now() + Duration::from_millis(40);
    let mut ticks = 0u32;
    let received = loop {
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(next_tick) => {
                next_tick += Duration::from_millis(40);
                ticks += 1;
                assert!(ticks < 100, "split frame did not complete");
            }
            result = listener_session.recv() => break result.unwrap(),
        }
    };
    assert_eq!(received.kind, EnvelopeKind::RtcOffer);
    assert!(ticks >= 1, "stats tick must have raced the partial frame");
    let next = listener_session.recv().await.unwrap();
    assert_eq!(next.kind, EnvelopeKind::IceDone);
    assert!(!listener_session.is_closed());
    assert_eq!(listener.status().active_sessions, 1);

    let mut stream = timeout(Duration::from_secs(2), writer)
        .await
        .expect("writer completion")
        .unwrap();
    let answer = rtc_answer(&listener_session);
    listener_session.send(&answer).await.unwrap();
    let answer_payload = mxcat_local::read_frame(&mut stream).await.unwrap();
    let answer = mxcat_local::decode_envelope(&answer_payload).unwrap();
    assert_eq!(answer.kind, EnvelopeKind::RtcAnswer);
    assert_eq!(listener.status().active_sessions, 1);
    let _ = listener_session.close().await;
    listener.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_peer_close_is_bounded_and_releases_capacity() {
    let lab = Lab::new();
    let mut listener = DirectListener::bind(config(&lab, ServiceMode::Exclusive))
        .await
        .unwrap();
    let address = listener.local_addr();
    let client = DirectClient::from_identity_dir(&lab.connector_dir).unwrap();
    let _client_session = client
        .connect(address, &service("foo"), deadline(2000))
        .await
        .unwrap();
    let mut listener_session = accept_session(&mut listener).await;
    assert_eq!(listener.status().active_sessions, 1);

    let sdp_text = format!("v=0\r\n{}", "a=x\r\n".repeat(1700));
    let sdp = SdpText::new(sdp_text).unwrap();
    let fill_started = Instant::now();
    let mut blocked = false;
    while fill_started.elapsed() < Duration::from_secs(10) {
        let mut answer = Envelope::new(EnvelopeKind::RtcAnswer, service("foo")).unwrap();
        answer.session = Some(listener_session.session_id().clone());
        answer.attempt = Some(listener_session.attempt_id().clone());
        answer.dtls_fingerprints = Some(vec![fingerprint()]);
        answer.sdp = Some(sdp.clone());
        match timeout(Duration::from_millis(100), listener_session.send(&answer)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => panic!("unexpected send error while filling peer window: {err:?}"),
            Err(_) => {
                blocked = true;
                break;
            }
        }
    }
    assert!(blocked, "peer connection window did not fill");

    let started = Instant::now();
    let result = timeout(Duration::from_secs(2), listener_session.close())
        .await
        .expect("close must return within the configured bound");
    assert!(
        matches!(
            result,
            Err(LocalError::Timeout(_)) | Err(LocalError::ConnectionClosed)
        ),
        "close envelope should fail boundedly: {result:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "close took {:?}",
        started.elapsed()
    );
    assert_eq!(listener.status().active_sessions, 0);
    listener.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_closes_idle_tls_pre_grant_and_frees_connection_capacity() {
    let lab = Lab::new();
    let mut cfg = config(&lab, ServiceMode::Exclusive);
    cfg.max_sessions = 1;
    cfg.handshake_limit_ms = 30_000;
    let mut listener = DirectListener::bind(cfg).await.unwrap();
    let address = listener.local_addr();
    let mut idle = raw_tls_client(&lab, address).await;
    timeout(Duration::from_secs(2), async {
        loop {
            if listener.status().pending_handshakes == 0 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("TLS handshake completion");
    assert_eq!(listener.status().active_sessions, 0);

    let identity = mxcat_local::Identity::load(&lab.connector_dir).unwrap();
    let (connector, server_name, expected) = mxcat_local::tls::build_client_tls(&identity).unwrap();
    let tcp = TcpStream::connect(address).await.unwrap();
    let second = timeout(
        Duration::from_secs(2),
        mxcat_local::tls::connect_tls(&connector, &server_name, &expected, tcp),
    )
    .await
    .expect("second TLS attempt must not hang");
    assert!(
        second.is_err(),
        "idle pre-grant connection must hold the slot"
    );
    assert!(listener.status().pending_handshake_rejections >= 1);

    let started = Instant::now();
    listener.revoke(lab.connector_fingerprint);
    let closed = timeout(Duration::from_secs(1), idle.recv())
        .await
        .expect("revoked idle connection must close promptly");
    assert!(closed.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "revocation wake took {:?}",
        started.elapsed()
    );

    let other_dir = lab.root.join("connector-2");
    lab.ca.write_identity(
        &other_dir,
        &lab.connector_san,
        &[ExtendedKeyUsagePurpose::ClientAuth],
        &[&lab.listener_san],
        Validity::Valid,
    );
    let valid = DirectClient::from_identity_dir(&other_dir).unwrap();
    let session = timeout(
        Duration::from_secs(2),
        valid.connect(address, &service("foo"), deadline(2000)),
    )
    .await
    .expect("new valid connector after revocation")
    .unwrap();
    let mut listener_session = accept_session(&mut listener).await;
    session.close().await.unwrap();
    let _ = listener_session.recv().await.unwrap();
    listener.shutdown().await;
}
