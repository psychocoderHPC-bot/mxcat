// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

#![cfg(all(feature = "mdns", target_os = "linux"))]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use mxcat_local::mdns::{
    DiscoveryCollector, MdnsAdvertiser, MdnsAnnouncement, MdnsBrowser, MdnsDiscoveryConfig,
    MdnsError, MdnsIpv4Subnet, MdnsMatch, SERVICE_TYPE, TXT_VERSION_KEY, TXT_VERSION_VALUE,
    build_service_info, discover_mdns_scoped, discover_mdns_scoped_cancellable, parse_candidates,
    select_single_trusted,
};
use mxcat_local::{DiscoveryOffer, Fingerprint, VerifiedPeer};
use mxcat_protocol::{Availability, InstanceId, Port, ServiceMode, ServiceName};
use tokio_util::sync::CancellationToken;

fn announcement(
    fullname: &str,
    hostname: &str,
    port: u16,
    v: Option<&str>,
    addrs: &[Ipv4Addr],
) -> MdnsAnnouncement {
    MdnsAnnouncement {
        fullname: fullname.to_owned(),
        hostname: hostname.to_owned(),
        port,
        txt_version: v.map(str::to_owned),
        addresses: addrs.to_vec(),
    }
}

#[test]
fn announcement_requires_txt_v1_port_suffix_and_private_ipv4() {
    let valid = announcement(
        "mxcat-abc._mxcat._tcp.local.",
        "mxcat-host.local.",
        19000,
        Some("1"),
        &[
            Ipv4Addr::new(10, 77, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(8, 8, 8, 8),
        ],
    );
    let candidates = parse_candidates(&valid).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].instance_label, "mxcat-abc");
    assert_eq!(
        candidates[0].endpoint,
        SocketAddr::from(([10, 77, 0, 1], 19000))
    );

    let mut bad = valid.clone();
    bad.txt_version = None;
    assert_eq!(parse_candidates(&bad), Err(MdnsError::InvalidMetadata));
    bad.txt_version = Some("2".to_owned());
    assert_eq!(parse_candidates(&bad), Err(MdnsError::InvalidMetadata));
    bad.txt_version = Some("1".to_owned());
    bad.port = 0;
    assert_eq!(parse_candidates(&bad), Err(MdnsError::InvalidMetadata));
    bad.port = 19000;
    bad.fullname = "mxcat-abc._other._tcp.local.".to_owned();
    assert_eq!(parse_candidates(&bad), Err(MdnsError::InvalidMetadata));
    bad.fullname = "mxcat-abc._mxcat._tcp.local.".to_owned();
    bad.addresses = vec![Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(8, 8, 8, 8)];
    assert_eq!(parse_candidates(&bad), Err(MdnsError::InvalidMetadata));
}

#[test]
fn mixed_case_announcement_and_local_skip_are_case_insensitive() {
    let mixed_case = announcement(
        "Mxcat-Abc._MXCAT._TCP.LOCAL.",
        "Mxcat-Host.LOCAL.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 77, 0, 1)],
    );
    let candidates = parse_candidates(&mixed_case).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].instance_label, "Mxcat-Abc");
    assert_eq!(candidates[0].fullname, "Mxcat-Abc._MXCAT._TCP.LOCAL.");
    assert_eq!(candidates[0].hostname, "Mxcat-Host.LOCAL.");

    let mut collector = DiscoveryCollector::new(
        Some("Mxcat-Local".to_owned()),
        Some("Mxcat-Local-Host.LOCAL.".to_owned()),
        4,
    );
    let local_instance = announcement(
        "mxcat-local._mxcat._tcp.local.",
        "remote-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 2)],
    );
    assert!(
        collector
            .push_announcement(&local_instance)
            .unwrap()
            .is_empty()
    );
    let local_host = announcement(
        "mxcat-other._MXCAT._TCP.LOCAL.",
        "mxcat-local-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 2)],
    );
    assert!(collector.push_announcement(&local_host).unwrap().is_empty());
    let remote = announcement(
        "Mxcat-Remote._MXCAT._TCP.LOCAL.",
        "Mxcat-Remote-Host.LOCAL.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 3)],
    );
    let found = collector.push_announcement(&remote).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].instance_label, "Mxcat-Remote");
    assert_eq!(found[0].hostname, "Mxcat-Remote-Host.LOCAL.");
}

#[test]
fn collector_skips_local_dedupes_endpoints_and_caps_total() {
    let mut collector = DiscoveryCollector::new(
        Some("mxcat-local".to_owned()),
        Some("mxcat-local-host.local.".to_owned()),
        2,
    );
    let local_instance = announcement(
        "mxcat-local._mxcat._tcp.local.",
        "remote-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 2)],
    );
    assert!(
        collector
            .push_announcement(&local_instance)
            .unwrap()
            .is_empty()
    );
    let local_host = announcement(
        "mxcat-other._mxcat._tcp.local.",
        "mxcat-local-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 2)],
    );
    assert!(collector.push_announcement(&local_host).unwrap().is_empty());

    let remote_a = announcement(
        "mxcat-a._mxcat._tcp.local.",
        "host-a.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 2)],
    );
    let first = collector.push_announcement(&remote_a).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(collector.total(), 1);
    // Same endpoint reported again (even with a different instance) is deduped.
    let duplicate = announcement(
        "mxcat-b._mxcat._tcp.local.",
        "host-b.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 2)],
    );
    assert!(collector.push_announcement(&duplicate).unwrap().is_empty());
    assert_eq!(collector.total(), 1);

    let remote_b = announcement(
        "mxcat-b._mxcat._tcp.local.",
        "host-b.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 3)],
    );
    assert_eq!(collector.push_announcement(&remote_b).unwrap().len(), 1);
    assert_eq!(collector.total(), 2);
    let remote_c = announcement(
        "mxcat-c._mxcat._tcp.local.",
        "host-c.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 4)],
    );
    assert_eq!(
        collector.push_announcement(&remote_c),
        Err(MdnsError::CandidateLimitExceeded)
    );
    assert_eq!(collector.total(), 2);
}

fn offer(instance_byte: &str) -> DiscoveryOffer {
    DiscoveryOffer {
        service: ServiceName::new("foo").unwrap(),
        port: Port::new(18080).unwrap(),
        mode: ServiceMode::Exclusive,
        availability: Availability::Available,
        instance: InstanceId::new(&instance_byte.repeat(32)).unwrap(),
    }
}

fn peer(fingerprint_byte: u8) -> VerifiedPeer {
    VerifiedPeer {
        name: "listener.mxcat.test".to_owned(),
        fingerprint: Fingerprint::from_bytes([fingerprint_byte; 32]),
    }
}

fn matched(endpoint: &str, instance_byte: &str, fingerprint_byte: u8) -> MdnsMatch {
    MdnsMatch {
        endpoint: endpoint.parse().unwrap(),
        offer: offer(instance_byte),
        peer: peer(fingerprint_byte),
    }
}

#[test]
fn trusted_match_selection_dedupes_same_listener_and_reports_ambiguity() {
    assert_eq!(
        select_single_trusted(Vec::new()),
        Err(MdnsError::NoTrustedListener)
    );

    let one = matched("10.77.0.1:19000", "a", 1);
    assert_eq!(select_single_trusted(vec![one.clone()]), Ok(one.clone()));

    // Same listener instance and fingerprint seen on two endpoints is one match.
    let same_listener_second_endpoint = matched("10.77.0.2:19000", "a", 1);
    let selected = select_single_trusted(vec![one.clone(), same_listener_second_endpoint]).unwrap();
    assert_eq!(selected.offer.instance, one.offer.instance);
    assert_eq!(selected.peer.fingerprint, one.peer.fingerprint);

    // Two distinct listeners produce AMBIGUOUS.
    let distinct_instance = matched("10.77.0.3:19000", "b", 1);
    assert_eq!(
        select_single_trusted(vec![one.clone(), distinct_instance]),
        Err(MdnsError::Ambiguous)
    );
    let distinct_fingerprint = matched("10.77.0.3:19000", "a", 2);
    assert_eq!(
        select_single_trusted(vec![one, distinct_fingerprint]),
        Err(MdnsError::Ambiguous)
    );
}

#[test]
fn advertisement_metadata_has_only_v1_txt_and_no_service_name() {
    let info = build_service_info(
        "eth0",
        Ipv4Addr::new(10, 77, 0, 1),
        Port::new(19000).unwrap(),
        "mxcat-0123456789abcdef",
        "mxcat-fedcba9876543210.local.",
    )
    .unwrap();
    assert_eq!(info.get_type(), SERVICE_TYPE);
    assert_eq!(
        info.get_fullname(),
        "mxcat-0123456789abcdef._mxcat._tcp.local."
    );
    assert_eq!(info.get_hostname(), "mxcat-fedcba9876543210.local.");
    assert_eq!(info.get_port(), 19000);
    assert_eq!(
        info.get_property_val_str(TXT_VERSION_KEY),
        Some(TXT_VERSION_VALUE)
    );
    let properties = info.get_properties();
    assert_eq!(properties.len(), 1);
    assert_eq!(properties.iter().count(), 1);
    let property = properties.iter().next().unwrap();
    assert_eq!(property.key(), "v");
    assert_eq!(property.val_str(), "1");

    assert!(
        build_service_info(
            "eth0",
            Ipv4Addr::new(10, 77, 0, 1),
            Port::new(19000).unwrap(),
            "bad.label",
            "host.local."
        )
        .is_err()
    );
    assert!(
        build_service_info(
            "eth0",
            Ipv4Addr::new(10, 77, 0, 1),
            Port::new(19000).unwrap(),
            "label",
            "host.example"
        )
        .is_err()
    );
}

#[test]
fn missing_interface_fails_with_interface_diagnostic_and_no_daemon_start() {
    let port = Port::new(19000).unwrap();
    assert_eq!(
        MdnsAdvertiser::start("mxcat-no-such-interface", port).err(),
        Some(MdnsError::Interface(mxcat_local::InterfaceError::NotFound))
    );
    assert_eq!(
        MdnsBrowser::start("mxcat-no-such-interface").err(),
        Some(MdnsError::Interface(mxcat_local::InterfaceError::NotFound))
    );
    assert_eq!(
        mxcat_local::interface_ipv4("mxcat-no-such-interface"),
        Err(mxcat_local::InterfaceError::NotFound)
    );
}

#[test]
fn scope_error_diagnostic_suggests_explicit_direct_mode() {
    let text =
        MdnsError::ScopeUnavailable("avahi_detected=true ipv4_bind_error=address in use".into())
            .to_string();
    assert!(text.contains("explicit direct signaling mode"));
    assert!(text.contains("avahi_detected=true"));
    assert!(text.contains("address in use"));
    let ambiguous = MdnsError::Ambiguous.to_string();
    assert!(ambiguous.contains("AMBIGUOUS"));
    assert!(ambiguous.contains("explicit direct mode"));
}

#[test]
fn collector_filters_outside_lab_subnet_before_candidate_accounting() {
    let subnet = MdnsIpv4Subnet::new(Ipv4Addr::new(10, 77, 1, 0), 24).expect("subnet");
    let mut collector = DiscoveryCollector::new(None, None, 1).with_subnet(subnet);
    let outside = announcement(
        "mxcat-outside._mxcat._tcp.local.",
        "outside-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 77, 2, 5)],
    );
    assert!(collector.push_announcement(&outside).unwrap().is_empty());
    assert_eq!(collector.total(), 0);

    let mixed = announcement(
        "mxcat-inside._mxcat._tcp.local.",
        "inside-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 77, 2, 9), Ipv4Addr::new(10, 77, 1, 9)],
    );
    let candidates = collector.push_announcement(&mixed).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0].endpoint,
        SocketAddr::from(([10, 77, 1, 9], 19000))
    );
    assert_eq!(collector.total(), 1);

    // Once the single subnet-matching candidate budget is consumed, another
    // outside-subnet announcement is ignored without a limit error.
    let outside_again = announcement(
        "mxcat-outside2._mxcat._tcp.local.",
        "outside2-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 77, 3, 4)],
    );
    assert!(
        collector
            .push_announcement(&outside_again)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn collector_candidate_overflow_does_not_mutate_seen_or_total() {
    let mut collector = DiscoveryCollector::new(None, None, 2);
    let first = announcement(
        "mxcat-first._mxcat._tcp.local.",
        "first-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 2)],
    );
    assert_eq!(collector.push_announcement(&first).unwrap().len(), 1);
    assert_eq!(collector.total(), 1);

    // At cap-1, two fresh addresses must reject the whole batch without
    // inserting either endpoint or advancing the total.
    let overflow = announcement(
        "mxcat-overflow._mxcat._tcp.local.",
        "overflow-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 3), Ipv4Addr::new(10, 0, 0, 4)],
    );
    assert_eq!(
        collector.push_announcement(&overflow),
        Err(MdnsError::CandidateLimitExceeded)
    );
    assert_eq!(collector.total(), 1);

    // The rejected endpoints were not marked seen: the first one still fits
    // and is returned as fresh in a later announcement.
    let second = announcement(
        "mxcat-second._mxcat._tcp.local.",
        "second-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 3)],
    );
    let fresh = collector.push_announcement(&second).unwrap();
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].endpoint, SocketAddr::from(([10, 0, 0, 3], 19000)));
    assert_eq!(collector.total(), 2);

    // Duplicate endpoints still dedupe without a limit error at capacity.
    let duplicate = announcement(
        "mxcat-third._mxcat._tcp.local.",
        "third-host.local.",
        19000,
        Some("1"),
        &[Ipv4Addr::new(10, 0, 0, 2)],
    );
    assert!(collector.push_announcement(&duplicate).unwrap().is_empty());
    assert_eq!(collector.total(), 2);
}

fn eligible_mdns_interface() -> Option<String> {
    let mut interfaces: Vec<String> = std::fs::read_dir("/sys/class/net")
        .ok()?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    interfaces.sort();
    interfaces
        .into_iter()
        .find(|name| mxcat_local::interface_ipv4(name).is_ok())
}

const MDNS_TEST_TIMEOUT: Duration = Duration::from_secs(2);
const MDNS_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Serialize live mDNS daemon tests so thread counts are process-wide stable.
static MDNS_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn mdns_test_guard_sync() -> tokio::sync::MutexGuard<'static, ()> {
    MDNS_TEST_LOCK.blocking_lock()
}

async fn mdns_test_guard() -> tokio::sync::MutexGuard<'static, ()> {
    MDNS_TEST_LOCK.lock().await
}

fn mdns_daemon_thread_count() -> Option<usize> {
    let mut count = 0;
    for entry in std::fs::read_dir("/proc/self/task").ok()?.flatten() {
        let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        if comm.trim_end() == "mDNS_daemon" {
            count += 1;
        }
    }
    Some(count)
}

fn wait_for_mdns_daemon_threads_sync(expected: usize, context: &str) {
    let deadline = std::time::Instant::now() + MDNS_TEST_TIMEOUT;
    loop {
        let count = mdns_daemon_thread_count().expect("read mDNS daemon thread count");
        if count == expected {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{context}: expected {expected} mDNS daemon threads, observed {count}"
        );
        std::thread::sleep(MDNS_POLL_INTERVAL);
    }
}

async fn wait_for_mdns_daemon_threads(expected: usize, context: &str) {
    let deadline = tokio::time::Instant::now() + MDNS_TEST_TIMEOUT;
    loop {
        let count = mdns_daemon_thread_count().expect("read mDNS daemon thread count");
        if count == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{context}: expected {expected} mDNS daemon threads, observed {count}"
        );
        tokio::time::sleep(MDNS_POLL_INTERVAL).await;
    }
}

async fn wait_for_discovery_in_flight<T>(task: &tokio::task::JoinHandle<T>, baseline: usize) {
    let deadline = tokio::time::Instant::now() + MDNS_TEST_TIMEOUT;
    loop {
        assert!(
            !task.is_finished(),
            "discovery finished before cancellation or abort"
        );
        let count = mdns_daemon_thread_count().expect("read mDNS daemon thread count");
        if count > baseline {
            assert!(
                !task.is_finished(),
                "discovery finished before cancellation or abort"
            );
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "discovery did not start its mDNS daemon before the deadline"
        );
        tokio::time::sleep(MDNS_POLL_INTERVAL).await;
    }
}

#[test]
fn browser_and_advertiser_drop_shut_down_daemon_repeatedly() {
    let _guard = mdns_test_guard_sync();
    let Some(interface) = eligible_mdns_interface() else {
        return;
    };
    let Some(baseline) = mdns_daemon_thread_count() else {
        return;
    };
    let Ok(probe) = MdnsBrowser::start(&interface) else {
        // mDNS sockets are unavailable in this environment.
        wait_for_mdns_daemon_threads_sync(baseline, "failed browser probe drop");
        return;
    };
    drop(probe);
    wait_for_mdns_daemon_threads_sync(baseline, "browser probe drop");
    let port = Port::new(19000).unwrap();
    for _ in 0..3 {
        let browser = MdnsBrowser::start(&interface).expect("restart mDNS browser");
        drop(browser);
        wait_for_mdns_daemon_threads_sync(baseline, "browser drop");
        let advertiser = MdnsAdvertiser::start(&interface, port).expect("start advertiser");
        drop(advertiser);
        wait_for_mdns_daemon_threads_sync(baseline, "advertiser drop");
    }
    let after = mdns_daemon_thread_count().unwrap_or(baseline);
    assert_eq!(after, baseline, "mDNS daemon threads leaked after drop");
}

#[tokio::test]
async fn scoped_discovery_rejects_subnet_not_containing_interface_ipv4() {
    let Some(interface) = eligible_mdns_interface() else {
        return;
    };
    let Ok(interface_ip) = mxcat_local::interface_ipv4(&interface) else {
        return;
    };
    let mut outside = MdnsIpv4Subnet::new(Ipv4Addr::new(10, 99, 0, 0), 24).expect("subnet");
    if outside.contains(interface_ip) {
        outside = MdnsIpv4Subnet::new(Ipv4Addr::new(10, 98, 0, 0), 24).expect("subnet");
    }
    assert!(!outside.contains(interface_ip));
    let lab = common::Lab::new();
    let config = MdnsDiscoveryConfig::new(
        &interface,
        &lab.connector_dir,
        ServiceName::new("foo").unwrap(),
        tokio::time::Instant::now() + Duration::from_secs(5),
    );
    let cancel = CancellationToken::new();
    let started = std::time::Instant::now();
    let error = discover_mdns_scoped_cancellable(&config, Some(outside), &cancel)
        .await
        .expect_err("mismatched subnet must be rejected");
    assert_eq!(error, MdnsError::SubnetMismatch);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "subnet mismatch must fail before browsing: {:?}",
        started.elapsed()
    );
}

#[test]
fn production_advertiser_requires_selected_ipv4_in_daemon_membership() {
    let _guard = mdns_test_guard_sync();
    let Some(interface) = eligible_mdns_interface() else {
        return;
    };
    let Some(baseline) = mdns_daemon_thread_count() else {
        return;
    };
    let Ok(probe) = MdnsBrowser::start(&interface) else {
        wait_for_mdns_daemon_threads_sync(baseline, "failed browser probe drop");
        return;
    };
    drop(probe);
    wait_for_mdns_daemon_threads_sync(baseline, "browser probe drop");
    let Ok(actual) = mxcat_local::interface_ipv4(&interface) else {
        return;
    };
    let Ok(prefix) = mxcat_local::interface_ipv4_prefix(&interface) else {
        return;
    };
    let host_bits = if prefix.prefix_len >= 32 {
        0
    } else {
        (1u32 << (32 - prefix.prefix_len)) - 1
    };
    let network = u32::from(prefix.network);
    let wrong = (1..=u32::min(host_bits, 64)).find_map(|offset| {
        let candidate = Ipv4Addr::from(network | (offset & host_bits));
        (candidate != actual && mxcat_local::is_private_ipv4(candidate)).then_some(candidate)
    });
    let Some(wrong) = wrong else {
        return;
    };
    let port = Port::new(19000).unwrap();
    let error = MdnsAdvertiser::start_with_ipv4(&interface, wrong, port)
        .err()
        .expect("advertiser must reject IPv4 absent from daemon membership");
    wait_for_mdns_daemon_threads_sync(baseline, "rejected advertiser drop");
    assert!(matches!(error, MdnsError::ScopeUnavailable(_)), "{error:?}");
    assert!(
        error.to_string().contains("ipv4_membership_matches=false"),
        "{error}"
    );
    let advertiser = MdnsAdvertiser::start_with_ipv4(&interface, actual, port)
        .expect("advertiser accepts selected interface IPv4");
    drop(advertiser);
    wait_for_mdns_daemon_threads_sync(baseline, "production advertiser drop");
}

#[test]
fn fixture_advertiser_status_retains_fixture_membership_requirement() {
    let _guard = mdns_test_guard_sync();
    let Some(interface) = eligible_mdns_interface() else {
        return;
    };
    let Some(baseline) = mdns_daemon_thread_count() else {
        return;
    };
    let Ok(probe) = MdnsBrowser::start(&interface) else {
        wait_for_mdns_daemon_threads_sync(baseline, "failed browser probe drop");
        return;
    };
    drop(probe);
    wait_for_mdns_daemon_threads_sync(baseline, "browser probe drop");
    let Ok(actual) = mxcat_local::interface_ipv4(&interface) else {
        return;
    };
    let Ok(prefix) = mxcat_local::interface_ipv4_prefix(&interface) else {
        return;
    };
    let host_bits = if prefix.prefix_len >= 32 {
        0
    } else {
        (1u32 << (32 - prefix.prefix_len)) - 1
    };
    let network = u32::from(prefix.network);
    let synthetic = (1..=u32::min(host_bits, 64)).find_map(|offset| {
        let candidate = Ipv4Addr::from(network | (offset & host_bits));
        (candidate != actual && mxcat_local::is_private_ipv4(candidate)).then_some(candidate)
    });
    let Some(synthetic) = synthetic else {
        return;
    };
    let port = Port::new(19000).unwrap();
    let advertiser = MdnsAdvertiser::fixture_advertise_ipv4(&interface, synthetic, port)
        .expect("fixture advertiser accepts synthetic address");
    let status = advertiser.status().expect("fixture status");
    assert!(status.scoped_ok, "{}", status.diagnostic());
    assert!(!status.ipv4_membership_matches);
    drop(advertiser);
    wait_for_mdns_daemon_threads_sync(baseline, "fixture advertiser drop");
}

#[tokio::test]
async fn cancellation_token_stops_inflight_discovery_promptly_without_thread_leak() {
    let _guard = mdns_test_guard().await;
    let Some(interface) = eligible_mdns_interface() else {
        return;
    };
    let Some(baseline) = mdns_daemon_thread_count() else {
        return;
    };
    let Ok(probe) = MdnsBrowser::start(&interface) else {
        wait_for_mdns_daemon_threads(baseline, "failed browser probe drop").await;
        return;
    };
    drop(probe);
    wait_for_mdns_daemon_threads(baseline, "browser probe drop").await;
    let lab = common::Lab::new();
    let config = MdnsDiscoveryConfig::new(
        &interface,
        &lab.connector_dir,
        ServiceName::new("foo").unwrap(),
        tokio::time::Instant::now() + Duration::from_secs(30),
    );
    let cancel = CancellationToken::new();
    let cancel_task = cancel.clone();
    let task =
        tokio::spawn(
            async move { discover_mdns_scoped_cancellable(&config, None, &cancel_task).await },
        );
    wait_for_discovery_in_flight(&task, baseline).await;
    let started = std::time::Instant::now();
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_millis(800), task)
        .await
        .expect("cancellation must stop discovery promptly")
        .expect("join discovery task");
    let elapsed = started.elapsed();
    assert_eq!(result, Err(MdnsError::Cancelled));
    assert!(elapsed < Duration::from_millis(800), "{elapsed:?}");
    wait_for_mdns_daemon_threads(baseline, "cancelled mDNS discovery").await;
    let after = mdns_daemon_thread_count().unwrap_or(baseline);
    assert_eq!(
        after, baseline,
        "cancelled mDNS discovery leaked daemon threads"
    );
}

#[tokio::test]
async fn cancelled_discovery_future_shuts_down_browser_daemon() {
    let _guard = mdns_test_guard().await;
    let Some(interface) = eligible_mdns_interface() else {
        return;
    };
    let Some(baseline) = mdns_daemon_thread_count() else {
        return;
    };
    let Ok(probe) = MdnsBrowser::start(&interface) else {
        wait_for_mdns_daemon_threads(baseline, "failed browser probe drop").await;
        return;
    };
    drop(probe);
    wait_for_mdns_daemon_threads(baseline, "browser probe drop").await;
    let lab = common::Lab::new();
    let config = MdnsDiscoveryConfig::new(
        &interface,
        &lab.connector_dir,
        ServiceName::new("foo").unwrap(),
        tokio::time::Instant::now() + Duration::from_secs(30),
    );
    let task = tokio::spawn(async move { discover_mdns_scoped(&config, None).await });
    wait_for_discovery_in_flight(&task, baseline).await;
    task.abort();
    let join = task.await;
    assert!(
        join.is_err() && join.unwrap_err().is_cancelled(),
        "discovery task must be cancelled while in flight"
    );
    wait_for_mdns_daemon_threads(baseline, "aborted mDNS discovery").await;
    let after = mdns_daemon_thread_count().unwrap_or(baseline);
    assert_eq!(
        after, baseline,
        "aborted mDNS discovery leaked daemon threads"
    );
}
