// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Pure discovery offer collection, conflict resolution and retry policy.
//!
//! The core receives only offers already validated by the trusted Matrix
//! adapter. Offer collection is local to one outstanding discovery request:
//! there is no global registry and no uniqueness claim across partitions.
//! Late replies, stale listener generations and untrusted or conflicting
//! duplicates are ignored. Busy waiting is client-local with fresh request
//! identifiers and deterministic bounded jitter: there is no durable queue,
//! no fairness guarantee and no forced takeover. No wall clock, network or
//! file I/O is used here.

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{CoreError, CoreResult};
use crate::machine::Tick;
use crate::model::{
    AttemptId, DeviceId, DurationMs, Generation, Mode, Port, RequestId, ServiceName, VerifiedPeer,
};

/// Maximum distinct service/device offers retained for one discovery window.
pub const MAX_DISCOVERY_OFFERS: usize = 64;

/// Upper bound on deterministic busy-retry jitter added to the base delay.
pub const BUSY_RETRY_JITTER_MAX: DurationMs = DurationMs::from_millis(500);

/// Maximum bounded stale-generation rediscovery rounds per connect attempt.
pub const MAX_STALE_REDISCOVERIES: u8 = 8;

/// Stable busy or reject reason for a reservation reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReserveRefusal {
    /// Exclusive service is busy; retry later.
    Busy,
    /// No active listener matches the service.
    NoSuchService,
    /// Peer or policy denied the request.
    Denied,
    /// Requested capability is unsupported.
    Unsupported,
    /// Listener generation is stale; rediscover the same trusted device.
    StaleInstance,
    /// Session or stream capacity is exhausted.
    Capacity,
    /// Malformed or out-of-sequence request.
    Protocol,
    /// Request was cancelled.
    Cancelled,
    /// Service is temporarily unavailable.
    Unavailable,
}

impl ReserveRefusal {
    /// Stable lowercase reason name mirrored by the wire contract.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::NoSuchService => "no-such-service",
            Self::Denied => "denied",
            Self::Unsupported => "unsupported",
            Self::StaleInstance => "stale-instance",
            Self::Capacity => "capacity",
            Self::Protocol => "protocol",
            Self::Cancelled => "cancelled",
            Self::Unavailable => "unavailable",
        }
    }

    /// Whether this refusal uses the bounded busy retry wait.
    pub const fn is_busy(self) -> bool {
        matches!(self, Self::Busy | Self::Capacity)
    }
}

/// A verified service offer delivered by the trusted Matrix adapter.
///
/// Device identity must come from the authenticated adapter, never from an
/// embedded payload field. Construction stays infallible so adversarial input
/// can be represented and rejected by [`Self::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryOffer {
    service: ServiceName,
    request_id: RequestId,
    generation: Generation,
    peer: VerifiedPeer,
    port: Port,
    mode: Mode,
    available: bool,
}

impl DiscoveryOffer {
    /// Construct an offer candidate from adapter observations.
    pub const fn new(
        service: ServiceName,
        request_id: RequestId,
        generation: Generation,
        peer: VerifiedPeer,
        port: Port,
        mode: Mode,
        available: bool,
    ) -> Self {
        Self {
            service,
            request_id,
            generation,
            peer,
            port,
            mode,
            available,
        }
    }

    /// Validate service, mode and verified/approved peer provenance.
    pub fn validate(&self) -> CoreResult<()> {
        self.service.validate()?;
        self.mode.validate()?;
        if !self.peer.is_verified() || !self.peer.is_approved() {
            return Err(CoreError::auth_denied(
                "discovery offer requires a verified and explicitly approved peer",
            ));
        }
        Ok(())
    }

    /// Offered service name.
    pub const fn service(&self) -> &ServiceName {
        &self.service
    }

    /// Correlated discovery request identifier.
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Listener generation this offer belongs to.
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Verified and approved offering peer.
    pub const fn peer(&self) -> &VerifiedPeer {
        &self.peer
    }

    /// Offering device identifier.
    pub const fn device_id(&self) -> &DeviceId {
        self.peer.device_id()
    }

    /// Listener target port; never the target host.
    pub const fn port(&self) -> Port {
        self.port
    }

    /// Listener capacity mode.
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// Whether capacity is currently available for a new reservation.
    pub const fn available(&self) -> bool {
        self.available
    }
}

/// Outcome of resolving collected offers for one named service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryResolution {
    /// No verified offer matched the queried service and pin.
    Empty,
    /// Exactly one verified owner matched and can be reserved.
    Single(DiscoveryOffer),
    /// Several verified owners matched, including busy instances.
    Ambiguous {
        /// Queried service name.
        service: ServiceName,
        /// Sorted device identifiers of all matching owners.
        devices: Vec<DeviceId>,
    },
}

/// Offer book key that redacts the bound peer key fingerprint from `Debug`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct OfferKey {
    service: ServiceName,
    device: DeviceId,
    key_fingerprint: String,
}

impl fmt::Debug for OfferKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfferKey")
            .field("service", &self.service)
            .field("device", &self.device)
            .field("key_fingerprint", &"<redacted>")
            .finish()
    }
}

/// Bounded offer book for one discovery window.
///
/// Offers are keyed by service, device and bound peer key fingerprint so
/// distinct verified peers sharing a device identifier remain separate owners.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveryOffers {
    entries: BTreeMap<OfferKey, DiscoveryOffer>,
}

impl DiscoveryOffers {
    /// Create an empty offer book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of retained offers.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no offer is retained.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert a validated offer candidate.
    ///
    /// Untrusted, invalid and conflicting duplicates are ignored. A newer
    /// listener generation for the same service, device and peer key
    /// fingerprint replaces an older one; an older or equal-generation
    /// different offer never replaces it. The book retains at most
    /// [`MAX_DISCOVERY_OFFERS`] entries.
    pub fn insert(&mut self, offer: DiscoveryOffer) -> bool {
        if offer.validate().is_err() {
            return false;
        }
        let key = OfferKey {
            service: offer.service.clone(),
            device: offer.device_id().clone(),
            key_fingerprint: offer.peer().key_fingerprint().to_owned(),
        };
        if let Some(existing) = self.entries.get_mut(&key) {
            if offer.generation > existing.generation {
                *existing = offer;
                true
            } else {
                false
            }
        } else if self.entries.len() >= MAX_DISCOVERY_OFFERS {
            false
        } else {
            self.entries.insert(key, offer);
            true
        }
    }

    /// Drop all offers from a revoked device.
    pub fn remove_device(&mut self, device: &DeviceId) -> usize {
        let before = self.entries.len();
        self.entries.retain(|key, _| &key.device != device);
        before - self.entries.len()
    }

    /// Resolve one named service, optionally pinned to a single device.
    pub fn resolve(&self, service: &ServiceName, pinned: Option<&DeviceId>) -> DiscoveryResolution {
        let matching: Vec<&DiscoveryOffer> = self
            .entries
            .iter()
            .filter(|(key, _)| &key.service == service)
            .map(|(_, offer)| offer)
            .filter(|offer| pinned.is_none_or(|device| offer.device_id() == device))
            .collect();
        match matching.as_slice() {
            [] => DiscoveryResolution::Empty,
            [only] => DiscoveryResolution::Single((*only).clone()),
            _ => DiscoveryResolution::Ambiguous {
                service: service.clone(),
                devices: matching
                    .iter()
                    .map(|offer| offer.device_id().clone())
                    .collect(),
            },
        }
    }

    /// All offers for one service in deterministic device order.
    pub fn for_service(&self, service: &ServiceName) -> Vec<DiscoveryOffer> {
        self.entries
            .iter()
            .filter(|(key, _)| &key.service == service)
            .map(|(_, offer)| offer.clone())
            .collect()
    }

    /// All retained offers in deterministic `(service, device)` order.
    ///
    /// This hook backs discover-only and list reporting: list queries never
    /// require a reservation or a session.
    pub fn list(&self) -> Vec<DiscoveryOffer> {
        self.entries.values().cloned().collect()
    }
}

/// Discover-only query hook shared by `mxcat discover` adapters.
///
/// A `None` service is a list query and omits the service name on the wire.
/// It performs no reservation and creates no session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryQuery {
    service: Option<ServiceName>,
    peer: Option<DeviceId>,
    discovery_timeout: DurationMs,
    wait: DurationMs,
}

impl DiscoveryQuery {
    /// Query one named service.
    pub fn named(service: ServiceName, discovery_timeout: DurationMs) -> Self {
        Self {
            service: Some(service),
            peer: None,
            discovery_timeout,
            wait: DurationMs::ZERO,
        }
    }

    /// Query a list of all active services.
    pub fn list(discovery_timeout: DurationMs) -> Self {
        Self {
            service: None,
            peer: None,
            discovery_timeout,
            wait: DurationMs::ZERO,
        }
    }

    /// Pin one selected device, or clear the pin.
    pub fn with_peer(mut self, peer: Option<DeviceId>) -> Self {
        self.peer = peer;
        self
    }

    /// Set an optional bounded retry budget.
    pub fn with_wait(mut self, wait: DurationMs) -> Self {
        self.wait = wait;
        self
    }

    /// Validate the query timings.
    pub fn validate(&self) -> CoreResult<()> {
        if let Some(service) = &self.service {
            service.validate()?;
        }
        if let Some(peer) = &self.peer {
            peer.validate()?;
        }
        if self.discovery_timeout.is_zero() {
            return Err(CoreError::invalid_spec(
                "discovery timeout must be positive",
            ));
        }
        Ok(())
    }

    /// Optional service name; `None` selects list discovery.
    pub const fn service(&self) -> Option<&ServiceName> {
        self.service.as_ref()
    }

    /// Optional selected peer device.
    pub const fn peer(&self) -> Option<&DeviceId> {
        self.peer.as_ref()
    }

    /// Discovery collection window.
    pub const fn discovery_timeout(&self) -> DurationMs {
        self.discovery_timeout
    }

    /// Optional wait budget for one retry.
    pub const fn wait(&self) -> DurationMs {
        self.wait
    }
}

/// Deterministic bounded jitter for a busy retry round.
///
/// The same attempt identifier and retry index always produce the same
/// jitter in `0..=BUSY_RETRY_JITTER_MAX`.
pub fn busy_retry_jitter(attempt_id: &AttemptId, retry_index: u32) -> DurationMs {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in attempt_id.as_str().as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    for byte in retry_index.to_le_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let max = BUSY_RETRY_JITTER_MAX.as_millis();
    DurationMs::from_millis(hash % (max + 1))
}

/// Connect-side phase driven by discovery, reservation and busy waiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectPhase {
    /// Collecting verified offers until the current collection deadline.
    Discovering {
        /// Fresh request identifier for this discover round.
        request_id: RequestId,
        /// Monotonic collection deadline.
        deadline: Tick,
        /// Whether the single discovery retry was already used.
        retry_used: bool,
        /// Bounded accepted offers for this round.
        offers: DiscoveryOffers,
    },
    /// Waiting for a grant, busy or reject reply to one reservation.
    Reserving {
        /// Fresh request identifier for this reservation.
        request_id: RequestId,
        /// Selected verified offer.
        offer: DiscoveryOffer,
        /// Monotonic reply deadline bounded by discovery and wait budgets.
        deadline: Tick,
    },
    /// Waiting for the bounded busy retry deadline.
    WaitingBusy {
        /// Last reservation request identifier.
        request_id: RequestId,
        /// Selected verified offer.
        offer: DiscoveryOffer,
        /// Earliest monotonic time for the next fresh reservation.
        retry_at: Tick,
        /// Busy retries scheduled so far.
        retries: u32,
    },
}
