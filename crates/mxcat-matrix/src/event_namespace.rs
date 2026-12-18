// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Canonical Matrix custom event namespace and event types for protocol v1.
//!
//! Design section 4.4 requires an application-owned reverse-DNS prefix before
//! release and leaves the exact name to the owner. This release adopts the
//! controller institutional reverse-DNS namespace `de.hzdr.mxcat.v1`. The
//! resulting wire strings are fixed for protocol v1 and are not
//! user-configurable: changing them is wire-incompatible and requires a new
//! protocol major version or explicit compatibility handling.

macro_rules! define_event_namespace {
    ($namespace:literal) => {
        /// Application-owned reverse-DNS event namespace for protocol v1.
        pub const EVENT_NAMESPACE: &str = $namespace;
        /// Custom event type for protocol signaling.
        pub const EVENT_TYPE_SIGNAL: &str = concat!($namespace, ".signal");
        /// Custom event type for delegated enrollment.
        pub const EVENT_TYPE_ENROLLMENT: &str = concat!($namespace, ".enrollment");
    };
}

define_event_namespace!("de.hzdr.mxcat.v1");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signaling::EventFamily;

    #[test]
    fn canonical_release_namespace_and_event_types_are_stable() {
        assert_eq!(EVENT_NAMESPACE, "de.hzdr.mxcat.v1");
        assert_eq!(EVENT_TYPE_SIGNAL, "de.hzdr.mxcat.v1.signal");
        assert_eq!(EVENT_TYPE_ENROLLMENT, "de.hzdr.mxcat.v1.enrollment");
        assert_eq!(
            EventFamily::from_event_type(EVENT_TYPE_SIGNAL),
            Some(EventFamily::Protocol)
        );
        assert_eq!(
            EventFamily::from_event_type(EVENT_TYPE_ENROLLMENT),
            Some(EventFamily::Enrollment)
        );
    }

    #[test]
    fn release_namespace_rejects_placeholder_regression() {
        assert!(EVENT_NAMESPACE.starts_with("de.hzdr.mxcat."));
        assert!(!EVENT_NAMESPACE.contains("org.example"));
        assert!(!EVENT_NAMESPACE.contains("example"));
        assert!(!EVENT_TYPE_SIGNAL.contains("org.example"));
        assert!(!EVENT_TYPE_ENROLLMENT.contains("org.example"));
        let retired = ["org", "example", "mxcat", "v1"].join(".");
        assert_eq!(
            EventFamily::from_event_type(&format!("{retired}.signal")),
            None
        );
        assert_eq!(
            EventFamily::from_event_type(&format!("{retired}.enrollment")),
            None
        );
    }
}
