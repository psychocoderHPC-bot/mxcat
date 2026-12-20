// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Build and link feasibility probe for the pinned Matrix and WebRTC backends.
//!
//! Default workspace builds keep the `backends` feature off so the probe adds
//! no native dependencies to ordinary checks. Enabling `backends` pulls the
//! workspace `matrix-sdk` and `webrtc` declarations (including their pinned
//! feature sets) into the crate and references API paths that force the
//! native crypto and SQLite libraries to compile, link and initialize.

#![forbid(unsafe_code)]

/// Whether the backend probe is compiled into this build.
pub const BACKENDS_ENABLED: bool = cfg!(feature = "backends");

#[cfg(feature = "backends")]
pub mod probe {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use matrix_sdk::ruma::events::{AnyToDeviceEventContent, ToDeviceEventType};
    use matrix_sdk::ruma::serde::Raw;
    use matrix_sdk::ruma::to_device::DeviceIdOrAllDevices;
    use matrix_sdk::ruma::{OwnedDeviceId, OwnedUserId};
    use matrix_sdk::{Client, ToDeviceMessage};
    use webrtc::peer_connection::{
        MediaEngine, PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler,
        RTCConfigurationBuilder, Registry, register_default_interceptors,
    };

    /// Minimal event handler for the probe peer connection.
    #[derive(Debug)]
    struct ProbeHandler;

    impl PeerConnectionEventHandler for ProbeHandler {}

    /// Summary of a completed backend initialization probe.
    #[derive(Debug)]
    pub struct ProbeReport {
        /// Temporary SQLite store path used by the Matrix client.
        pub sqlite_path: PathBuf,
        /// Homeserver URL reported by the Matrix client.
        pub homeserver: String,
        /// Number of rooms reported by the freshly built Matrix client.
        pub room_count: usize,
        /// Data-channel send-buffer limit configured on the peer connection.
        pub data_channel_send_buffer_limit: usize,
        /// Whether the probe created an SDP offer and local description.
        pub offer_created: bool,
        /// Identifier reported for the newly created control data channel.
        pub data_channel_id: String,
    }

    impl ProbeReport {
        /// Render a one-line machine-friendly summary for build logs.
        pub fn summary(&self) -> String {
            format!(
                "matrix-sdk client homeserver={} rooms={} sqlite_path={}; \
                 webrtc peer connect offer_created={} send_buffer_limit={} channel_id={}",
                self.homeserver,
                self.room_count,
                self.sqlite_path.display(),
                self.offer_created,
                self.data_channel_send_buffer_limit,
                self.data_channel_id,
            )
        }
    }

    /// Compile-time reference to the `experimental-send-custom-to-device` API.
    ///
    /// The function is not on the execution path of the link probe. Its body
    /// fails to compile if the pinned `matrix-sdk` removes the feature or
    /// changes the encrypted to-device send signature.
    #[allow(dead_code)]
    async fn custom_to_device_compile_reference(
        client: &Client,
        event_type: &ToDeviceEventType,
        recipients: BTreeMap<OwnedUserId, Vec<DeviceIdOrAllDevices>>,
        content: Raw<AnyToDeviceEventContent>,
    ) -> matrix_sdk::Result<BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>> {
        let _message_type: Option<ToDeviceMessage> = None;
        client
            .send_encrypted_to_device(event_type, recipients, content)
            .await
    }

    fn temporary_store_path() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        std::env::temp_dir().join(format!("mxcat-feasibility-{}-{nanos}", std::process::id()))
    }

    fn create_private_store(path: &Path) -> std::io::Result<()> {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)
    }

    struct TempStore {
        path: PathBuf,
    }

    impl TempStore {
        fn create() -> Result<Self, String> {
            let path = temporary_store_path();
            create_private_store(&path)
                .map_err(|error| format!("create sqlite probe directory: {error}"))?;
            Ok(Self { path })
        }
    }

    impl Drop for TempStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    async fn matrix_probe() -> Result<(TempStore, String, usize), String> {
        let store = TempStore::create()?;
        let client = Client::builder()
            .homeserver_url("https://example.invalid")
            .sqlite_store(&store.path, None)
            .build()
            .await
            .map_err(|error| format!("build matrix-sdk client: {error}"))?;

        let homeserver = client.homeserver().to_string();
        let room_count = client.rooms().len();
        // Touch the encryption handle so the e2e-encryption feature is
        // exercised by the probe, not only by the compiler.
        let _encryption = client.encryption();
        drop(client);

        Ok((store, homeserver, room_count))
    }

    async fn webrtc_probe() -> Result<(usize, bool, String), String> {
        let runtime = webrtc::runtime::default_runtime()
            .ok_or_else(|| "webrtc returned no default runtime".to_owned())?;

        let mut media_engine = MediaEngine::default();
        media_engine
            .register_default_codecs()
            .map_err(|error| format!("register default codecs: {error}"))?;
        let registry = Registry::new();
        let registry = register_default_interceptors(registry, &mut media_engine)
            .map_err(|error| format!("register default interceptors: {error}"))?;
        let configuration = RTCConfigurationBuilder::new().build();

        let send_buffer_limit = 128 * 1024;
        let peer_connection = PeerConnectionBuilder::new()
            .with_configuration(configuration)
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .with_handler(Arc::new(ProbeHandler))
            .with_runtime(runtime)
            .with_data_channel_send_buffer_limit(send_buffer_limit)
            .with_udp_addrs(vec!["127.0.0.1:0"])
            .build()
            .await
            .map_err(|error| format!("build webrtc peer connection: {error}"))?;

        let data_channel = peer_connection
            .create_data_channel("mxcat.v1.control", None)
            .await
            .map_err(|error| format!("create control data channel: {error}"))?;
        let data_channel_id = format!("{:?}", data_channel.id());

        let offer = peer_connection
            .create_offer(None)
            .await
            .map_err(|error| format!("create SDP offer: {error}"))?;
        let offer_created = !offer.sdp.is_empty();
        peer_connection
            .set_local_description(offer)
            .await
            .map_err(|error| format!("set local SDP description: {error}"))?;
        peer_connection
            .close()
            .await
            .map_err(|error| format!("close webrtc peer connection: {error}"))?;

        Ok((send_buffer_limit, offer_created, data_channel_id))
    }

    /// Compile, link, and initialize both pinned backends without network I/O.
    pub async fn run() -> Result<ProbeReport, String> {
        let (store, homeserver, room_count) = matrix_probe().await?;
        let (data_channel_send_buffer_limit, offer_created, data_channel_id) =
            webrtc_probe().await?;

        let sqlite_path = store.path.clone();
        drop(store);

        Ok(ProbeReport {
            sqlite_path,
            homeserver,
            room_count,
            data_channel_send_buffer_limit,
            offer_created,
            data_channel_id,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::{TempStore, run};

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn links_and_initializes_pinned_backends() {
            let report = run().await.expect("backend feasibility probe");
            assert!(report.homeserver.contains("example.invalid"));
            assert_eq!(report.room_count, 0);
            assert_eq!(report.data_channel_send_buffer_limit, 128 * 1024);
            assert!(report.offer_created);
            assert!(
                !report.sqlite_path.exists(),
                "temporary sqlite store must be removed after a successful probe"
            );
        }

        #[test]
        fn temporary_store_is_private_and_removed_on_error() {
            let store = TempStore::create().expect("create temporary store");
            assert!(store.path.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&store.path)
                    .expect("temporary store metadata")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o700, "temporary store must be created privately");
            }
            let store_path = store.path.clone();

            fn fail_with_store(_store: TempStore) -> Result<(), String> {
                Err("injected probe failure".to_owned())
            }

            let outcome = fail_with_store(store);
            assert!(outcome.is_err());
            assert!(
                !store_path.exists(),
                "temporary sqlite store must be removed on an error path"
            );
        }
    }
}
