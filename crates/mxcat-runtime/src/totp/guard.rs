// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Non-feature-gated listener metadata guard.
//!
//! The binding marker and rollback anchor are nonsecret files under the
//! config directory. Even builds without `totp-v1` and local-signaling paths
//! must inspect them before accepting a listener, so a missing policy record
//! or a downgrade cannot bypass a persisted TOTP binding.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::{TOTP_VAULT_SCHEMA_VERSION, TotpRuntimeError};
use crate::store::{ProfilePaths, validate_private_file};

const ANCHOR_DIR: &str = "totp-anchors";
const MARKER_SCHEMA_VERSION: u32 = 1;
const BACKEND_MARKER_SCHEMA_VERSION: u32 = 1;
const BACKEND_KEYRING: &str = "keyring";
const MAX_METADATA_BYTES: u64 = 1024 * 1024;

/// Result of validating listener metadata before policy mutation or acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListenerMetadataGuard {
    /// Any persisted TOTP vault, anchor, binding marker or backend marker exists.
    pub(crate) initialized: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorFileMetadata {
    schema_version: u32,
    installation_id: String,
    data_generation: u64,
    #[allow(dead_code)]
    wrapped_generation: u64,
    #[allow(dead_code)]
    proof: serde_json::Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingMarker {
    schema_version: u32,
    services: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackendMarker {
    schema_version: u32,
    backend: String,
}

fn anchor_root(paths: &ProfilePaths) -> &Path {
    paths
        .config_path
        .parent()
        .unwrap_or(paths.state_root.as_path())
}

fn anchor_path(paths: &ProfilePaths) -> PathBuf {
    anchor_root(paths)
        .join(ANCHOR_DIR)
        .join(format!("{}.anchor", paths.profile))
}

fn marker_path(anchor_path: &Path) -> PathBuf {
    anchor_path.with_extension("bindings")
}

fn backend_marker_path(anchor_path: &Path) -> PathBuf {
    anchor_path.with_extension("backend")
}

fn read_private_file(path: &Path) -> Result<Option<Vec<u8>>, TotpRuntimeError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(TotpRuntimeError::Storage),
    };
    validate_private_file(&meta).map_err(|_| TotpRuntimeError::Storage)?;
    if meta.len() > MAX_METADATA_BYTES {
        return Err(TotpRuntimeError::Storage);
    }
    Ok(Some(fs::read(path).map_err(|_| TotpRuntimeError::Storage)?))
}

fn load_anchor_metadata(path: &Path) -> Result<Option<AnchorFileMetadata>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(path)? else {
        return Ok(None);
    };
    let anchor: AnchorFileMetadata =
        serde_json::from_slice(&bytes).map_err(|_| TotpRuntimeError::Storage)?;
    if anchor.schema_version != TOTP_VAULT_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    if anchor.data_generation == 0
        || anchor.installation_id.len() != 32
        || mxcat_core::TotpInstallationId::new(&anchor.installation_id).is_err()
    {
        return Err(TotpRuntimeError::Storage);
    }
    Ok(Some(anchor))
}

fn load_binding_marker(path: &Path) -> Result<Option<BindingMarker>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(path)? else {
        return Ok(None);
    };
    let marker: BindingMarker =
        serde_json::from_slice(&bytes).map_err(|_| TotpRuntimeError::Storage)?;
    if marker.schema_version != MARKER_SCHEMA_VERSION {
        return Err(TotpRuntimeError::Incompatible);
    }
    let mut seen = BTreeSet::new();
    for service in &marker.services {
        mxcat_core::ServiceName::new(service).map_err(|_| TotpRuntimeError::Storage)?;
        if !seen.insert(service.as_str()) {
            return Err(TotpRuntimeError::Storage);
        }
    }
    Ok(Some(marker))
}

fn load_backend_marker(path: &Path) -> Result<Option<BackendMarker>, TotpRuntimeError> {
    let Some(bytes) = read_private_file(path)? else {
        return Ok(None);
    };
    let marker: BackendMarker =
        serde_json::from_slice(&bytes).map_err(|_| TotpRuntimeError::Storage)?;
    if marker.schema_version != BACKEND_MARKER_SCHEMA_VERSION || marker.backend != BACKEND_KEYRING {
        return Err(TotpRuntimeError::Incompatible);
    }
    Ok(Some(marker))
}

/// Validate the external TOTP marker/anchor/backend metadata for one service.
///
/// A marker naming the service, unreadable or inconsistent metadata, or a
/// marker without its anchor fails closed. Callers must run this before
/// writing a `device-v1` policy record or accepting a local listener.
pub(crate) fn guard_listener_metadata(
    paths: &ProfilePaths,
    service: &str,
) -> Result<ListenerMetadataGuard, TotpRuntimeError> {
    mxcat_core::ServiceName::new(service).map_err(|_| TotpRuntimeError::InvalidRequest)?;
    let anchor_path = anchor_path(paths);
    let marker = load_binding_marker(&marker_path(&anchor_path))?;
    let anchor = load_anchor_metadata(&anchor_path)?;
    let backend = load_backend_marker(&backend_marker_path(&anchor_path))?;

    if marker.is_some() != anchor.is_some() {
        return Err(TotpRuntimeError::Incompatible);
    }
    if let Some(marker) = &marker
        && marker.services.iter().any(|item| item == service)
    {
        return Err(TotpRuntimeError::Incompatible);
    }
    Ok(ListenerMetadataGuard {
        initialized: marker.is_some() || anchor.is_some() || backend.is_some(),
    })
}
