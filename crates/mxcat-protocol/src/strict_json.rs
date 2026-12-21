// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Strict JSON duplicate-key rejection shared by protocol decoders.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use zeroize::Zeroizing;

use crate::ProtocolError;

struct NoDuplicate;

impl<'de> Deserialize<'de> for NoDuplicate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NoDuplicateVisitor)
    }
}

struct NoDuplicateVisitor;

impl<'de> Visitor<'de> for NoDuplicateVisitor {
    type Value = NoDuplicate;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        let _value = Zeroizing::new(value);
        Ok(NoDuplicate)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicate)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        NoDuplicate::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while let Some(NoDuplicate) = seq.next_element::<NoDuplicate>()? {}
        Ok(NoDuplicate)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            let _: NoDuplicate = map.next_value()?;
        }
        Ok(NoDuplicate)
    }
}

/// Reject any JSON object in `bytes` that repeats a key.
///
/// The recursive scan runs before typed decoding so serde's last-value-wins
/// behavior cannot hide conflicting fields. Trailing data after the value is
/// rejected too.
pub fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<(), ProtocolError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    NoDuplicate::deserialize(&mut deserializer)
        .and_then(|_| deserializer.end())
        .map_err(|err| ProtocolError::MalformedJson(err.to_string()))
}
