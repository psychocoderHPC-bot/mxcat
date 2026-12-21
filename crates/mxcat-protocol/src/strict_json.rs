// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Strict JSON duplicate-key rejection shared by protocol decoders.

use std::collections::BTreeSet;

use crate::ProtocolError;

/// Maximum JSON nesting depth accepted by the duplicate-key scan. Matches the
/// typed `serde_json` decoder limit so both passes agree on accepted inputs.
const MAX_JSON_DEPTH: usize = 128;

struct DuplicateKeyScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> DuplicateKeyScanner<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn malformed(message: &str) -> ProtocolError {
        ProtocolError::MalformedJson(message.to_owned())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn scan(mut self) -> Result<(), ProtocolError> {
        self.skip_ws();
        self.scan_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(Self::malformed("trailing characters"));
        }
        Ok(())
    }

    fn scan_value(&mut self, depth: usize) -> Result<(), ProtocolError> {
        if depth > MAX_JSON_DEPTH {
            return Err(Self::malformed("recursion limit exceeded"));
        }
        match self.peek() {
            Some(b'{') => self.scan_object(depth + 1),
            Some(b'[') => self.scan_array(depth + 1),
            Some(b'"') => self.skip_string(),
            Some(_) => self.skip_scalar(),
            None => Err(Self::malformed("unexpected end of JSON input")),
        }
    }

    fn skip_string(&mut self) -> Result<(), ProtocolError> {
        if self.peek() != Some(b'"') {
            return Err(Self::malformed("expected string"));
        }
        self.pos += 1;
        while let Some(byte) = self.peek() {
            self.pos += 1;
            match byte {
                b'"' => return Ok(()),
                b'\\' => {
                    let Some(escape) = self.peek() else {
                        return Err(Self::malformed("unterminated escape sequence"));
                    };
                    self.pos += 1;
                    if escape == b'u' {
                        if self.bytes.len().saturating_sub(self.pos) < 4 {
                            return Err(Self::malformed("unterminated unicode escape"));
                        }
                        self.pos += 4;
                    }
                }
                _ => {}
            }
        }
        Err(Self::malformed("unterminated string"))
    }

    fn scan_key(&mut self) -> Result<String, ProtocolError> {
        let start = self.pos;
        self.skip_string()?;
        let token = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| Self::malformed("invalid UTF-8 in object key"))?;
        if token.as_bytes().contains(&b'\\') {
            serde_json::from_str::<String>(token)
                .map_err(|err| ProtocolError::MalformedJson(err.to_string()))
        } else {
            Ok(token[1..token.len().saturating_sub(1)].to_owned())
        }
    }

    fn skip_scalar(&mut self) -> Result<(), ProtocolError> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}') {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(Self::malformed("expected JSON value"));
        }
        Ok(())
    }

    fn scan_object(&mut self, depth: usize) -> Result<(), ProtocolError> {
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut seen = BTreeSet::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(Self::malformed("expected object key"));
            }
            let key = self.scan_key()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(Self::malformed("expected colon after object key"));
            }
            self.pos += 1;
            self.skip_ws();
            if !seen.insert(key) {
                return Err(Self::malformed("duplicate JSON key"));
            }
            self.scan_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(Self::malformed("expected comma or closing brace")),
            }
        }
    }

    fn scan_array(&mut self, depth: usize) -> Result<(), ProtocolError> {
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            self.scan_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(Self::malformed("expected comma or closing bracket")),
            }
        }
    }
}

/// Reject any JSON object in `bytes` that repeats a key.
///
/// `serde_json`'s raw-value validator checks syntax while skipping string
/// payloads without decoding them, so sensitive string values never enter a
/// decoded scratch buffer during this recursive scan. Keys are decoded only to
/// detect repeated names; values are traversed as raw tokens.
///
/// The recursive scan runs before typed decoding so serde's last-value-wins
/// behavior cannot hide conflicting fields. Trailing data after the value is
/// rejected too.
pub fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<(), ProtocolError> {
    let raw: &serde_json::value::RawValue = serde_json::from_slice(bytes)
        .map_err(|err| ProtocolError::MalformedJson(err.to_string()))?;
    DuplicateKeyScanner::new(raw.get()).scan()
}
