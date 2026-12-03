use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::ProtocolError;

/// Canonical Peer ID identifying a host on LAN or `signal-relay`.
///
/// Defaults to `"0021"` and falls back to a deterministic `"0021-XXXXXX"`
/// suffix derived from `SHA-256(ed25519_pubkey)` when `"0021"` is already
/// registered to a different host key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(String);

impl PeerId {
    /// Default literal Peer ID.
    pub const DEFAULT_LITERAL: &'static str = "0021";

    /// Required prefix for deterministic fallback Peer IDs.
    pub const FALLBACK_PREFIX: &'static str = "0021-";

    /// Number of characters in the fallback suffix (`XXXXXX`).
    pub const SUFFIX_LEN: usize = 6;

    /// Returns the default literal `"0021"` Peer ID.
    pub fn default_literal() -> Self {
        Self(Self::DEFAULT_LITERAL.to_owned())
    }

    /// Deterministically derives a `"0021-XXXXXX"` Peer ID from an Ed25519 public key.
    pub fn from_pubkey(pubkey: &[u8; 32]) -> Self {
        let digest = Sha256::digest(pubkey);
        Self(format!(
            "{}{:02X}{:02X}{:02X}",
            Self::FALLBACK_PREFIX,
            digest[0],
            digest[1],
            digest[2]
        ))
    }

    /// Validates `"0021"` or `"0021-XXXXXX"` (6 ASCII alphanumeric characters) and
    /// normalizes lowercase ASCII letters in the suffix to uppercase.
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        if raw == Self::DEFAULT_LITERAL {
            return Ok(Self::default_literal());
        }
        if let Some(suffix) = raw.strip_prefix(Self::FALLBACK_PREFIX) {
            if suffix.len() == Self::SUFFIX_LEN && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Ok(Self(format!(
                    "{}{}",
                    Self::FALLBACK_PREFIX,
                    suffix.to_ascii_uppercase()
                )));
            }
        }
        Err(ProtocolError::InvalidPeerId(raw.to_owned()))
    }

    /// Returns the canonical Peer ID string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if this Peer ID is the default literal `"0021"`.
    pub fn is_default_literal(&self) -> bool {
        self.0 == Self::DEFAULT_LITERAL
    }
}

impl Default for PeerId {
    fn default() -> Self {
        Self::default_literal()
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for PeerId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for PeerId {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for PeerId {
    type Error = ProtocolError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for PeerId {
    type Error = ProtocolError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl Serialize for PeerId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PeerId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}
