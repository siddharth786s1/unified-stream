//! Persistent Ed25519 device identity and signature verification.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use core_protocol::PeerId;
use ed25519_dalek::{
    Signature, Signer, SigningKey, VerifyingKey, SECRET_KEY_LENGTH, SIGNATURE_LENGTH,
};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use zeroize::Zeroize;

use crate::CryptoError;

/// Persistent Ed25519 device identity used for host registration, signaling, and peer trust.
#[derive(Clone)]
pub struct DeviceIdentity {
    signing_key: SigningKey,
}

impl DeviceIdentity {
    /// Generates a fresh Ed25519 [`DeviceIdentity`] using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut csprng = UnwrapErr(SysRng);
        Self {
            signing_key: SigningKey::generate(&mut csprng),
        }
    }

    /// Constructs a [`DeviceIdentity`] from a 32-byte Ed25519 secret seed.
    pub fn from_secret_bytes(secret: &[u8; SECRET_KEY_LENGTH]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    /// Loads an existing 32-byte Ed25519 identity key from `path`, or generates and persists a
    /// new one if `path` does not exist yet.
    pub fn load_or_generate(path: &Path) -> Result<Self, CryptoError> {
        match fs::read(path) {
            Ok(bytes) => Self::decode_secret_bytes(bytes),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }

                let identity = Self::generate();
                let mut seed = identity.signing_key.to_bytes();

                match OpenOptions::new().write(true).create_new(true).open(path) {
                    Ok(mut file) => {
                        let write_res = (|| {
                            file.write_all(&seed)?;
                            file.sync_all()
                        })();
                        seed.zeroize();
                        if let Err(io_err) = write_res {
                            let _ = fs::remove_file(path);
                            return Err(io_err.into());
                        }
                        Ok(identity)
                    }
                    Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                        seed.zeroize();
                        let bytes = fs::read(path)?;
                        Self::decode_secret_bytes(bytes)
                    }
                    Err(create_err) => {
                        seed.zeroize();
                        Err(create_err.into())
                    }
                }
            }
            Err(err) => Err(err.into()),
        }
    }

    fn decode_secret_bytes(mut bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if bytes.len() != SECRET_KEY_LENGTH {
            let actual = bytes.len();
            bytes.zeroize();
            return Err(CryptoError::InvalidKeyFormat(format!(
                "expected {SECRET_KEY_LENGTH}-byte Ed25519 seed, got {actual} bytes"
            )));
        }

        let mut seed = [0u8; SECRET_KEY_LENGTH];
        seed.copy_from_slice(&bytes);
        bytes.zeroize();

        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self { signing_key })
    }

    /// Returns the 32-byte Ed25519 public key.
    pub fn pubkey_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns the deterministic `"0021-XXXXXX"` fallback [`PeerId`] derived from this public key.
    pub fn peer_id(&self) -> PeerId {
        PeerId::from_pubkey(&self.pubkey_bytes())
    }

    /// Signs `msg` with this device's Ed25519 private key.
    pub fn sign(&self, msg: &[u8]) -> [u8; SIGNATURE_LENGTH] {
        let signature: Signature = self.signing_key.sign(msg);
        signature.to_bytes()
    }
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("peer_id", &self.peer_id())
            .field("pubkey", &self.pubkey_bytes())
            .finish_non_exhaustive()
    }
}

/// Strictly verifies an Ed25519 signature (`sig`) over `msg` against `pubkey`,
/// rejecting small-order public keys and malleable signatures.
pub fn verify_signature(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let signature = Signature::from_bytes(sig);
    verifying_key.verify_strict(msg, &signature).is_ok()
}
