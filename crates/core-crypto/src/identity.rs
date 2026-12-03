//! Persistent Ed25519 device identity and signature verification.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use core_protocol::PeerId;
use ed25519_dalek::{
    Signature, Signer, SigningKey, VerifyingKey, SECRET_KEY_LENGTH, SIGNATURE_LENGTH,
};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use zeroize::Zeroize;

use crate::CryptoError;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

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
    /// new one atomically via temp-file + `sync_all` + `hard_link` if `path` does not exist yet.
    pub fn load_or_generate(path: &Path) -> Result<Self, CryptoError> {
        match fs::read(path) {
            Ok(bytes) => Self::decode_secret_bytes(bytes),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let parent = match path.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => {
                        fs::create_dir_all(parent)?;
                        parent
                    }
                    _ => Path::new("."),
                };

                let identity = Self::generate();
                let mut seed = identity.signing_key.to_bytes();

                let tmp_path = unique_temp_path(parent, path);
                let _cleanup = TempFileGuard(tmp_path.clone());

                let write_res = (|| -> Result<(), CryptoError> {
                    let mut tmp_file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&tmp_path)?;
                    tmp_file.write_all(&seed)?;
                    tmp_file.sync_all()?;
                    Ok(())
                })();
                seed.zeroize();
                write_res?;

                match fs::hard_link(&tmp_path, path) {
                    Ok(()) => Ok(identity),
                    Err(link_err) if link_err.kind() == ErrorKind::AlreadyExists => {
                        let bytes = fs::read(path)?;
                        Self::decode_secret_bytes(bytes)
                    }
                    Err(link_err) => Err(link_err.into()),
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

fn unique_temp_path(parent: &Path, target: &Path) -> PathBuf {
    let base = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("device_key");
    let pid = std::process::id();
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_suffix: u64 = rand::random();
    parent.join(format!(".{base}.{pid}.{seq}.{rand_suffix:016x}.tmp"))
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
