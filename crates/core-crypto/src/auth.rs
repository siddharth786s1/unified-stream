//! Host-side authentication policy supporting pairing PINs, Argon2id passwords, and TOTP 2FA.

use std::fmt;
use std::sync::{Arc, Mutex};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, ARGON2ID_IDENT};
use sha2::{Digest, Sha256};
use totp_rs::{Algorithm as TotpAlgorithm, Builder as TotpBuilder, Secret as TotpSecret, Totp};
use zeroize::Zeroize;

use crate::CryptoError;

/// Host authentication verifier enforced inside `host-service` over the E2EE tunnel.
///
/// Supports short pairing PINs, persistent Argon2id unattended password hashes, and
/// optional RFC 6238 TOTP 2FA verification with single-use step replay protection.
#[derive(Clone, Default)]
pub struct AuthPolicy {
    pairing_pin: Option<String>,
    unattended_password_hash: Option<String>,
    totp_secret: Option<TotpSecret>,
    last_totp_step: Arc<Mutex<Option<u64>>>,
}

impl AuthPolicy {
    /// Creates an empty [`AuthPolicy`] that rejects all credentials until a PIN or password hash
    /// is configured.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures a temporary or pairing PIN. An empty string clears the pairing PIN so empty
    /// PINs can never authenticate.
    pub fn with_pairing_pin(mut self, pin: impl Into<String>) -> Self {
        let pin = pin.into();
        self.set_pairing_pin(if pin.is_empty() { None } else { Some(pin) });
        self
    }

    /// Updates or clears the active pairing PIN in place.
    pub fn set_pairing_pin(&mut self, pin: Option<String>) {
        if let Some(existing) = &mut self.pairing_pin {
            existing.zeroize();
        }
        self.pairing_pin = pin.filter(|value| !value.is_empty());
    }

    /// Configures an Argon2id unattended password PHC hash after validating its format.
    pub fn with_password_hash(mut self, phc_hash: impl Into<String>) -> Result<Self, CryptoError> {
        let phc_hash = phc_hash.into();
        let parsed = PasswordHash::new(&phc_hash).map_err(|err| {
            CryptoError::AuthConfig(format!("invalid Argon2id PHC hash string: {err}"))
        })?;
        if parsed.algorithm != ARGON2ID_IDENT {
            return Err(CryptoError::AuthConfig(format!(
                "unsupported password hash algorithm '{}'; expected argon2id",
                parsed.algorithm
            )));
        }
        if let Some(existing) = &mut self.unattended_password_hash {
            existing.zeroize();
        }
        self.unattended_password_hash = Some(phc_hash);
        Ok(self)
    }

    /// Configures TOTP 2FA from raw secret bytes (must be at least 16 bytes / 128 bits).
    pub fn with_totp_secret_bytes(mut self, secret: Vec<u8>) -> Result<Self, CryptoError> {
        let secret = TotpSecret::from(secret);
        let _ = build_totp(&secret)?;
        self.totp_secret = Some(secret);
        self.last_totp_step = Arc::new(Mutex::new(None));
        Ok(self)
    }

    /// Configures TOTP 2FA from a Base32-encoded secret string.
    pub fn with_totp_base32(mut self, base32_secret: &str) -> Result<Self, CryptoError> {
        let secret = TotpSecret::try_from_base32(base32_secret)
            .map_err(|err| CryptoError::AuthConfig(format!("invalid Base32 TOTP secret: {err}")))?;
        let _ = build_totp(&secret)?;
        self.totp_secret = Some(secret);
        self.last_totp_step = Arc::new(Mutex::new(None));
        Ok(self)
    }

    /// Generates a new random 160-bit TOTP secret encoded as Base32.
    pub fn generate_totp_secret_base32() -> String {
        TotpSecret::generate().to_base32()
    }

    /// Hashes an unattended host password using Argon2id with a fresh random salt.
    pub fn hash_password(password: &str) -> Result<String, CryptoError> {
        if password.is_empty() {
            return Err(CryptoError::AuthConfig(
                "unattended password must not be empty".into(),
            ));
        }
        let hash = Argon2::default()
            .hash_password(password.as_bytes())
            .map_err(|err| CryptoError::AuthConfig(format!("argon2id hashing failed: {err}")))?;
        Ok(hash.to_string())
    }

    /// Returns `true` if TOTP 2FA is enabled on this policy.
    pub fn totp_enabled(&self) -> bool {
        self.totp_secret.is_some()
    }

    /// Returns `true` if either a pairing PIN or unattended password hash is configured.
    pub fn requires_pin_or_password(&self) -> bool {
        self.pairing_pin.is_some() || self.unattended_password_hash.is_some()
    }

    /// Verifies `candidate` against the configured pairing PIN or Argon2id password hash,
    /// plus `totp_code` whenever TOTP 2FA is enabled.
    ///
    /// Evaluates primary credentials (including Argon2id when configured) before checking the
    /// TOTP result so response timing cannot split password verification from 2FA validation,
    /// and consumes each accepted TOTP time-step at most once per RFC 6238 §5.2.
    pub fn verify_pin_or_password(&self, candidate: &str, totp_code: Option<&str>) -> bool {
        if candidate.is_empty() {
            return false;
        }

        let pin_matches = self
            .pairing_pin
            .as_deref()
            .is_some_and(|pin| !pin.is_empty() && constant_time_str_eq(pin, candidate));

        let password_matches = self.unattended_password_hash.as_deref().is_some_and(|raw| {
            let Ok(parsed) = PasswordHash::new(raw) else {
                return false;
            };
            if parsed.algorithm != ARGON2ID_IDENT {
                return false;
            }
            Argon2::default()
                .verify_password(candidate.as_bytes(), &parsed)
                .is_ok()
        });

        let primary_ok = pin_matches || password_matches;

        let Some(secret) = &self.totp_secret else {
            return primary_ok;
        };

        let matched_step = totp_code.and_then(|code| verify_totp_step(secret, code));
        let Some(step) = matched_step else {
            return false;
        };

        if !primary_ok {
            return false;
        }

        let mut last_step = self
            .last_totp_step
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if last_step.is_some_and(|prev| step <= prev) {
            return false;
        }
        *last_step = Some(step);
        true
    }
}

impl Drop for AuthPolicy {
    fn drop(&mut self) {
        if let Some(pin) = &mut self.pairing_pin {
            pin.zeroize();
        }
        if let Some(hash) = &mut self.unattended_password_hash {
            hash.zeroize();
        }
    }
}

impl fmt::Debug for AuthPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthPolicy")
            .field("has_pairing_pin", &self.pairing_pin.is_some())
            .field(
                "has_password_hash",
                &self.unattended_password_hash.is_some(),
            )
            .field("totp_enabled", &self.totp_secret.is_some())
            .finish()
    }
}

fn build_totp(secret: &TotpSecret) -> Result<Totp, CryptoError> {
    TotpBuilder::new()
        .with_algorithm(TotpAlgorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.clone())
        .build()
        .map_err(|err| CryptoError::AuthConfig(format!("invalid TOTP configuration: {err}")))
}

fn verify_totp_step(secret: &TotpSecret, code: &str) -> Option<u64> {
    let totp = build_totp(secret).ok()?;
    totp.check_current(code)
}

/// Compares two strings in constant time via their SHA-256 digests so neither byte content
/// nor length leaks via timing side channels.
fn constant_time_str_eq(expected: &str, candidate: &str) -> bool {
    let a = Sha256::digest(expected.as_bytes());
    let b = Sha256::digest(candidate.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}
