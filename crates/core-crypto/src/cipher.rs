//! X25519 ephemeral key agreement and directional AES-256-GCM session encryption.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::cipher::consts::U12;
use aes_gcm::{Aes256Gcm, Nonce};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroize;

use crate::CryptoError;

const NONCE_LEN: usize = 12;
const COUNTER_PREFIX_LEN: usize = 8;
const TAG_LEN: usize = 16;
const CHANNEL_COUNT: usize = 256;

/// Directional AES-256-GCM session cipher established via ephemeral X25519 Diffie-Hellman.
///
/// Encrypts and authenticates multiplexed channel payloads using distinct TX/RX keys,
/// direction bytes, channel tags, and strictly monotonic per-channel 64-bit counters
/// encoded into a 96-bit AES-GCM nonce: `[dir: u8, channel: u8, 0u16, counter: u64 BE]`.
///
/// Ciphertext output layout is `[counter: 8B BE][aes_gcm_ciphertext_and_tag]`.
pub struct SessionCipher {
    tx_cipher: Aes256Gcm,
    rx_cipher: Aes256Gcm,
    tx_dir: u8,
    rx_dir: u8,
    tx_counters: Box<[u64; CHANNEL_COUNT]>,
    rx_next_counters: Box<[u64; CHANNEL_COUNT]>,
    rx_window_highest: Box<[u64; CHANNEL_COUNT]>,
    rx_window_bitmap: Box<[u64; CHANNEL_COUNT]>,
}

impl SessionCipher {
    /// Derives a bidirectional [`SessionCipher`] from `local_secret`, `remote_pub`, and `transcript`.
    ///
    /// Canonical ordering of `(local_pub, remote_pub)` assigns independent TX/RX keys and
    /// direction prefixes automatically so both peers can construct `SessionCipher` symmetrically
    /// without an explicit initiator flag, while still preventing reflection attacks.
    pub fn from_x25519(
        local_secret: EphemeralSecret,
        remote_pub: [u8; 32],
        transcript: &[u8],
    ) -> Result<Self, CryptoError> {
        let local_pub = X25519PublicKey::from(&local_secret).to_bytes();
        if local_pub == remote_pub {
            return Err(CryptoError::KeyExchange(
                "local and remote ephemeral keys must be distinct".into(),
            ));
        }

        let local_sends_zero_to_one = local_pub < remote_pub;
        let (pub_zero, pub_one) = if local_sends_zero_to_one {
            (local_pub, remote_pub)
        } else {
            (remote_pub, local_pub)
        };

        Self::derive_from_ordered_keys(
            local_secret,
            remote_pub,
            &pub_zero,
            &pub_one,
            transcript,
            local_sends_zero_to_one,
            b"sym",
        )
    }

    /// Derives a directional [`SessionCipher`] using an explicit `is_initiator` role flag.
    pub fn from_x25519_with_role(
        local_secret: EphemeralSecret,
        remote_pub: [u8; 32],
        transcript: &[u8],
        is_initiator: bool,
    ) -> Result<Self, CryptoError> {
        let local_pub = X25519PublicKey::from(&local_secret).to_bytes();
        if local_pub == remote_pub {
            return Err(CryptoError::KeyExchange(
                "local and remote ephemeral keys must be distinct".into(),
            ));
        }

        let (initiator_pub, responder_pub) = if is_initiator {
            (local_pub, remote_pub)
        } else {
            (remote_pub, local_pub)
        };

        Self::derive_from_ordered_keys(
            local_secret,
            remote_pub,
            &initiator_pub,
            &responder_pub,
            transcript,
            is_initiator,
            b"role",
        )
    }

    fn derive_from_ordered_keys(
        local_secret: EphemeralSecret,
        remote_pub: [u8; 32],
        pub_zero: &[u8; 32],
        pub_one: &[u8; 32],
        transcript: &[u8],
        local_sends_zero_to_one: bool,
        mode_tag: &[u8],
    ) -> Result<Self, CryptoError> {
        let shared = local_secret.diffie_hellman(&X25519PublicKey::from(remote_pub));
        if !shared.was_contributory() {
            return Err(CryptoError::KeyExchange(
                "non-contributory X25519 shared secret".into(),
            ));
        }

        let mut shared_bytes = shared.to_bytes();
        let mut key_zero_to_one = derive_directional_key(
            &shared_bytes,
            pub_zero,
            pub_one,
            transcript,
            mode_tag,
            b"dir:0->1",
        );
        let mut key_one_to_zero = derive_directional_key(
            &shared_bytes,
            pub_zero,
            pub_one,
            transcript,
            mode_tag,
            b"dir:1->0",
        );
        shared_bytes.zeroize();

        let (mut tx_key, tx_dir, mut rx_key, rx_dir) = if local_sends_zero_to_one {
            (key_zero_to_one, 0u8, key_one_to_zero, 1u8)
        } else {
            (key_one_to_zero, 1u8, key_zero_to_one, 0u8)
        };
        key_zero_to_one.zeroize();
        key_one_to_zero.zeroize();

        let tx_cipher = Aes256Gcm::new(&tx_key.into());
        let rx_cipher = Aes256Gcm::new(&rx_key.into());
        tx_key.zeroize();
        rx_key.zeroize();

        Ok(Self {
            tx_cipher,
            rx_cipher,
            tx_dir,
            rx_dir,
            tx_counters: Box::new([0u64; CHANNEL_COUNT]),
            rx_next_counters: Box::new([0u64; CHANNEL_COUNT]),
            rx_window_highest: Box::new([0u64; CHANNEL_COUNT]),
            rx_window_bitmap: Box::new([0u64; CHANNEL_COUNT]),
        })
    }

    fn build_nonce(dir: u8, channel: u8, counter: u64) -> Nonce<U12> {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[0] = dir;
        nonce[1] = channel;
        nonce[4..12].copy_from_slice(&counter.to_be_bytes());
        Nonce::from(nonce)
    }

    /// Encrypts `pt` on `channel` binding `aad` and embedding the monotonic 64-bit counter.
    pub fn encrypt(&mut self, channel: u8, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let counter = self.tx_counters[channel as usize];
        let next_counter = counter.checked_add(1).ok_or_else(|| {
            CryptoError::EncryptionFailed(format!(
                "monotonic nonce counter exhausted on channel {channel}"
            ))
        })?;

        let nonce = Self::build_nonce(self.tx_dir, channel, counter);
        let sealed = self
            .tx_cipher
            .encrypt(&nonce, Payload { msg: pt, aad })
            .map_err(|_| CryptoError::EncryptionFailed("AES-256-GCM encryption failed".into()))?;

        self.tx_counters[channel as usize] = next_counter;

        let mut out = Vec::with_capacity(COUNTER_PREFIX_LEN + sealed.len());
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Verifies and decrypts `ct` on `channel` with `aad`, enforcing strict per-channel
    /// nonce monotonicity after tag verification succeeds.
    pub fn decrypt(&mut self, channel: u8, aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ct.len() < COUNTER_PREFIX_LEN + TAG_LEN {
            return Err(CryptoError::DecryptionFailed(format!(
                "ciphertext truncated: expected at least {} bytes, got {}",
                COUNTER_PREFIX_LEN + TAG_LEN,
                ct.len()
            )));
        }

        let mut counter_bytes = [0u8; COUNTER_PREFIX_LEN];
        counter_bytes.copy_from_slice(&ct[..COUNTER_PREFIX_LEN]);
        let counter = u64::from_be_bytes(counter_bytes);

        let nonce = Self::build_nonce(self.rx_dir, channel, counter);
        let plaintext = self
            .rx_cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct[COUNTER_PREFIX_LEN..],
                    aad,
                },
            )
            .map_err(|_| {
                CryptoError::DecryptionFailed("AES-256-GCM authentication failed".into())
            })?;

        let expected_min = self.rx_next_counters[channel as usize];
        if counter < expected_min {
            return Err(CryptoError::ReplayOrOutOfOrder {
                channel,
                expected_min,
                received: counter,
            });
        }

        let next_expected = counter.checked_add(1).ok_or_else(|| {
            CryptoError::DecryptionFailed(format!("nonce counter overflow on channel {channel}"))
        })?;
        self.rx_next_counters[channel as usize] = next_expected;

        Ok(plaintext)
    }

    /// Verifies and decrypts `ct` on `channel` with `aad`, enforcing a 64-packet sliding
    /// anti-replay window after tag verification succeeds (for unordered UDP datagrams).
    pub fn decrypt_windowed(
        &mut self,
        channel: u8,
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if ct.len() < COUNTER_PREFIX_LEN + TAG_LEN {
            return Err(CryptoError::DecryptionFailed(format!(
                "ciphertext truncated: expected at least {} bytes, got {}",
                COUNTER_PREFIX_LEN + TAG_LEN,
                ct.len()
            )));
        }

        let mut counter_bytes = [0u8; COUNTER_PREFIX_LEN];
        counter_bytes.copy_from_slice(&ct[..COUNTER_PREFIX_LEN]);
        let counter = u64::from_be_bytes(counter_bytes);

        let nonce = Self::build_nonce(self.rx_dir, channel, counter);
        let plaintext = self
            .rx_cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct[COUNTER_PREFIX_LEN..],
                    aad,
                },
            )
            .map_err(|_| {
                CryptoError::DecryptionFailed("AES-256-GCM authentication failed".into())
            })?;

        let ch = channel as usize;
        let highest = self.rx_window_highest[ch];
        let bitmap = self.rx_window_bitmap[ch];
        if counter > highest {
            let shift = counter - highest;
            self.rx_window_bitmap[ch] = if shift >= 64 {
                1u64
            } else {
                (bitmap << shift) | 1u64
            };
            self.rx_window_highest[ch] = counter;
        } else {
            let diff = highest - counter;
            if diff >= 64 || ((bitmap >> diff) & 1) != 0 {
                return Err(CryptoError::ReplayOrOutOfOrder {
                    channel,
                    expected_min: highest.saturating_sub(63),
                    received: counter,
                });
            }
            self.rx_window_bitmap[ch] = bitmap | (1u64 << diff);
        }

        Ok(plaintext)
    }
}

impl fmt::Debug for SessionCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCipher")
            .field("tx_dir", &self.tx_dir)
            .field("rx_dir", &self.rx_dir)
            .finish_non_exhaustive()
    }
}

fn derive_directional_key(
    shared_secret: &[u8; 32],
    pub_zero: &[u8; 32],
    pub_one: &[u8; 32],
    transcript: &[u8],
    mode_tag: &[u8],
    dir_label: &[u8; 8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"unified-stream:x25519-aes256gcm:v1");
    hasher.update((mode_tag.len() as u64).to_be_bytes());
    hasher.update(mode_tag);
    hasher.update(dir_label);
    hasher.update(shared_secret);
    hasher.update(pub_zero);
    hasher.update(pub_one);
    hasher.update((transcript.len() as u64).to_be_bytes());
    hasher.update(transcript);
    hasher.finalize().into()
}
