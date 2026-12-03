use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not, Sub, SubAssign};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Per-peer capability bitmask enforced by `host-service` and `host-agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PermissionFlags(u32);

impl PermissionFlags {
    pub const NONE: Self = Self(0);
    pub const VIEW_SCREEN: Self = Self(1 << 0);
    pub const MOUSE_KEYBOARD: Self = Self(1 << 1);
    pub const GAMEPAD: Self = Self(1 << 2);
    pub const CLIPBOARD: Self = Self(1 << 3);
    pub const POWER_UAC: Self = Self(1 << 4);
    pub const ALL: Self = Self(
        Self::VIEW_SCREEN.0
            | Self::MOUSE_KEYBOARD.0
            | Self::GAMEPAD.0
            | Self::CLIPBOARD.0
            | Self::POWER_UAC.0,
    );

    /// Returns an empty permission set.
    pub const fn empty() -> Self {
        Self::NONE
    }

    /// Returns a permission set with all defined capabilities enabled.
    pub const fn all() -> Self {
        Self::ALL
    }

    /// Returns the raw `u32` bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Constructs flags from raw bits if no unknown bits are set.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL.0) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Constructs flags from raw bits, masking off any unknown bits.
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Returns `true` if no permissions are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are present in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if any bit in `other` is present in `self`.
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Enables all bits in `other`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Disables all bits in `other`.
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    /// Enables or disables all bits in `other` according to `value`.
    pub fn set(&mut self, other: Self, value: bool) {
        if value {
            self.insert(other);
        } else {
            self.remove(other);
        }
    }
}

impl BitOr for PermissionFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for PermissionFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for PermissionFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for PermissionFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Sub for PermissionFlags {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        Self(self.0 & !rhs.0)
    }
}

impl SubAssign for PermissionFlags {
    fn sub_assign(&mut self, rhs: Self) {
        self.0 &= !rhs.0;
    }
}

impl Not for PermissionFlags {
    type Output = Self;

    fn not(self) -> Self::Output {
        Self(!self.0 & Self::ALL.0)
    }
}

impl Serialize for PermissionFlags {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(self.0)
    }
}

impl<'de> Deserialize<'de> for PermissionFlags {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u32::deserialize(deserializer)?;
        Self::from_bits(raw).ok_or_else(|| {
            serde::de::Error::custom(format!("invalid permission flags bitmask: {raw:#x}"))
        })
    }
}

/// Errors produced when acquiring the exclusive 1:1 host session lock.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionError {
    /// Host already has an active remote peer session.
    #[error("host already has an active 1:1 session")]
    HostBusy,
}

/// Exclusive 1:1 host session lock ensuring at most one active remote client at a time.
#[derive(Debug, Clone, Default)]
pub struct SessionLock {
    active_peer: Arc<Mutex<Option<[u8; 32]>>>,
}

impl SessionLock {
    /// Creates an unlocked [`SessionLock`].
    pub fn new() -> Self {
        Self {
            active_peer: Arc::new(Mutex::new(None)),
        }
    }

    /// Attempts to claim the exclusive 1:1 session slot for `peer_pubkey`.
    ///
    /// Returns [`SessionError::HostBusy`] if another (or the same) session guard
    /// is already active.
    pub fn try_acquire(&self, peer_pubkey: [u8; 32]) -> Result<SessionGuard, SessionError> {
        let mut guard = lock_resilient(&self.active_peer);
        if guard.is_some() {
            return Err(SessionError::HostBusy);
        }
        *guard = Some(peer_pubkey);
        Ok(SessionGuard {
            lock: Arc::clone(&self.active_peer),
            peer_pubkey,
        })
    }

    /// Returns the currently active peer public key, if a session is in progress.
    pub fn active_peer(&self) -> Option<[u8; 32]> {
        *lock_resilient(&self.active_peer)
    }

    /// Returns `true` when an active 1:1 session holds the lock.
    pub fn is_locked(&self) -> bool {
        self.active_peer().is_some()
    }
}

/// RAII guard that owns the active 1:1 session slot and releases it on [`Drop`].
#[must_use = "dropping SessionGuard immediately releases the 1:1 session lock"]
#[derive(Debug)]
pub struct SessionGuard {
    lock: Arc<Mutex<Option<[u8; 32]>>>,
    peer_pubkey: [u8; 32],
}

impl SessionGuard {
    /// Returns the Ed25519 public key of the peer holding this session.
    pub const fn peer_pubkey(&self) -> [u8; 32] {
        self.peer_pubkey
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut guard = lock_resilient(&self.lock);
        if guard.as_ref() == Some(&self.peer_pubkey) {
            *guard = None;
        }
    }
}

fn lock_resilient<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
