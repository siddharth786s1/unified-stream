use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use core_crypto::verify_signature;
use core_protocol::PeerId;
use rusqlite::{params, Connection, OptionalExtension};
use thiserror::Error;

const REGISTER_DOMAIN_PREFIX: &[u8] = b"unified-stream:register:v1:";

/// Errors returned by [`NodeRegistry`] operations.
#[derive(Debug, Error)]
pub enum RegistryError {
    /// Ed25519 signature over the canonical registration payload was invalid.
    #[error("invalid Ed25519 registration signature")]
    InvalidSignature,

    /// Requested Peer ID is already bound to a different Ed25519 public key.
    #[error("peer id already registered to a different key; suggested fallback: {suggested}")]
    PeerIdConflict { suggested: PeerId },

    /// Protocol-level PeerId validation error.
    #[error("protocol error: {0}")]
    Protocol(#[from] core_protocol::ProtocolError),

    /// SQLite persistence error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Builds the canonical byte payload signed by a host when registering a [`PeerId`].
pub fn registration_payload(peer_id: &PeerId, pubkey: &[u8; 32]) -> Vec<u8> {
    let id_bytes = peer_id.as_str().as_bytes();
    let mut payload = Vec::with_capacity(REGISTER_DOMAIN_PREFIX.len() + id_bytes.len() + 1 + 32);
    payload.extend_from_slice(REGISTER_DOMAIN_PREFIX);
    payload.extend_from_slice(id_bytes);
    payload.push(b':');
    payload.extend_from_slice(pubkey);
    payload
}

/// SQLite-backed Peer ID registry enforcing Ed25519 ownership and `"0021"` conflict rules.
pub struct NodeRegistry {
    conn: Mutex<Connection>,
}

impl NodeRegistry {
    /// Opens (or initializes) the SQLite node registry at `db_path`.
    pub fn open(db_path: &Path) -> Result<Self, RegistryError> {
        if db_path != Path::new(":memory:") {
            if let Some(parent) = db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
        }

        let conn = Connection::open(db_path)?;
        if db_path != Path::new(":memory:") {
            conn.pragma_update(None, "journal_mode", "WAL")?;
        }
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS nodes (
                peer_id TEXT PRIMARY KEY,
                ed25519_pubkey BLOB NOT NULL,
                last_heartbeat INTEGER NOT NULL,
                relay_region TEXT NOT NULL DEFAULT ''
            );",
        )?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Verifies the host's Ed25519 signature and binds `peer_id` to `pubkey`, returning
    /// [`RegistryError::PeerIdConflict`] if `peer_id` is already owned by a different key.
    pub fn register_signed(
        &self,
        peer_id: &PeerId,
        pubkey: [u8; 32],
        sig: [u8; 64],
    ) -> Result<PeerId, RegistryError> {
        self.register_signed_with_region(peer_id, pubkey, sig, "")
    }

    /// Verifies the host's Ed25519 signature and binds `peer_id` to `pubkey` with `relay_region`.
    pub fn register_signed_with_region(
        &self,
        peer_id: &PeerId,
        pubkey: [u8; 32],
        sig: [u8; 64],
        relay_region: &str,
    ) -> Result<PeerId, RegistryError> {
        let payload = registration_payload(peer_id, &pubkey);
        if !verify_signature(&pubkey, &payload, &sig) {
            return Err(RegistryError::InvalidSignature);
        }

        let now = unix_timestamp_secs();
        let mut conn = self.conn.lock().expect("registry mutex poisoned");
        let tx = conn.transaction()?;

        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT ed25519_pubkey FROM nodes WHERE peer_id = ?1",
                params![peer_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;

        match existing {
            Some(bound_pubkey) if bound_pubkey.as_slice() == pubkey.as_slice() => {
                tx.execute(
                    "UPDATE nodes SET last_heartbeat = ?1, relay_region = ?2 WHERE peer_id = ?3",
                    params![now, relay_region, peer_id.as_str()],
                )?;
            }
            Some(_) => {
                return Err(RegistryError::PeerIdConflict {
                    suggested: PeerId::from_pubkey(&pubkey),
                });
            }
            None => {
                tx.execute(
                    "INSERT INTO nodes (peer_id, ed25519_pubkey, last_heartbeat, relay_region)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![peer_id.as_str(), pubkey.as_slice(), now, relay_region],
                )?;
            }
        }

        tx.commit()?;
        Ok(peer_id.clone())
    }

    /// Updates `last_heartbeat` for an existing registered `peer_id`.
    pub fn touch_heartbeat(&self, peer_id: &PeerId) -> Result<(), RegistryError> {
        let now = unix_timestamp_secs();
        let conn = self.conn.lock().expect("registry mutex poisoned");
        conn.execute(
            "UPDATE nodes SET last_heartbeat = ?1 WHERE peer_id = ?2",
            params![now, peer_id.as_str()],
        )?;
        Ok(())
    }

    /// Returns the registered 32-byte Ed25519 public key for `peer_id`, if any.
    pub fn lookup_pubkey(&self, peer_id: &PeerId) -> Result<Option<[u8; 32]>, RegistryError> {
        let conn = self.conn.lock().expect("registry mutex poisoned");
        let raw: Option<Vec<u8>> = conn
            .query_row(
                "SELECT ed25519_pubkey FROM nodes WHERE peer_id = ?1",
                params![peer_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;

        match raw {
            Some(bytes) if bytes.len() == 32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                Ok(Some(key))
            }
            _ => Ok(None),
        }
    }
}

fn unix_timestamp_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
