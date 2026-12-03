//! SQLite-backed `HostStore` persisting trusted devices, permissions, settings, and audit logs.

use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use core_protocol::{PeerId, PermissionFlags};
use rusqlite::{params, Connection, OptionalExtension};

use crate::{AuthPolicy, CryptoError};

/// Settings key storing the Argon2id unattended password PHC hash.
pub const SETTING_UNATTENDED_PASSWORD_HASH: &str = "auth.unattended_password_hash";

/// Settings key storing the Base32-encoded TOTP 2FA secret.
pub const SETTING_TOTP_SECRET_BASE32: &str = "auth.totp_secret_base32";

/// Trusted remote peer record stored in SQLite (`devices` + `permissions`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub pubkey: [u8; 32],
    pub peer_id: PeerId,
    pub alias: String,
    pub trusted: bool,
    pub permissions: PermissionFlags,
    pub last_seen_ms: i64,
    pub created_ms: i64,
}

/// Security or session lifecycle row stored in `audit_log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub id: i64,
    pub timestamp_ms: i64,
    pub peer_pubkey: Option<[u8; 32]>,
    pub event_type: String,
    pub detail: String,
}

/// Persistent SQLite store owned by `host-service` (`devices`, `permissions`, `audit_log`, `settings`).
#[derive(Debug)]
pub struct HostStore {
    conn: Mutex<Connection>,
}

impl HostStore {
    /// Opens or creates the SQLite database at `db_path` and ensures all required tables exist.
    pub fn open(db_path: &Path) -> Result<Self, CryptoError> {
        if db_path != Path::new(":memory:") {
            if let Some(parent) = db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
        }

        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = WAL;
            PRAGMA busy_timeout = 5000;

            BEGIN IMMEDIATE;

            CREATE TABLE IF NOT EXISTS devices (
                pubkey       BLOB PRIMARY KEY NOT NULL CHECK(length(pubkey) = 32),
                peer_id      TEXT NOT NULL,
                alias        TEXT NOT NULL DEFAULT '',
                trusted      INTEGER NOT NULL DEFAULT 1,
                last_seen_ms INTEGER NOT NULL,
                created_ms   INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS permissions (
                pubkey       BLOB PRIMARY KEY NOT NULL REFERENCES devices(pubkey) ON DELETE CASCADE,
                flags        INTEGER NOT NULL DEFAULT 0,
                updated_ms   INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ms INTEGER NOT NULL,
                peer_pubkey  BLOB CHECK(peer_pubkey IS NULL OR length(peer_pubkey) = 32),
                event_type   TEXT NOT NULL,
                detail       TEXT NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_audit_log_ts
                ON audit_log(timestamp_ms DESC, id DESC);

            CREATE TABLE IF NOT EXISTS settings (
                key          TEXT PRIMARY KEY NOT NULL,
                value        TEXT NOT NULL,
                updated_ms   INTEGER NOT NULL
            );

            COMMIT;
            ",
        )?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Inserts or updates a trusted peer device and its [`PermissionFlags`] atomically.
    pub fn upsert_device(
        &self,
        pubkey: &[u8; 32],
        alias: &str,
        permissions: PermissionFlags,
    ) -> Result<(), CryptoError> {
        let now_ms = now_unix_ms();
        let peer_id = PeerId::from_pubkey(pubkey);
        let flags = i64::from(permissions.bits());

        let mut conn = lock_resilient(&self.conn);
        let tx = conn.transaction()?;

        tx.execute(
            "
            INSERT INTO devices (pubkey, peer_id, alias, trusted, last_seen_ms, created_ms)
            VALUES (?1, ?2, ?3, 1, ?4, ?4)
            ON CONFLICT(pubkey) DO UPDATE SET
                peer_id      = excluded.peer_id,
                alias        = excluded.alias,
                trusted      = 1,
                last_seen_ms = excluded.last_seen_ms
            ",
            params![pubkey.as_slice(), peer_id.as_str(), alias, now_ms],
        )?;

        tx.execute(
            "
            INSERT INTO permissions (pubkey, flags, updated_ms)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(pubkey) DO UPDATE SET
                flags      = excluded.flags,
                updated_ms = excluded.updated_ms
            ",
            params![pubkey.as_slice(), flags, now_ms],
        )?;

        tx.commit()?;
        Ok(())
    }

    /// Returns the granted [`PermissionFlags`] for a trusted device, or `None` if unknown/untrusted.
    pub fn get_permissions(
        &self,
        pubkey: &[u8; 32],
    ) -> Result<Option<PermissionFlags>, CryptoError> {
        let conn = lock_resilient(&self.conn);
        let raw_flags: Option<i64> = conn
            .query_row(
                "
                SELECT p.flags
                FROM permissions p
                INNER JOIN devices d ON d.pubkey = p.pubkey
                WHERE p.pubkey = ?1 AND d.trusted != 0
                ",
                params![pubkey.as_slice()],
                |row| row.get(0),
            )
            .optional()?;

        raw_flags.map(decode_permission_flags).transpose()
    }

    /// Lists all persisted devices with their permissions, ordered by most recently seen first.
    pub fn list_devices(&self) -> Result<Vec<DeviceRecord>, CryptoError> {
        let conn = lock_resilient(&self.conn);
        let mut stmt = conn.prepare(
            "
            SELECT d.pubkey, d.peer_id, d.alias, d.trusted, COALESCE(p.flags, 0),
                   d.last_seen_ms, d.created_ms
            FROM devices d
            LEFT JOIN permissions p ON p.pubkey = d.pubkey
            ORDER BY d.last_seen_ms DESC, d.created_ms DESC
            ",
        )?;

        let rows = stmt.query_map([], |row| {
            let pubkey_blob: Vec<u8> = row.get(0)?;
            let peer_id_str: String = row.get(1)?;
            let alias: String = row.get(2)?;
            let trusted_int: i64 = row.get(3)?;
            let flags_int: i64 = row.get(4)?;
            let last_seen_ms: i64 = row.get(5)?;
            let created_ms: i64 = row.get(6)?;
            Ok((
                pubkey_blob,
                peer_id_str,
                alias,
                trusted_int,
                flags_int,
                last_seen_ms,
                created_ms,
            ))
        })?;

        let mut devices = Vec::new();
        for row in rows {
            let (pubkey_blob, peer_id_str, alias, trusted_int, flags_int, last_seen_ms, created_ms) =
                row?;

            let pubkey = decode_pubkey_blob(&pubkey_blob)?;
            let peer_id = PeerId::parse(&peer_id_str)?;
            let permissions = decode_permission_flags(flags_int)?;
            devices.push(DeviceRecord {
                pubkey,
                peer_id,
                alias,
                trusted: trusted_int != 0,
                permissions,
                last_seen_ms,
                created_ms,
            });
        }
        Ok(devices)
    }

    /// Removes a device (and cascades removal of its `permissions` row). Returns `true` if deleted.
    pub fn remove_device(&self, pubkey: &[u8; 32]) -> Result<bool, CryptoError> {
        let conn = lock_resilient(&self.conn);
        let affected = conn.execute(
            "DELETE FROM devices WHERE pubkey = ?1",
            params![pubkey.as_slice()],
        )?;
        Ok(affected > 0)
    }

    /// Appends an entry to `audit_log` and returns its generated row ID.
    pub fn record_audit_event(
        &self,
        peer_pubkey: Option<&[u8; 32]>,
        event_type: &str,
        detail: &str,
    ) -> Result<i64, CryptoError> {
        let now_ms = now_unix_ms();
        let conn = lock_resilient(&self.conn);
        conn.execute(
            "
            INSERT INTO audit_log (timestamp_ms, peer_pubkey, event_type, detail)
            VALUES (?1, ?2, ?3, ?4)
            ",
            params![
                now_ms,
                peer_pubkey.map(|key| key.as_slice()),
                event_type,
                detail
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Reads up to `limit` most recent audit events ordered newest-first.
    pub fn list_audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>, CryptoError> {
        let conn = lock_resilient(&self.conn);
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = conn.prepare(
            "
            SELECT id, timestamp_ms, peer_pubkey, event_type, detail
            FROM audit_log
            ORDER BY id DESC
            LIMIT ?1
            ",
        )?;

        let rows = stmt.query_map(params![limit_i64], |row| {
            let id: i64 = row.get(0)?;
            let timestamp_ms: i64 = row.get(1)?;
            let peer_pubkey_blob: Option<Vec<u8>> = row.get(2)?;
            let event_type: String = row.get(3)?;
            let detail: String = row.get(4)?;
            Ok((id, timestamp_ms, peer_pubkey_blob, event_type, detail))
        })?;

        let mut events = Vec::new();
        for row in rows {
            let (id, timestamp_ms, peer_pubkey_blob, event_type, detail) = row?;
            let peer_pubkey = peer_pubkey_blob
                .as_deref()
                .map(decode_pubkey_blob)
                .transpose()?;
            events.push(AuditEvent {
                id,
                timestamp_ms,
                peer_pubkey,
                event_type,
                detail,
            });
        }
        Ok(events)
    }

    /// Persists a string setting value under `key`.
    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), CryptoError> {
        let now_ms = now_unix_ms();
        let conn = lock_resilient(&self.conn);
        conn.execute(
            "
            INSERT INTO settings (key, value, updated_ms)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(key) DO UPDATE SET
                value      = excluded.value,
                updated_ms = excluded.updated_ms
            ",
            params![key, value, now_ms],
        )?;
        Ok(())
    }

    /// Reads a setting value by `key`, returning `None` if unset.
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, CryptoError> {
        let conn = lock_resilient(&self.conn);
        let value = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value)
    }

    /// Deletes a setting by `key`. Returns `true` if a row existed.
    pub fn delete_setting(&self, key: &str) -> Result<bool, CryptoError> {
        let conn = lock_resilient(&self.conn);
        let affected = conn.execute("DELETE FROM settings WHERE key = ?1", params![key])?;
        Ok(affected > 0)
    }

    /// Builds an [`AuthPolicy`] from the persisted unattended password hash and TOTP secret in
    /// `settings`, combined with an optional in-memory `pairing_pin`.
    pub fn load_auth_policy(&self, pairing_pin: Option<String>) -> Result<AuthPolicy, CryptoError> {
        let mut policy = AuthPolicy::new();
        policy.set_pairing_pin(pairing_pin);

        if let Some(hash) = self.get_setting(SETTING_UNATTENDED_PASSWORD_HASH)? {
            policy = policy.with_password_hash(hash)?;
        }
        if let Some(base32_secret) = self.get_setting(SETTING_TOTP_SECRET_BASE32)? {
            policy = policy.with_totp_base32(&base32_secret)?;
        }

        Ok(policy)
    }
}

fn decode_pubkey_blob(blob: &[u8]) -> Result<[u8; 32], CryptoError> {
    if blob.len() != 32 {
        return Err(CryptoError::InvalidKeyFormat(format!(
            "expected 32-byte pubkey blob in SQLite store, got {} bytes",
            blob.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(blob);
    Ok(key)
}

fn decode_permission_flags(raw: i64) -> Result<PermissionFlags, CryptoError> {
    let bits = u32::try_from(raw).map_err(|_| {
        CryptoError::InvalidPermissionBits(raw.clamp(0, i64::from(u32::MAX)) as u32)
    })?;
    PermissionFlags::from_bits(bits).ok_or(CryptoError::InvalidPermissionBits(bits))
}

fn now_unix_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    i64::try_from(millis).unwrap_or(i64::MAX)
}

fn lock_resilient<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
