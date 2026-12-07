use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use core_crypto::{
    verify_signature, AuthPolicy, CryptoError, DeviceIdentity, HostStore, SessionCipher,
    SETTING_TOTP_SECRET_BASE32, SETTING_UNATTENDED_PASSWORD_HASH,
};
use core_protocol::{PeerId, PermissionFlags};
use tempfile::tempdir;
use totp_rs::{Algorithm as TotpAlgorithm, Builder as TotpBuilder, Secret as TotpSecret};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

#[test]
fn device_identity_load_or_generate_persists_reloads_and_verifies_signatures() {
    let dir = tempdir().expect("create tempdir");
    let key_path = dir.path().join("nested").join("device.key");

    let created = DeviceIdentity::load_or_generate(&key_path).expect("generate identity");
    let pubkey = created.pubkey_bytes();
    assert_eq!(created.peer_id(), PeerId::from_pubkey(&pubkey));

    let reloaded = DeviceIdentity::load_or_generate(&key_path).expect("reload identity");
    assert_eq!(reloaded.pubkey_bytes(), pubkey);
    assert_eq!(reloaded.peer_id(), created.peer_id());

    let msg = b"unified-stream:register-host:0021";
    let sig = reloaded.sign(msg);
    assert!(verify_signature(&pubkey, msg, &sig));

    let mut tampered_msg = msg.to_vec();
    tampered_msg[0] ^= 0x01;
    assert!(!verify_signature(&pubkey, &tampered_msg, &sig));

    let mut tampered_sig = sig;
    tampered_sig[10] ^= 0x80;
    assert!(!verify_signature(&pubkey, msg, &tampered_sig));

    let mut wrong_pubkey = pubkey;
    wrong_pubkey[31] ^= 0x01;
    assert!(!verify_signature(&wrong_pubkey, msg, &sig));

    let bad_path = dir.path().join("corrupt.key");
    fs::write(&bad_path, b"too-short").expect("write corrupt key");
    let err = DeviceIdentity::load_or_generate(&bad_path).expect_err("reject corrupt key file");
    assert!(matches!(err, CryptoError::InvalidKeyFormat(_)));
}

#[test]
fn session_cipher_x25519_roundtrip_tamper_and_replay_protection() {
    let transcript = b"handshake-offer-answer-v1";

    let alice_secret = EphemeralSecret::random();
    let alice_pub = X25519PublicKey::from(&alice_secret).to_bytes();

    let bob_secret = EphemeralSecret::random();
    let bob_pub = X25519PublicKey::from(&bob_secret).to_bytes();

    let mut alice =
        SessionCipher::from_x25519(alice_secret, bob_pub, transcript).expect("alice cipher");
    let mut bob =
        SessionCipher::from_x25519(bob_secret, alice_pub, transcript).expect("bob cipher");

    // Bidirectional round-trip across multiple channels
    let ct_in_0 = alice
        .encrypt(0, b"hdr-in-0", b"key-down-w")
        .expect("encrypt input 0");
    let ct_in_1 = alice
        .encrypt(0, b"hdr-in-0", b"key-down-w")
        .expect("encrypt input 1");
    assert_ne!(
        ct_in_0, ct_in_1,
        "nonces must make identical plaintexts distinct"
    );

    assert_eq!(
        bob.decrypt(0, b"hdr-in-0", &ct_in_0)
            .expect("decrypt input 0"),
        b"key-down-w"
    );
    assert_eq!(
        bob.decrypt(0, b"hdr-in-0", &ct_in_1)
            .expect("decrypt input 1"),
        b"key-down-w"
    );

    let ct_ctrl = bob
        .encrypt(2, b"hdr-ctrl", b"auth-challenge-nonce")
        .expect("bob encrypt ctrl");
    assert_eq!(
        alice
            .decrypt(2, b"hdr-ctrl", &ct_ctrl)
            .expect("alice decrypt ctrl"),
        b"auth-challenge-nonce"
    );

    // Replay of already-decrypted packet must fail
    let replay_err = bob
        .decrypt(0, b"hdr-in-0", &ct_in_0)
        .expect_err("replay must be rejected");
    assert!(matches!(replay_err, CryptoError::ReplayOrOutOfOrder { .. }));

    // Tamper checks: flip byte in ciphertext, nonce/counter prefix, AAD, or channel
    let ct_vid_0 = alice
        .encrypt(1, b"hdr-vid-0", b"nal-idr-frame")
        .expect("encrypt video 0");
    let ct_vid_1 = alice
        .encrypt(1, b"hdr-vid-1", b"nal-p-frame")
        .expect("encrypt video 1");

    let mut flipped_body = ct_vid_0.clone();
    let last = flipped_body.len() - 1;
    flipped_body[last] ^= 0x01;
    assert!(matches!(
        bob.decrypt(1, b"hdr-vid-0", &flipped_body),
        Err(CryptoError::DecryptionFailed(_))
    ));

    let mut flipped_counter = ct_vid_0.clone();
    flipped_counter[0] ^= 0x01;
    assert!(matches!(
        bob.decrypt(1, b"hdr-vid-0", &flipped_counter),
        Err(CryptoError::DecryptionFailed(_))
    ));

    assert!(matches!(
        bob.decrypt(1, b"hdr-vid-X", &ct_vid_0),
        Err(CryptoError::DecryptionFailed(_))
    ));
    assert!(matches!(
        bob.decrypt(3, b"hdr-vid-0", &ct_vid_0),
        Err(CryptoError::DecryptionFailed(_))
    ));

    // Reflection attack: Alice cannot decrypt her own transmitted ciphertext
    assert!(matches!(
        alice.decrypt(1, b"hdr-vid-0", &ct_vid_0),
        Err(CryptoError::DecryptionFailed(_))
    ));

    // Forged high-counter packet must NOT poison rx monotonic state before tag check
    let mut forged_high_ctr = ct_vid_0.clone();
    forged_high_ctr[..8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(matches!(
        bob.decrypt(1, b"hdr-vid-0", &forged_high_ctr),
        Err(CryptoError::DecryptionFailed(_))
    ));

    // Monotonicity check: decrypting ct_vid_1 advances rx floor past ct_vid_0
    assert_eq!(
        bob.decrypt(1, b"hdr-vid-1", &ct_vid_1)
            .expect("decrypt video 1"),
        b"nal-p-frame"
    );
    let out_of_order_err = bob
        .decrypt(1, b"hdr-vid-0", &ct_vid_0)
        .expect_err("older counter must fail monotonicity check");
    assert!(matches!(
        out_of_order_err,
        CryptoError::ReplayOrOutOfOrder { .. }
    ));

    // Non-contributory (all-zero) X25519 peer public key must be rejected
    let c_secret = EphemeralSecret::random();
    assert!(matches!(
        SessionCipher::from_x25519(c_secret, [0u8; 32], transcript),
        Err(CryptoError::KeyExchange(_))
    ));

    // Identical local/remote ephemeral public key must be rejected
    let self_secret = EphemeralSecret::random();
    let self_pub = X25519PublicKey::from(&self_secret).to_bytes();
    assert!(matches!(
        SessionCipher::from_x25519(self_secret, self_pub, transcript),
        Err(CryptoError::KeyExchange(_))
    ));

    // Truncated ciphertext must be rejected cleanly
    assert!(matches!(
        bob.decrypt(0, b"", &[0u8; 23]),
        Err(CryptoError::DecryptionFailed(_))
    ));

    // Transcript mismatch prevents decryption
    let s1 = EphemeralSecret::random();
    let p1 = X25519PublicKey::from(&s1).to_bytes();
    let s2 = EphemeralSecret::random();
    let p2 = X25519PublicKey::from(&s2).to_bytes();
    let mut c1 = SessionCipher::from_x25519(s1, p2, b"tx-one").expect("c1");
    let mut c2 = SessionCipher::from_x25519(s2, p1, b"tx-two").expect("c2");
    let msg = c1.encrypt(2, b"", b"secret").expect("encrypt");
    assert!(matches!(
        c2.decrypt(2, b"", &msg),
        Err(CryptoError::DecryptionFailed(_))
    ));
}

#[test]
fn session_cipher_explicit_role_roundtrip() {
    let transcript = b"explicit-role-tx";
    let init_secret = EphemeralSecret::random();
    let init_pub = X25519PublicKey::from(&init_secret).to_bytes();
    let resp_secret = EphemeralSecret::random();
    let resp_pub = X25519PublicKey::from(&resp_secret).to_bytes();

    let mut initiator =
        SessionCipher::from_x25519_with_role(init_secret, resp_pub, transcript, true)
            .expect("initiator");
    let mut responder =
        SessionCipher::from_x25519_with_role(resp_secret, init_pub, transcript, false)
            .expect("responder");

    let enc = initiator.encrypt(0, b"aad", b"hello-host").expect("enc");
    assert_eq!(
        responder.decrypt(0, b"aad", &enc).expect("dec"),
        b"hello-host"
    );

    let reply = responder
        .encrypt(0, b"aad", b"hello-client")
        .expect("reply");
    assert_eq!(
        initiator.decrypt(0, b"aad", &reply).expect("dec reply"),
        b"hello-client"
    );
}

#[test]
fn auth_policy_verifies_pin_argon2id_and_totp_2fa() {
    // Empty policy rejects everything
    let empty_policy = AuthPolicy::default();
    assert!(!empty_policy.verify_pin_or_password("", None));
    assert!(!empty_policy.verify_pin_or_password("123456", None));

    // PIN-only policy
    let pin_policy = AuthPolicy::default().with_pairing_pin("482910");
    assert!(pin_policy.verify_pin_or_password("482910", None));
    assert!(!pin_policy.verify_pin_or_password("482911", None));
    assert!(!pin_policy.verify_pin_or_password("", None));

    // Argon2id password policy (no TOTP)
    let hash = AuthPolicy::hash_password("correct-horse-battery").expect("hash password");
    assert!(hash.starts_with("$argon2id$"));

    let pw_policy = AuthPolicy::default()
        .with_password_hash(&hash)
        .expect("valid argon2id hash");
    assert!(!pw_policy.totp_enabled());
    assert!(pw_policy.verify_pin_or_password("correct-horse-battery", None));
    assert!(!pw_policy.verify_pin_or_password("wrong-password", None));

    // Argon2id + PIN + TOTP 2FA enabled
    let totp_base32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let secret = TotpSecret::try_from_base32(totp_base32).expect("valid base32");
    let totp = TotpBuilder::new()
        .with_algorithm(TotpAlgorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .build()
        .expect("build totp");
    let valid_code = totp.generate_current().to_string();
    let wrong_code = if valid_code == "000000" {
        "111111"
    } else {
        "000000"
    };

    let mfa_policy = AuthPolicy::default()
        .with_pairing_pin("991122")
        .with_password_hash(&hash)
        .expect("valid hash")
        .with_totp_base32(totp_base32)
        .expect("valid totp secret");
    assert!(mfa_policy.totp_enabled());

    assert!(!mfa_policy.verify_pin_or_password("correct-horse-battery", None));
    assert!(!mfa_policy.verify_pin_or_password("correct-horse-battery", Some(wrong_code)));
    assert!(!mfa_policy.verify_pin_or_password("correct-horse-battery", Some("abcdef")));
    assert!(!mfa_policy.verify_pin_or_password("wrong-password", Some(&valid_code)));
    assert!(mfa_policy.verify_pin_or_password("correct-horse-battery", Some(&valid_code)));

    let pin_mfa_policy = AuthPolicy::default()
        .with_pairing_pin("991122")
        .with_totp_base32(totp_base32)
        .expect("valid totp secret");
    assert!(pin_mfa_policy.verify_pin_or_password("991122", Some(&valid_code)));

    // Invalid configurations rejected
    assert!(AuthPolicy::default()
        .with_password_hash("not-a-phc-hash")
        .is_err());
    assert!(AuthPolicy::default()
        .with_totp_base32("NOT!VALID!BASE32")
        .is_err());
    assert!(AuthPolicy::default()
        .with_totp_secret_bytes(vec![1, 2, 3])
        .is_err());
}

#[test]
fn host_store_persists_devices_permissions_settings_and_audit_across_reopen() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("state").join("host.db");

    let peer_a = [0x11u8; 32];
    let peer_b = [0x22u8; 32];
    let unknown = [0x99u8; 32];

    {
        let store = HostStore::open(&db_path).expect("open host store");

        let perms_a = PermissionFlags::VIEW_SCREEN | PermissionFlags::MOUSE_KEYBOARD;
        store
            .upsert_device(&peer_a, "LivingRoom-PC", perms_a)
            .expect("upsert peer_a");
        store
            .upsert_device(&peer_b, "SteamDeck", PermissionFlags::ALL)
            .expect("upsert peer_b");

        assert_eq!(
            store.get_permissions(&peer_a).expect("get a"),
            Some(perms_a)
        );
        assert_eq!(store.get_permissions(&unknown).expect("get unknown"), None);

        // Update peer_a permissions & alias
        let updated_a = PermissionFlags::VIEW_SCREEN | PermissionFlags::GAMEPAD;
        store
            .upsert_device(&peer_a, "Deck-Renamed", updated_a)
            .expect("update peer_a");
        assert_eq!(
            store.get_permissions(&peer_a).expect("get updated a"),
            Some(updated_a)
        );
        assert_eq!(store.list_devices().expect("list").len(), 2);

        // Settings
        store.set_setting("video.codec", "hevc").expect("set codec");
        store
            .set_setting("video.max_bitrate_bps", "40000000")
            .expect("set bitrate");

        // Audit events (known peer and unknown/unpaired peer)
        store
            .record_audit_event(Some(&peer_a), "session_start", "transport=lan")
            .expect("audit 1");
        store
            .record_audit_event(None, "auth_rejected", "invalid totp")
            .expect("audit 2");
    }

    // Reopen database and verify durability across reopen
    let reopened = HostStore::open(&db_path).expect("reopen host store");
    assert_eq!(
        reopened.get_permissions(&peer_a).expect("reopened a"),
        Some(PermissionFlags::VIEW_SCREEN | PermissionFlags::GAMEPAD)
    );
    assert_eq!(
        reopened.get_permissions(&peer_b).expect("reopened b"),
        Some(PermissionFlags::ALL)
    );

    let devices = reopened.list_devices().expect("list reopened devices");
    assert_eq!(devices.len(), 2);
    let rec_a = devices
        .iter()
        .find(|d| d.pubkey == peer_a)
        .expect("peer_a record");
    assert_eq!(rec_a.alias, "Deck-Renamed");
    assert_eq!(rec_a.peer_id, PeerId::from_pubkey(&peer_a));
    assert!(rec_a.trusted);

    assert_eq!(
        reopened.get_setting("video.codec").expect("get codec"),
        Some("hevc".to_owned())
    );
    assert_eq!(
        reopened
            .get_setting("video.max_bitrate_bps")
            .expect("get bitrate"),
        Some("40000000".to_owned())
    );
    assert_eq!(reopened.get_setting("missing").expect("get missing"), None);

    let events = reopened.list_audit_events(10).expect("list audit events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, "auth_rejected");
    assert_eq!(events[0].peer_pubkey, None);
    assert_eq!(events[0].detail, "invalid totp");
    assert_eq!(events[1].event_type, "session_start");
    assert_eq!(events[1].peer_pubkey, Some(peer_a));

    // Removing device cascades permissions
    assert!(reopened.remove_device(&peer_a).expect("remove peer_a"));
    assert!(!reopened.remove_device(&peer_a).expect("remove again"));
    assert_eq!(
        reopened.get_permissions(&peer_a).expect("after remove"),
        None
    );

    // Persisted auth policy settings load cleanly across reopen
    let hash = AuthPolicy::hash_password("unattended-pass-99").expect("hash password");
    let totp_b32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    reopened
        .set_setting(SETTING_UNATTENDED_PASSWORD_HASH, &hash)
        .expect("save pw hash");
    reopened
        .set_setting(SETTING_TOTP_SECRET_BASE32, totp_b32)
        .expect("save totp secret");

    let reopened_again = HostStore::open(&db_path).expect("reopen for auth policy");
    let policy = reopened_again
        .load_auth_policy(Some("774411".to_owned()))
        .expect("load auth policy");
    let totp = TotpBuilder::new()
        .with_algorithm(TotpAlgorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(TotpSecret::try_from_base32(totp_b32).expect("b32"))
        .build()
        .expect("totp");
    let code = totp.generate_current().to_string();
    assert!(policy.verify_pin_or_password("unattended-pass-99", Some(&code)));
    assert!(!policy.verify_pin_or_password("unattended-pass-99", Some(&code)));

    let policy_for_pin = reopened_again
        .load_auth_policy(Some("774411".to_owned()))
        .expect("load pin policy");
    assert!(policy_for_pin.verify_pin_or_password("774411", Some(&code)));
    assert!(!policy_for_pin.verify_pin_or_password("unattended-pass-99", None));
}

#[test]
fn auth_policy_rejects_totp_replay_within_step_and_skew_window() {
    let hash = AuthPolicy::hash_password("hunter2-unattended").expect("hash password");
    let totp_base32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let secret = TotpSecret::try_from_base32(totp_base32).expect("valid base32");
    let totp = TotpBuilder::new()
        .with_algorithm(TotpAlgorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .build()
        .expect("build totp");

    let policy = AuthPolicy::default()
        .with_password_hash(&hash)
        .expect("valid hash")
        .with_totp_base32(totp_base32)
        .expect("valid totp secret");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_secs();
    let current_code = totp.generate(now_secs).to_string();
    let prev_step_code = totp.generate(now_secs.saturating_sub(30)).to_string();

    // Failed primary credential must NOT burn the current TOTP step
    assert!(!policy.verify_pin_or_password("wrong-password", Some(&current_code)));

    // First valid login succeeds and consumes the step
    assert!(policy.verify_pin_or_password("hunter2-unattended", Some(&current_code)));

    // Immediate replay of the same TOTP code in the same step must fail
    assert!(!policy.verify_pin_or_password("hunter2-unattended", Some(&current_code)));

    // Older step within the 90s skew window must also be rejected once a newer step succeeded
    assert!(!policy.verify_pin_or_password("hunter2-unattended", Some(&prev_step_code)));
}

#[test]
fn device_identity_load_or_generate_concurrent_access_is_atomic() {
    let dir = tempdir().expect("create tempdir");
    let key_path = Arc::new(dir.path().join("concurrent").join("device.key"));
    let workers = 16;
    let barrier = Arc::new(Barrier::new(workers));

    let handles: Vec<_> = (0..workers)
        .map(|_| {
            let path = Arc::clone(&key_path);
            let gate = Arc::clone(&barrier);
            thread::spawn(move || {
                gate.wait();
                DeviceIdentity::load_or_generate(&path).expect("concurrent load_or_generate")
            })
        })
        .collect();

    let identities: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread join"))
        .collect();
    let expected_pub = identities[0].pubkey_bytes();
    let expected_peer = identities[0].peer_id();
    for id in &identities[1..] {
        assert_eq!(id.pubkey_bytes(), expected_pub);
        assert_eq!(id.peer_id(), expected_peer);
    }

    let entries: Vec<_> = fs::read_dir(key_path.parent().expect("parent"))
        .expect("read key dir")
        .map(|entry| entry.expect("dir entry").file_name())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "no temporary files should remain: {entries:?}"
    );
    assert_eq!(entries[0], "device.key");
}

#[test]
fn session_cipher_decrypt_windowed_allows_reordering_within_64_and_rejects_replay_or_stale() {
    let transcript = b"windowed-udp-test-v1";
    let alice_secret = EphemeralSecret::random();
    let alice_pub = X25519PublicKey::from(&alice_secret).to_bytes();
    let bob_secret = EphemeralSecret::random();
    let bob_pub = X25519PublicKey::from(&bob_secret).to_bytes();

    let mut alice = SessionCipher::from_x25519_with_role(alice_secret, bob_pub, transcript, true)
        .expect("alice cipher");
    let mut bob = SessionCipher::from_x25519_with_role(bob_secret, alice_pub, transcript, false)
        .expect("bob cipher");

    let mut packets = Vec::new();
    for i in 0..70u32 {
        let pt = format!("pkt-{i}");
        packets.push(alice.encrypt(1, b"vid", pt.as_bytes()).expect("encrypt"));
    }

    // Deliver pkt 0, then pkt 3, then pkt 1, then pkt 2 (out of order within window).
    assert_eq!(
        bob.decrypt_windowed(1, b"vid", &packets[0]).unwrap(),
        b"pkt-0"
    );
    assert_eq!(
        bob.decrypt_windowed(1, b"vid", &packets[3]).unwrap(),
        b"pkt-3"
    );
    assert_eq!(
        bob.decrypt_windowed(1, b"vid", &packets[1]).unwrap(),
        b"pkt-1"
    );
    assert_eq!(
        bob.decrypt_windowed(1, b"vid", &packets[2]).unwrap(),
        b"pkt-2"
    );

    // Replay of pkt 1 must fail.
    assert!(matches!(
        bob.decrypt_windowed(1, b"vid", &packets[1]),
        Err(CryptoError::ReplayOrOutOfOrder { .. })
    ));

    // Jump forward to pkt 69 (highest = 69, valid window is [6..=69]).
    assert_eq!(
        bob.decrypt_windowed(1, b"vid", &packets[69]).unwrap(),
        b"pkt-69"
    );
    // pkt 6 is at diff = 63 (still inside 64-bit window).
    assert_eq!(
        bob.decrypt_windowed(1, b"vid", &packets[6]).unwrap(),
        b"pkt-6"
    );
    // pkt 5 is at diff = 64 (outside 64-bit window -> rejected).
    assert!(matches!(
        bob.decrypt_windowed(1, b"vid", &packets[5]),
        Err(CryptoError::ReplayOrOutOfOrder { .. })
    ));

    // Tampered high-counter packet fails auth and does not advance window.
    let mut forged = packets[69].clone();
    forged[0..8].copy_from_slice(&9999u64.to_be_bytes());
    assert!(matches!(
        bob.decrypt_windowed(1, b"vid", &forged),
        Err(CryptoError::DecryptionFailed(_))
    ));
    // pkt 7 is still inside the un-advanced window [6..=69].
    assert_eq!(
        bob.decrypt_windowed(1, b"vid", &packets[7]).unwrap(),
        b"pkt-7"
    );
}
