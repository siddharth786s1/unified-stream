use bytes::BytesMut;
use core_protocol::{
    AuthChallenge, AuthResponse, AuthResult, ChannelId, ControlMessage, Disconnect, HostBusy,
    PeerId, PeerIdConflict, PeerOffline, PermissionFlags, Ping, Pong, ProtocolError, RegisterAck,
    RegisterHost, SessionAnswer, SessionError, SessionLock, SessionOffer, TriggerSas, WireHeader,
};

#[test]
fn peer_id_defaults_to_0021_and_derives_0021_prefixed_fallback() {
    assert_eq!(PeerId::default_literal().as_str(), "0021");

    let derived = PeerId::from_pubkey(&[0xAB; 32]);
    assert!(derived.as_str().starts_with("0021-"));
    assert_eq!(derived.as_str().len(), 11);
    assert!(derived.as_str()[5..]
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase()));
    assert_eq!(derived, PeerId::from_pubkey(&[0xAB; 32]));
    assert_ne!(derived, PeerId::from_pubkey(&[0xCD; 32]));

    assert_eq!(PeerId::parse("0021").unwrap(), PeerId::default_literal());
    assert_eq!(PeerId::parse(derived.as_str()).unwrap(), derived);
    assert_eq!(
        PeerId::parse("0021-a1b2c3").unwrap().as_str(),
        "0021-A1B2C3"
    );
    assert!(PeerId::parse("0021-HOST01").is_ok());

    for invalid in [
        "1234",
        "",
        "0021-",
        "0021-12345",
        "0021-1234567",
        "0021-12_456",
        "0022-123456",
        " 0021",
    ] {
        assert!(
            matches!(PeerId::parse(invalid), Err(ProtocolError::InvalidPeerId(_))),
            "expected '{invalid}' to be rejected"
        );
    }

    assert!(serde_json::from_str::<PeerId>("\"1234\"").is_err());
    let serialized = serde_json::to_string(&derived).unwrap();
    let deserialized: PeerId = serde_json::from_str(&serialized).unwrap();
    assert_eq!(deserialized, derived);
}

#[test]
fn wire_header_roundtrip_and_truncated_error() {
    for (raw, expected) in [
        (0u8, ChannelId::Input),
        (1u8, ChannelId::Video),
        (2u8, ChannelId::Control),
        (3u8, ChannelId::Clipboard),
    ] {
        assert_eq!(ChannelId::try_from(raw).unwrap(), expected);
        assert_eq!(u8::from(expected), raw);
    }
    assert!(matches!(
        ChannelId::try_from(4),
        Err(ProtocolError::InvalidChannel(4))
    ));
    assert!(matches!(
        ChannelId::try_from(255),
        Err(ProtocolError::InvalidChannel(255))
    ));

    let header = WireHeader {
        channel: ChannelId::Video,
        flags: 0x05,
        seq: 0x1234_5678,
        payload_len: 0x9ABC_DEF0,
    };

    let mut buf = BytesMut::new();
    header.encode(&mut buf);
    assert_eq!(buf.len(), 10);
    assert_eq!(
        &buf[..],
        &[1, 0x05, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]
    );

    buf.extend_from_slice(b"frame-bytes");
    let header2 = WireHeader::new(ChannelId::Input, WireHeader::FLAG_RELIABLE, 42, 4);
    header2.encode(&mut buf);

    let mut slice = &buf[..];
    let decoded = WireHeader::decode(&mut slice).unwrap();
    assert_eq!(decoded, header);
    assert_eq!(&slice[..11], b"frame-bytes");
    slice = &slice[11..];
    let decoded2 = WireHeader::decode(&mut slice).unwrap();
    assert_eq!(decoded2, header2);
    assert!(slice.is_empty());

    for len in 0..10 {
        let short = vec![0u8; len];
        let mut s = &short[..];
        assert!(matches!(
            WireHeader::decode(&mut s),
            Err(ProtocolError::TruncatedHeader {
                expected: 10,
                actual,
            }) if actual == len
        ));
    }

    let invalid_chan = [99u8, 0, 0, 0, 0, 1, 0, 0, 0, 2];
    let mut invalid_slice = &invalid_chan[..];
    assert!(matches!(
        WireHeader::decode(&mut invalid_slice),
        Err(ProtocolError::InvalidChannel(99))
    ));
    assert_eq!(invalid_slice.len(), 10);
}

#[test]
fn session_lock_rejects_second_concurrent_peer() {
    let lock = SessionLock::new();
    assert_eq!(lock.active_peer(), None);

    let g1 = lock.try_acquire([1u8; 32]).unwrap();
    assert_eq!(lock.active_peer(), Some([1u8; 32]));
    assert_eq!(g1.peer_pubkey(), [1u8; 32]);

    assert!(matches!(
        lock.try_acquire([2u8; 32]),
        Err(SessionError::HostBusy)
    ));
    assert!(matches!(
        lock.try_acquire([1u8; 32]),
        Err(SessionError::HostBusy)
    ));
    assert_eq!(lock.active_peer(), Some([1u8; 32]));

    drop(g1);
    assert_eq!(lock.active_peer(), None);

    let g2 = lock.try_acquire([2u8; 32]).unwrap();
    assert_eq!(lock.active_peer(), Some([2u8; 32]));
    assert_eq!(g2.peer_pubkey(), [2u8; 32]);

    // Cloned SessionLock shares the exact same 1:1 lock across threads.
    let lock_clone = lock.clone();
    assert!(lock_clone.is_locked());
    assert!(matches!(
        lock_clone.try_acquire([3u8; 32]),
        Err(SessionError::HostBusy)
    ));
    drop(g2);

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    let mut handles = Vec::new();
    for idx in 1u8..=4 {
        let l = lock.clone();
        let b = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            l.try_acquire([idx; 32])
        }));
    }
    let mut acquired = Vec::new();
    let mut busy_count = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(guard) => acquired.push(guard),
            Err(SessionError::HostBusy) => busy_count += 1,
        }
    }
    assert_eq!(acquired.len(), 1);
    assert_eq!(busy_count, 3);
    drop(acquired);
    assert!(!lock.is_locked());

    // RAII Drop releases the 1:1 lock even if the owning thread panics.
    let lock_for_panic = lock.clone();
    let panic_handle = std::thread::spawn(move || {
        let _guard = lock_for_panic.try_acquire([9u8; 32]).unwrap();
        panic!("simulated session panic");
    });
    assert!(panic_handle.join().is_err());
    assert_eq!(lock.active_peer(), None);
    assert!(lock.try_acquire([3u8; 32]).is_ok());
}

#[test]
fn permission_flags_roundtrip() {
    let flags =
        PermissionFlags::VIEW_SCREEN | PermissionFlags::GAMEPAD | PermissionFlags::CLIPBOARD;
    assert!(flags.contains(PermissionFlags::VIEW_SCREEN));
    assert!(flags.contains(PermissionFlags::GAMEPAD));
    assert!(flags.contains(PermissionFlags::CLIPBOARD));
    assert!(!flags.contains(PermissionFlags::MOUSE_KEYBOARD));
    assert!(!flags.contains(PermissionFlags::POWER_UAC));
    assert!(flags.contains(PermissionFlags::VIEW_SCREEN | PermissionFlags::GAMEPAD));

    let from_bits = PermissionFlags::from_bits_truncate(flags.bits());
    assert_eq!(from_bits, flags);

    let truncated = PermissionFlags::from_bits_truncate(u32::MAX);
    assert_eq!(truncated, PermissionFlags::ALL);
    assert!(truncated.contains(PermissionFlags::POWER_UAC));
    assert!(truncated.contains(PermissionFlags::MOUSE_KEYBOARD));
    assert!(PermissionFlags::from_bits(u32::MAX).is_none());
    assert_eq!(PermissionFlags::from_bits(flags.bits()), Some(flags));

    let mut mutable = PermissionFlags::empty();
    assert!(mutable.is_empty());
    mutable.insert(PermissionFlags::VIEW_SCREEN);
    mutable.set(PermissionFlags::CLIPBOARD, true);
    assert!(mutable.intersects(PermissionFlags::CLIPBOARD | PermissionFlags::GAMEPAD));
    mutable.remove(PermissionFlags::VIEW_SCREEN);
    assert_eq!(mutable, PermissionFlags::CLIPBOARD);

    let json = serde_json::to_string(&flags).unwrap();
    let decoded: PermissionFlags = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, flags);

    let all_json = serde_json::to_string(&PermissionFlags::ALL).unwrap();
    assert_eq!(
        serde_json::from_str::<PermissionFlags>(&all_json).unwrap(),
        PermissionFlags::ALL
    );
    assert!(serde_json::from_str::<PermissionFlags>(&u32::MAX.to_string()).is_err());
    assert!(serde_json::from_str::<PermissionFlags>(&(1u32 << 5).to_string()).is_err());
}

#[test]
fn control_message_prost_and_serde_roundtrip() {
    let messages = vec![
        ControlMessage::RegisterHost(RegisterHost {
            peer_id: "0021".into(),
            pubkey: vec![0x11; 32],
            signature: vec![0x22; 64],
            relay_region: "local".into(),
        }),
        ControlMessage::RegisterAck(RegisterAck {
            peer_id: "0021".into(),
        }),
        ControlMessage::PeerIdConflict(PeerIdConflict {
            requested_peer_id: "0021".into(),
            suggested_peer_id: "0021-AABBCC".into(),
        }),
        ControlMessage::PeerOffline(PeerOffline {
            peer_id: "0021-AABBCC".into(),
            request_id: 99,
        }),
        ControlMessage::SessionOffer(SessionOffer {
            target_peer_id: "0021-AABBCC".into(),
            client_pubkey: vec![0x33; 32],
            ephemeral_x25519_pubkey: vec![0x44; 32],
            candidates: vec!["192.168.1.10:50000".into()],
            signature: vec![0x55; 64],
            request_id: 7,
        }),
        ControlMessage::AuthChallenge(AuthChallenge {
            nonce: vec![0x66; 16],
            requires_pin_or_password: true,
            requires_totp: false,
        }),
        ControlMessage::AuthResponse(AuthResponse {
            secret: "123456".into(),
            totp_code: Some("654321".into()),
            signature: vec![0x77; 64],
        }),
        ControlMessage::HostBusy(HostBusy {
            peer_id: "0021".into(),
            reason: "active 1:1 session in progress".into(),
            request_id: 8,
            client_pubkey: vec![0x34; 32],
        }),
        ControlMessage::SessionAnswer(SessionAnswer {
            host_peer_id: "0021".into(),
            host_pubkey: vec![0x88; 32],
            ephemeral_x25519_pubkey: vec![0x99; 32],
            candidates: vec!["203.0.113.5:41234".into()],
            signature: vec![0xAA; 64],
            request_id: 7,
            client_pubkey: vec![0x33; 32],
        }),
        ControlMessage::AuthResult(AuthResult {
            accepted: true,
            granted_permissions: PermissionFlags::ALL.bits(),
            reason: String::new(),
        }),
        ControlMessage::Ping(Ping { timestamp_us: 1234 }),
        ControlMessage::Pong(Pong { timestamp_us: 1234 }),
        ControlMessage::Disconnect(Disconnect {
            reason: "client requested disconnect".into(),
        }),
        ControlMessage::TriggerSas(TriggerSas {
            requested_by_pubkey: vec![0xBB; 32],
        }),
    ];

    for msg in messages {
        let encoded = msg.encode_prost();
        let decoded = ControlMessage::decode_prost(&encoded).unwrap();
        assert_eq!(decoded, msg);

        let json = serde_json::to_string(&msg).unwrap();
        let from_json: ControlMessage = serde_json::from_str(&json).unwrap();
        assert_eq!(from_json, msg);
    }

    assert!(matches!(
        ControlMessage::decode_prost(&[]),
        Err(ProtocolError::InvalidControlMessage(_))
    ));
    assert!(matches!(
        ControlMessage::decode_prost(&[0xFF, 0xFF]),
        Err(ProtocolError::InvalidControlMessage(_))
    ));
}
