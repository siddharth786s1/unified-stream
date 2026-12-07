use std::time::{Duration, Instant};

use core_net::{
    ArqPacket, FecPacketizer, FecReassembler, FecShard, NetError, ReliableQueue, ReliableReceiver,
    MAX_SHARD_DATA_BYTES,
};
use core_protocol::{ChannelId, WireHeader};

#[test]
fn fec_reconstructs_video_frame_when_two_shards_dropped() {
    let frame = vec![0x5Au8; 64 * 1024];
    let mut shards = FecPacketizer::split_frame(7, true, &frame, 10, 2);
    shards.remove(3); // drop 1st shard
    shards.remove(7); // drop 2nd shard
    let mut rx = FecReassembler::new(32);
    let mut out = None;
    for s in shards {
        out = rx.push_shard(s).or(out);
    }
    let reassembled = out.expect("frame should reassemble after dropping 2 shards");
    assert_eq!(reassembled.frame_id, 7);
    assert!(reassembled.is_idr);
    assert_eq!(reassembled.payload, frame);
}

#[test]
fn fec_recovers_two_shards_dropped_per_block_with_out_of_order_nonuniform_payload() {
    let payload: Vec<u8> = (0..30_007).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let shards = FecPacketizer::split_frame(42, false, &payload, 10, 2);

    assert!(shards.len() >= 36);
    for shard in &shards {
        assert!(
            shard.data.len() <= MAX_SHARD_DATA_BYTES,
            "shard payload {} exceeded MTU budget {}",
            shard.data.len(),
            MAX_SHARD_DATA_BYTES
        );
        assert!(shard.data.len() <= 1200);
    }

    // Drop 2 shards from every block (1 data shard and 1 parity shard, or 2 data shards)
    let mut surviving = Vec::new();
    for block in shards.chunks(12) {
        for (idx, shard) in block.iter().enumerate() {
            if idx == 1 || idx == 10 {
                continue;
            }
            surviving.push(shard.clone());
        }
    }
    // Deliver completely reversed (out-of-order across blocks and shards)
    surviving.reverse();

    let mut rx = FecReassembler::new(16);
    let mut out = None;
    for shard in surviving {
        let res = rx.push_shard(shard);
        assert!(
            out.is_none() || res.is_none(),
            "frame must not reassemble twice"
        );
        out = res.or(out);
    }

    let reassembled = out.expect("all blocks should recover after 2 losses each");
    assert_eq!(reassembled.frame_id, 42);
    assert!(!reassembled.is_idr);
    assert_eq!(reassembled.payload, payload);
}

#[test]
fn fec_handles_unaligned_tiny_and_empty_payloads_without_trailing_zeros() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0xAB],
        vec![1, 2, 3, 4, 5, 6, 7],
        vec![9; 10],
        vec![1, 2, 0, 4, 5, 6, 7, 8, 9, 10, 0xFE],
        (0..12_000).map(|i| ((i + 1) % 251) as u8).collect(),
        (0..12_001).map(|i| ((i + 3) % 251) as u8).collect(),
    ];

    for (idx, payload) in cases.iter().enumerate() {
        let frame_id = idx as u32 + 100;
        let mut shards = FecPacketizer::split_frame(frame_id, idx % 2 == 0, payload, 10, 2);
        // Drop two shards from block 0
        shards.remove(0);
        shards.remove(9);

        let mut rx = FecReassembler::new(8);
        let mut out = None;
        for shard in shards {
            out = rx.push_shard(shard).or(out);
        }
        let frame = out.expect("unaligned frame should reassemble");
        assert_eq!(frame.frame_id, frame_id);
        assert_eq!(
            frame.payload.len(),
            payload.len(),
            "exact orig_len must be preserved without trailing zero padding"
        );
        assert_eq!(&frame.payload, payload);
    }
}

#[test]
fn fec_cannot_reassemble_when_more_than_parity_shards_dropped_in_block() {
    let payload = vec![0xCD; 4096];
    let mut shards = FecPacketizer::split_frame(19, true, &payload, 10, 2);
    shards.remove(0);
    shards.remove(4);
    shards.remove(8);

    let mut rx = FecReassembler::new(8);
    for shard in shards {
        assert!(rx.push_shard(shard).is_none());
    }
}

#[test]
fn fec_shard_wire_roundtrip_and_rejects_corrupt_bytes() {
    let payload: Vec<u8> = (0..13_500).map(|i| (i % 253) as u8).collect();
    let shards = FecPacketizer::split_frame(99, true, &payload, 10, 2);

    let mut rx = FecReassembler::new(8);
    let mut out = None;
    for (seq, shard) in shards.iter().enumerate() {
        let encoded = shard.encode();
        assert!(
            encoded.len() <= 1300,
            "encoded FEC shard {} bytes should fit well inside 1500B UDP MTU",
            encoded.len()
        );
        let header = shard.to_wire_header(seq as u32, encoded.len() as u32);
        assert_eq!(header.channel, ChannelId::Video);
        assert_eq!(
            header.flags & WireHeader::FLAG_KEYFRAME,
            WireHeader::FLAG_KEYFRAME
        );
        assert_eq!(header.seq, seq as u32);
        assert_eq!(header.payload_len as usize, encoded.len());

        let decoded = FecShard::decode(&encoded).expect("wire decode should succeed");
        assert_eq!(&decoded, shard);
        out = rx.push_shard(decoded).or(out);
    }

    assert_eq!(out.expect("frame should complete").payload, payload);

    // Truncated input
    assert!(matches!(
        FecShard::decode(&[0u8; 5]),
        Err(NetError::MalformedPacket(_))
    ));

    // Trailing garbage byte
    let mut with_trailing = shards[0].encode();
    with_trailing.push(0xFF);
    assert!(matches!(
        FecShard::decode(&with_trailing),
        Err(NetError::MalformedPacket(_))
    ));
}

#[test]
fn fec_reassembler_handles_duplicates_interleaved_frames_and_late_parity() {
    let frame_a: Vec<u8> = (0..5000).map(|i| (i & 0xFF) as u8).collect();
    let frame_b: Vec<u8> = (0..5000).map(|i| ((i * 7) & 0xFF) as u8).collect();

    let shards_a = FecPacketizer::split_frame(1, true, &frame_a, 10, 2);
    let shards_b = FecPacketizer::split_frame(2, false, &frame_b, 10, 2);

    let mut rx = FecReassembler::new(8);
    let mut got_a = None;
    let mut got_b = None;

    // Push duplicates of shard 0 before completing
    assert!(rx.push_shard(shards_a[0].clone()).is_none());
    assert!(rx.push_shard(shards_a[0].clone()).is_none());

    for i in 0..shards_a.len() {
        if let Some(f) = rx.push_shard(shards_a[i].clone()) {
            assert!(got_a.is_none(), "frame A must only emit once");
            got_a = Some(f);
        }
        if let Some(f) = rx.push_shard(shards_b[i].clone()) {
            assert!(got_b.is_none(), "frame B must only emit once");
            got_b = Some(f);
        }
    }

    // Re-delivering late parity/duplicate shards after completion must return None
    assert!(rx.push_shard(shards_a[11].clone()).is_none());
    assert!(rx.push_shard(shards_b[10].clone()).is_none());

    assert_eq!(got_a.unwrap().payload, frame_a);
    assert_eq!(got_b.unwrap().payload, frame_b);
}

#[test]
fn fec_reassembler_evicts_oldest_frame_when_max_inflight_exceeded() {
    let payload1 = vec![0x11u8; 4096];
    let payload2 = vec![0x22u8; 4096];
    let payload3 = vec![0x33u8; 4096];

    let s1 = FecPacketizer::split_frame(1, false, &payload1, 10, 2);
    let s2 = FecPacketizer::split_frame(2, false, &payload2, 10, 2);
    let s3 = FecPacketizer::split_frame(3, false, &payload3, 10, 2);

    let mut rx = FecReassembler::new(2);

    // Push 9 shards of frame 1 (one short of completion)
    for shard in s1.iter().take(9) {
        assert!(rx.push_shard(shard.clone()).is_none());
    }
    // Start frame 2
    assert!(rx.push_shard(s2[0].clone()).is_none());
    // Start frame 3 -> capacity is 2, so frame 1 must be evicted
    assert!(rx.push_shard(s3[0].clone()).is_none());

    // Pushing the remaining shards 9..12 of frame 1 should NOT recover frame 1
    // because its first 9 shards were evicted (only 3 shards present < 10 needed)
    for shard in s1.iter().skip(9) {
        assert!(rx.push_shard(shard.clone()).is_none());
    }

    // Complete frame 3 (note: frame 2 was evicted by re-inserting frame 1 above! Wait: test frame 3 completes)
    let mut out3 = None;
    for shard in s3.iter().skip(1) {
        out3 = rx.push_shard(shard.clone()).or(out3);
    }
    assert_eq!(out3.unwrap().payload, payload3);
}

#[test]
fn fec_try_split_frame_rejects_invalid_parameters() {
    assert!(matches!(
        FecPacketizer::try_split_frame(1, false, b"abc", 0, 2),
        Err(NetError::InvalidFecParameters(_))
    ));
    assert!(matches!(
        FecPacketizer::try_split_frame(1, false, b"abc", 200, 57),
        Err(NetError::InvalidFecParameters(_))
    ));
    assert!(matches!(
        FecPacketizer::try_split_frame(1, false, b"abc", 10, 0),
        Err(NetError::InvalidFecParameters(_))
    ));
}

#[test]
fn arq_retransmits_only_unacked_packet_when_sack_bitmap_confirms_later() {
    let rto = Duration::from_millis(50);
    let mut queue = ReliableQueue::new(rto);

    let s1 = queue.enqueue(b"ev1".to_vec());
    let s2 = queue.enqueue(b"ev2".to_vec());
    let _s3 = queue.enqueue(b"ev3".to_vec());
    let _s4 = queue.enqueue(b"ev4".to_vec());
    let s5 = queue.enqueue(b"ev5".to_vec());
    let t_enqueued = Instant::now();

    assert_eq!(s2, s1 + 1);
    assert_eq!(s5, s1 + 4);

    // Before RTO expires, nothing is scheduled for retransmission
    assert!(queue
        .poll_retransmits(t_enqueued + Duration::from_millis(10))
        .is_empty());

    // Cumulative ACK for s1, plus SACK bits confirming s3 (s1+1+1), s4 (s1+1+2), s5 (s1+1+3).
    // Bit 0 (s1+1+0 = s2) is 0, so only s2 remains unacked.
    let sack_bitmap = (1u64 << 1) | (1u64 << 2) | (1u64 << 3);
    queue.on_ack(s1, sack_bitmap);

    let retx = queue.poll_retransmits(t_enqueued + Duration::from_millis(60));
    assert_eq!(retx.len(), 1);
    assert_eq!(retx[0].seq, s2);
    assert_eq!(retx[0].payload, b"ev2");

    // No immediate duplicate retransmit before next RTO
    assert!(queue
        .poll_retransmits(t_enqueued + Duration::from_millis(70))
        .is_empty());

    // Constant RTO (no exponential/cwnd backoff): retransmits again at +115ms
    let retx2 = queue.poll_retransmits(t_enqueued + Duration::from_millis(115));
    assert_eq!(retx2.len(), 1);
    assert_eq!(retx2[0].seq, s2);

    // Cumulative ACK advancing cleanly past s5 clears s2 as well
    queue.on_ack(s5, 0);
    assert!(queue.is_empty());
    assert!(queue
        .poll_retransmits(t_enqueued + Duration::from_millis(200))
        .is_empty());
}

#[test]
fn arq_end_to_end_sender_and_receiver_with_loss_reordering_and_duplicates() {
    let mut tx = ReliableQueue::new(Duration::from_millis(25));
    let mut rx = ReliableReceiver::new();

    let mut packets = Vec::new();
    for i in 0..10u32 {
        let payload = format!("input-{i}").into_bytes();
        let seq = tx.enqueue(payload.clone());
        packets.push(ArqPacket::new(seq, payload));
    }
    let t0 = Instant::now();

    // Deliver 0 (in order), drop 1, deliver 3 before 2, duplicate 0 and 3, drop 5, deliver 6..9
    let (out0, ack, sack) = rx.on_packet(packets[0].clone());
    assert_eq!(out0, vec![b"input-0".to_vec()]);
    assert_eq!(ack, packets[0].seq);
    assert_eq!(sack, 0);

    // Duplicate of packet 0 must not re-deliver
    let (dup0, ack, sack) = rx.on_packet(packets[0].clone());
    assert!(dup0.is_empty());
    assert_eq!(ack, packets[0].seq);
    assert_eq!(sack, 0);

    // Out of order: 3 then 2 (skipping 1)
    let (out3, ack, sack) = rx.on_packet(packets[3].clone());
    assert!(out3.is_empty());
    assert_eq!(ack, packets[0].seq);
    assert_ne!(sack, 0);

    let (out2, _, _) = rx.on_packet(packets[2].clone());
    assert!(out2.is_empty());

    // Duplicate out-of-order 3
    let (dup3, _, _) = rx.on_packet(packets[3].clone());
    assert!(dup3.is_empty());

    // Deliver 4, skip 5, deliver 6..9
    let _ = rx.on_packet(packets[4].clone());
    let _ = rx.on_packet(packets[6].clone());
    let _ = rx.on_packet(packets[7].clone());
    let _ = rx.on_packet(packets[8].clone());
    let (out9, ack, sack) = rx.on_packet(packets[9].clone());
    assert!(out9.is_empty());
    assert_eq!(ack, packets[0].seq);

    tx.on_ack(ack, sack);
    let retx = tx.poll_retransmits(t0 + Duration::from_millis(30));
    let retx_seqs: Vec<u32> = retx.iter().map(|p| p.seq).collect();
    assert_eq!(retx_seqs, vec![packets[1].seq, packets[5].seq]);

    // Deliver retransmitted packet 1 -> releases 1, 2, 3, 4 in exact order
    let (released_1_to_4, ack_after_1, sack_after_1) = rx.on_packet(retx[0].clone());
    assert_eq!(
        released_1_to_4,
        vec![
            b"input-1".to_vec(),
            b"input-2".to_vec(),
            b"input-3".to_vec(),
            b"input-4".to_vec(),
        ]
    );
    assert_eq!(ack_after_1, packets[4].seq);
    tx.on_ack(ack_after_1, sack_after_1);

    // Deliver retransmitted packet 5 -> releases 5, 6, 7, 8, 9 in exact order
    let (released_5_to_9, ack_final, sack_final) = rx.on_packet(retx[1].clone());
    assert_eq!(
        released_5_to_9,
        vec![
            b"input-5".to_vec(),
            b"input-6".to_vec(),
            b"input-7".to_vec(),
            b"input-8".to_vec(),
            b"input-9".to_vec(),
        ]
    );
    assert_eq!(ack_final, packets[9].seq);
    assert_eq!(sack_final, 0);

    tx.on_ack(ack_final, sack_final);
    assert!(tx.is_empty());
}

#[test]
fn arq_ignores_stale_acks_has_no_cwnd_cap_and_encodes_wire_header() {
    let mut tx = ReliableQueue::new(Duration::from_millis(20));
    let mut seqs = Vec::new();
    for i in 0..200u32 {
        seqs.push(tx.enqueue(vec![i as u8; 8]));
    }
    assert_eq!(tx.len(), 200);

    // Ack up to index 49
    tx.on_ack(seqs[49], 0);
    assert_eq!(tx.len(), 150);

    // Stale ack for index 10 must be ignored
    tx.on_ack(seqs[10], u64::MAX);
    assert_eq!(tx.len(), 150);

    // ArqPacket encode/decode and WireHeader helper
    let pkt = ArqPacket::new(seqs[50], b"mouse_dx_12".to_vec());
    let encoded = pkt.encode();
    let decoded = ArqPacket::decode(&encoded).expect("arq decode should succeed");
    assert_eq!(decoded, pkt);

    let hdr = pkt
        .to_wire_header(ChannelId::Input)
        .expect("header fits u32");
    assert_eq!(hdr.channel, ChannelId::Input);
    assert_eq!(
        hdr.flags & WireHeader::FLAG_RELIABLE,
        WireHeader::FLAG_RELIABLE
    );
    assert_eq!(hdr.seq, seqs[50]);
    assert_eq!(hdr.payload_len as usize, pkt.payload.len());
}

#[test]
fn fec_rejects_forged_block_count_and_orig_len_mismatch() {
    let forged = FecShard {
        frame_id: 777,
        is_idr: true,
        orig_len: 1,
        block_idx: 0,
        block_count: u16::MAX,
        shard_idx: 0,
        data_shards: 200,
        parity_shards: 56,
        data: vec![0xAA],
    };

    let wire = forged.encode();
    assert!(matches!(
        FecShard::decode(&wire),
        Err(NetError::MalformedPacket(_))
    ));

    // Also verify push_shard rejects it safely without allocating or evicting valid inflight frames.
    let valid_payload = b"valid-frame-payload";
    let valid_shards = FecPacketizer::split_frame(1, false, valid_payload, 4, 2);
    let mut rx = FecReassembler::new(1);
    assert!(rx.push_shard(valid_shards[0].clone()).is_none());
    assert!(rx.push_shard(forged).is_none());

    let mut out = None;
    for shard in valid_shards.into_iter().skip(1) {
        out = rx.push_shard(shard).or(out);
    }
    let reassembled = out.expect("valid inflight frame must not be evicted by forged shard");
    assert_eq!(reassembled.payload, valid_payload);
}
