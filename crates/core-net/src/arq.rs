//! Low-latency Selective-ARQ reliable UDP channel without TCP-style congestion backoff.
//!
//! Sequence numbering starts at `1` (`u32`, wrapping cleanly on `2^32`).
//! Cumulative `ack_seq` is inclusive (confirming all packets up to and including `ack_seq`,
//! with `0` before packet `1` is acknowledged).
//! In `sack_bitmap: u64`, bit `i` (`0..64`) confirms sequence number `ack_seq.wrapping_add(1 + i as u32)`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, BytesMut};
use core_protocol::{ChannelId, WireHeader};

use crate::NetError;

const DEFAULT_RTO: Duration = Duration::from_millis(25);
const ARQ_PACKET_HEADER_LEN: usize = 4;
const MAX_OOO_WINDOW: u32 = 1024;

/// Sequenced payload carried over a reliable Selective-ARQ channel (`Input`, `Control`, `Clipboard`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArqPacket {
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl ArqPacket {
    /// Creates a new [`ArqPacket`].
    pub fn new(seq: u32, payload: Vec<u8>) -> Self {
        Self { seq, payload }
    }

    /// Serializes `[seq: u32 BE][payload...]` into a wire byte vector.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = BytesMut::with_capacity(ARQ_PACKET_HEADER_LEN + self.payload.len());
        buf.put_u32(self.seq);
        buf.extend_from_slice(&self.payload);
        buf.to_vec()
    }

    /// Deserializes `[seq: u32 BE][payload...]` from `bytes`.
    pub fn decode(mut bytes: &[u8]) -> Result<Self, NetError> {
        if bytes.len() < ARQ_PACKET_HEADER_LEN {
            return Err(NetError::MalformedPacket(format!(
                "truncated ARQ packet: expected at least {ARQ_PACKET_HEADER_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let seq = bytes.get_u32();
        Ok(Self {
            seq,
            payload: bytes.to_vec(),
        })
    }

    /// Builds a [`WireHeader`] tagged with [`WireHeader::FLAG_RELIABLE`] for `channel`.
    pub fn to_wire_header(&self, channel: ChannelId) -> Result<WireHeader, NetError> {
        let payload_len = u32::try_from(self.payload.len()).map_err(|_| {
            NetError::MalformedPacket(format!(
                "ARQ payload length {} exceeds u32::MAX",
                self.payload.len()
            ))
        })?;
        Ok(WireHeader::new(
            channel,
            WireHeader::FLAG_RELIABLE,
            self.seq,
            payload_len,
        ))
    }
}

struct InflightEntry {
    packet: ArqPacket,
    last_sent: Instant,
}

/// Sender-side Selective-ARQ retransmission queue with fixed low-latency RTO and no cwnd throttling.
pub struct ReliableQueue {
    rto: Duration,
    next_seq: u32,
    last_acked: u32,
    inflight: VecDeque<InflightEntry>,
}

impl Default for ReliableQueue {
    fn default() -> Self {
        Self::new(DEFAULT_RTO)
    }
}

impl ReliableQueue {
    /// Creates a new queue using fixed retransmission timeout `rto`.
    pub fn new(rto: Duration) -> Self {
        Self {
            rto,
            next_seq: 1,
            last_acked: 0,
            inflight: VecDeque::new(),
        }
    }

    /// Assigns the next monotonic `u32` sequence number, tracks `payload` for ARQ, and returns `seq`.
    pub fn enqueue(&mut self, payload: Vec<u8>) -> u32 {
        self.enqueue_at(payload, Instant::now())
    }

    /// Deterministic timestamp variant of [`Self::enqueue`].
    pub fn enqueue_at(&mut self, payload: Vec<u8>, now: Instant) -> u32 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.inflight.push_back(InflightEntry {
            packet: ArqPacket { seq, payload },
            last_sent: now,
        });
        seq
    }

    /// Returns the number of unacknowledged packets currently awaiting confirmation.
    pub fn len(&self) -> usize {
        self.inflight.len()
    }

    /// Returns `true` when all previously enqueued packets have been acknowledged.
    pub fn is_empty(&self) -> bool {
        self.inflight.is_empty()
    }

    /// Looks up an unacknowledged packet by `seq` (useful when sending an initial transmission).
    pub fn get(&self, seq: u32) -> Option<&ArqPacket> {
        self.inflight
            .iter()
            .find(|entry| entry.packet.seq == seq)
            .map(|entry| &entry.packet)
    }

    /// Applies a cumulative `ack_seq` (evicting all packets up to and including `ack_seq`)
    /// plus `sack_bitmap` (where bit `i` confirms `ack_seq.wrapping_add(1 + i as u32)`).
    pub fn on_ack(&mut self, ack_seq: u32, sack_bitmap: u64) {
        let last_sent = self.next_seq.wrapping_sub(1);
        let max_adv = last_sent.wrapping_sub(self.last_acked);
        if max_adv == 0 && self.inflight.is_empty() {
            return;
        }

        let adv = ack_seq.wrapping_sub(self.last_acked);
        // Ignore stale ACKs from behind `last_acked` or bogus ACKs ahead of `last_sent`.
        if adv > max_adv {
            return;
        }

        let prev_acked = self.last_acked;
        if adv > 0 {
            self.inflight
                .retain(|entry| entry.packet.seq.wrapping_sub(prev_acked) > adv);
            self.last_acked = ack_seq;
        }

        if sack_bitmap != 0 {
            self.inflight.retain(|entry| {
                let delta = entry.packet.seq.wrapping_sub(ack_seq);
                if (1..=64).contains(&delta) {
                    let bit = 1u64 << (delta - 1);
                    (sack_bitmap & bit) == 0
                } else {
                    true
                }
            });
        }
    }

    /// Returns all unacknowledged packets whose `rto` has elapsed by `now`, resetting their timers.
    pub fn poll_retransmits(&mut self, now: Instant) -> Vec<ArqPacket> {
        let mut out = Vec::new();
        for entry in &mut self.inflight {
            if now.saturating_duration_since(entry.last_sent) >= self.rto {
                entry.last_sent = now;
                out.push(entry.packet.clone());
            }
        }
        out
    }
}

/// Receiver-side Selective-ARQ reorder buffer producing ordered payloads and `(ack_seq, sack_bitmap)`.
#[derive(Debug, Default)]
pub struct ReliableReceiver {
    last_contiguous: u32,
    ooo: VecDeque<Option<Vec<u8>>>,
}

impl ReliableReceiver {
    /// Creates a new [`ReliableReceiver`] expecting sequence number `1` first (`ack_seq` starts at `0`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingests `pkt`, returning `(ordered_payloads, ack_seq, sack_bitmap)`.
    ///
    /// - `ack_seq` is the highest contiguous sequence number received (inclusive).
    /// - Bit `i` of `sack_bitmap` (`0..64`) indicates `ack_seq.wrapping_add(1 + i as u32)` is buffered.
    pub fn on_packet(&mut self, pkt: ArqPacket) -> (Vec<Vec<u8>>, u32, u64) {
        let delta = pkt.seq.wrapping_sub(self.last_contiguous);
        if delta == 0 || delta > MAX_OOO_WINDOW {
            return (Vec::new(), self.last_contiguous, self.sack_bitmap());
        }

        if delta == 1 {
            let mut delivered = vec![pkt.payload];
            self.last_contiguous = self.last_contiguous.wrapping_add(1);
            if !self.ooo.is_empty() {
                let _ = self.ooo.pop_front();
            }
            while matches!(self.ooo.front(), Some(Some(_))) {
                if let Some(Some(next_payload)) = self.ooo.pop_front() {
                    delivered.push(next_payload);
                    self.last_contiguous = self.last_contiguous.wrapping_add(1);
                }
            }
            return (delivered, self.last_contiguous, self.sack_bitmap());
        }

        let idx = (delta - 1) as usize;
        if self.ooo.len() <= idx {
            self.ooo.resize_with(idx + 1, || None);
        }
        if self.ooo[idx].is_none() {
            self.ooo[idx] = Some(pkt.payload);
        }

        (Vec::new(), self.last_contiguous, self.sack_bitmap())
    }

    /// Returns the current `(ack_seq, sack_bitmap)` snapshot without ingesting a packet.
    pub fn ack_state(&self) -> (u32, u64) {
        (self.last_contiguous, self.sack_bitmap())
    }

    fn sack_bitmap(&self) -> u64 {
        let mut bitmap = 0u64;
        for (i, slot) in self.ooo.iter().take(64).enumerate() {
            if slot.is_some() {
                bitmap |= 1u64 << i;
            }
        }
        bitmap
    }
}
