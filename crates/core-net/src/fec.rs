//! Adaptive Reed-Solomon Forward Error Correction (FEC) for real-time video frames.

use std::collections::{HashMap, HashSet, VecDeque};

use bytes::{Buf, BufMut, BytesMut};
use core_protocol::{ChannelId, WireHeader};
use reed_solomon_erasure::galois_8::ReedSolomon;

use crate::NetError;

/// Maximum payload bytes per FEC shard so encoded UDP datagrams stay inside a 1,500-byte Ethernet MTU.
pub const MAX_SHARD_DATA_BYTES: usize = 1200;

/// Fixed big-endian header size prepended to every serialized [`FecShard`].
///
/// Layout (21 bytes):
/// `[frame_id: u32][orig_len: u32][block_idx: u16][block_count: u16][shard_idx: u16]`
/// `[data_shards: u16][parity_shards: u16][flags: u8][data_len: u16]`
pub const FEC_SHARD_HEADER_LEN: usize = 21;

const FLAG_IDR: u8 = 1 << 0;
const VALID_FLAGS_MASK: u8 = FLAG_IDR;
const GF256_MAX_SHARDS: usize = 256;
const MAX_BLOCKS_PER_FRAME: u16 = 512;
const MIN_COMPLETED_HISTORY: usize = 256;

/// Single encoded Reed-Solomon shard belonging to a video frame block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FecShard {
    pub frame_id: u32,
    pub is_idr: bool,
    pub orig_len: u32,
    pub block_idx: u16,
    pub block_count: u16,
    pub shard_idx: u16,
    pub data_shards: u16,
    pub parity_shards: u16,
    pub data: Vec<u8>,
}

impl FecShard {
    /// Serializes this shard into a compact big-endian buffer ready for UDP/relay transport.
    pub fn encode(&self) -> Vec<u8> {
        self.try_encode()
            .expect("FecShard::encode requires shard payload <= u16::MAX bytes")
    }

    /// Serializes this shard into a compact big-endian buffer, returning an error if `data` exceeds `u16::MAX`.
    pub fn try_encode(&self) -> Result<Vec<u8>, NetError> {
        let data_len = u16::try_from(self.data.len()).map_err(|_| {
            NetError::InvalidFecParameters(format!(
                "shard payload length {} exceeds u16::MAX",
                self.data.len()
            ))
        })?;
        let mut buf = BytesMut::with_capacity(FEC_SHARD_HEADER_LEN + self.data.len());
        buf.put_u32(self.frame_id);
        buf.put_u32(self.orig_len);
        buf.put_u16(self.block_idx);
        buf.put_u16(self.block_count);
        buf.put_u16(self.shard_idx);
        buf.put_u16(self.data_shards);
        buf.put_u16(self.parity_shards);
        buf.put_u8(if self.is_idr { FLAG_IDR } else { 0 });
        buf.put_u16(data_len);
        buf.extend_from_slice(&self.data);
        Ok(buf.to_vec())
    }

    /// Deserializes and validates a big-endian encoded [`FecShard`].
    pub fn decode(mut bytes: &[u8]) -> Result<Self, NetError> {
        if bytes.len() < FEC_SHARD_HEADER_LEN {
            return Err(NetError::MalformedPacket(format!(
                "truncated FEC shard header: expected at least {FEC_SHARD_HEADER_LEN} bytes, got {}",
                bytes.len()
            )));
        }

        let frame_id = bytes.get_u32();
        let orig_len = bytes.get_u32();
        let block_idx = bytes.get_u16();
        let block_count = bytes.get_u16();
        let shard_idx = bytes.get_u16();
        let data_shards = bytes.get_u16();
        let parity_shards = bytes.get_u16();
        let flags = bytes.get_u8();
        let data_len = bytes.get_u16();

        if flags & !VALID_FLAGS_MASK != 0 {
            return Err(NetError::MalformedPacket(format!(
                "invalid FEC shard flags byte: {flags:#x}"
            )));
        }
        validate_shard_geometry(
            orig_len,
            data_shards as usize,
            parity_shards as usize,
            shard_idx as usize,
            block_idx,
            block_count,
            data_len as usize,
        )
        .map_err(NetError::MalformedPacket)?;

        if bytes.len() != data_len as usize {
            return Err(NetError::MalformedPacket(format!(
                "FEC shard payload length mismatch: header declares {data_len} bytes, buffer has {}",
                bytes.len()
            )));
        }

        Ok(Self {
            frame_id,
            is_idr: (flags & FLAG_IDR) != 0,
            orig_len,
            block_idx,
            block_count,
            shard_idx,
            data_shards,
            parity_shards,
            data: bytes.to_vec(),
        })
    }

    /// Builds a multiplexed [`WireHeader`] for transmitting this video FEC shard with packet `seq`.
    pub const fn to_wire_header(&self, seq: u32, encoded_len: u32) -> WireHeader {
        let flags = if self.is_idr {
            WireHeader::FLAG_KEYFRAME
        } else {
            0
        };
        WireHeader::new(ChannelId::Video, flags, seq, encoded_len)
    }
}

/// Complete video frame reconstructed from received data/parity FEC shards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledFrame {
    pub frame_id: u32,
    pub is_idr: bool,
    pub payload: Vec<u8>,
}

/// Splits encoded video frames into MTU-bounded Reed-Solomon data and parity shards.
pub struct FecPacketizer;

impl FecPacketizer {
    /// Splits `payload` into one or more sequential Reed-Solomon blocks of `data_shards + parity_shards`
    /// shards, ensuring each shard payload stays at or below [`MAX_SHARD_DATA_BYTES`].
    ///
    /// # Panics
    ///
    /// Panics if `data_shards == 0`, `parity_shards == 0`, `data_shards + parity_shards > 256`,
    /// or `payload` exceeds maximum representable frame/block bounds. Use [`Self::try_split_frame`]
    /// for fallible validation.
    pub fn split_frame(
        frame_id: u32,
        is_idr: bool,
        payload: &[u8],
        data_shards: usize,
        parity_shards: usize,
    ) -> Vec<FecShard> {
        Self::try_split_frame(frame_id, is_idr, payload, data_shards, parity_shards)
            .expect("invalid FEC parameters in FecPacketizer::split_frame")
    }

    /// Fallible variant of [`Self::split_frame`].
    pub fn try_split_frame(
        frame_id: u32,
        is_idr: bool,
        payload: &[u8],
        data_shards: usize,
        parity_shards: usize,
    ) -> Result<Vec<FecShard>, NetError> {
        let rs = build_codec(data_shards, parity_shards)?;
        let orig_len = u32::try_from(payload.len()).map_err(|_| {
            NetError::InvalidFecParameters(format!(
                "frame payload length {} exceeds u32::MAX",
                payload.len()
            ))
        })?;

        let block_capacity = data_shards
            .checked_mul(MAX_SHARD_DATA_BYTES)
            .ok_or_else(|| NetError::InvalidFecParameters("FEC block capacity overflow".into()))?;

        let blocks: Vec<&[u8]> = if payload.is_empty() {
            vec![&[]]
        } else {
            payload.chunks(block_capacity).collect()
        };

        let block_count = u16::try_from(blocks.len())
            .ok()
            .filter(|&count| count <= MAX_BLOCKS_PER_FRAME)
            .ok_or_else(|| {
                NetError::InvalidFecParameters(format!(
                    "frame requires {} FEC blocks, exceeding maximum {MAX_BLOCKS_PER_FRAME}",
                    blocks.len()
                ))
            })?;

        let total_shards = data_shards + parity_shards;
        let data_shards_u16 = data_shards as u16;
        let parity_shards_u16 = parity_shards as u16;
        let mut out = Vec::with_capacity(blocks.len() * total_shards);

        for (block_idx_usize, block_payload) in blocks.into_iter().enumerate() {
            let shard_len = block_payload.len().max(1).div_ceil(data_shards);
            let mut shards = vec![vec![0u8; shard_len]; total_shards];
            for (i, chunk) in block_payload.chunks(shard_len).enumerate() {
                shards[i][..chunk.len()].copy_from_slice(chunk);
            }

            rs.encode(&mut shards)
                .map_err(|err| NetError::Fec(err.to_string()))?;

            let block_idx = block_idx_usize as u16;
            for (shard_idx, data) in shards.into_iter().enumerate() {
                out.push(FecShard {
                    frame_id,
                    is_idr,
                    orig_len,
                    block_idx,
                    block_count,
                    shard_idx: shard_idx as u16,
                    data_shards: data_shards_u16,
                    parity_shards: parity_shards_u16,
                    data,
                });
            }
        }

        Ok(out)
    }
}

struct BlockBuffer {
    shard_len: Option<usize>,
    shards: Vec<Option<Vec<u8>>>,
    received: usize,
    decoded: Option<Vec<u8>>,
}

impl BlockBuffer {
    fn new(total_shards: usize) -> Self {
        Self {
            shard_len: None,
            shards: vec![None; total_shards],
            received: 0,
            decoded: None,
        }
    }
}

struct FrameBuffer {
    is_idr: bool,
    orig_len: u32,
    block_count: u16,
    data_shards: u16,
    parity_shards: u16,
    blocks: Vec<BlockBuffer>,
    completed_blocks: usize,
}

impl FrameBuffer {
    fn from_first_shard(shard: &FecShard) -> Self {
        let total_shards = shard.data_shards as usize + shard.parity_shards as usize;
        let blocks = (0..shard.block_count)
            .map(|_| BlockBuffer::new(total_shards))
            .collect();
        Self {
            is_idr: shard.is_idr,
            orig_len: shard.orig_len,
            block_count: shard.block_count,
            data_shards: shard.data_shards,
            parity_shards: shard.parity_shards,
            blocks,
            completed_blocks: 0,
        }
    }

    fn matches_shard(&self, shard: &FecShard) -> bool {
        self.is_idr == shard.is_idr
            && self.orig_len == shard.orig_len
            && self.block_count == shard.block_count
            && self.data_shards == shard.data_shards
            && self.parity_shards == shard.parity_shards
    }
}

/// Bounded in-flight video FEC reassembler handling out-of-order, duplicate, and lost shards.
pub struct FecReassembler {
    max_inflight_frames: usize,
    inflight: HashMap<u32, FrameBuffer>,
    insertion_order: VecDeque<u32>,
    completed_set: HashSet<u32>,
    completed_order: VecDeque<u32>,
    completed_cap: usize,
    codecs: HashMap<(usize, usize), ReedSolomon>,
}

impl FecReassembler {
    /// Creates a reassembler retaining at most `max_inflight_frames` concurrent incomplete frames.
    pub fn new(max_inflight_frames: usize) -> Self {
        let completed_cap = max_inflight_frames
            .saturating_mul(4)
            .max(MIN_COMPLETED_HISTORY);
        Self {
            max_inflight_frames,
            inflight: HashMap::with_capacity(max_inflight_frames),
            insertion_order: VecDeque::with_capacity(max_inflight_frames),
            completed_set: HashSet::with_capacity(completed_cap),
            completed_order: VecDeque::with_capacity(completed_cap),
            completed_cap,
            codecs: HashMap::new(),
        }
    }

    /// Feeds one [`FecShard`] into the reassembler, returning [`ReassembledFrame`] once all blocks
    /// of that `frame_id` have recovered and exact `orig_len` bytes are assembled.
    pub fn push_shard(&mut self, shard: FecShard) -> Option<ReassembledFrame> {
        if self.max_inflight_frames == 0 || self.completed_set.contains(&shard.frame_id) {
            return None;
        }

        let data_shards = shard.data_shards as usize;
        let parity_shards = shard.parity_shards as usize;
        let shard_idx = shard.shard_idx as usize;
        if validate_shard_geometry(
            shard.orig_len,
            data_shards,
            parity_shards,
            shard_idx,
            shard.block_idx,
            shard.block_count,
            shard.data.len(),
        )
        .is_err()
        {
            return None;
        }

        if !self.inflight.contains_key(&shard.frame_id) {
            while self.inflight.len() >= self.max_inflight_frames {
                if let Some(evicted_id) = self.insertion_order.pop_front() {
                    self.inflight.remove(&evicted_id);
                } else {
                    break;
                }
            }
            self.insertion_order.push_back(shard.frame_id);
            self.inflight
                .insert(shard.frame_id, FrameBuffer::from_first_shard(&shard));
        }

        let frame_id = shard.frame_id;
        let block_idx = shard.block_idx as usize;

        let frame_ready = {
            let frame = self.inflight.get_mut(&frame_id)?;
            if !frame.matches_shard(&shard) {
                return None;
            }

            let block = &mut frame.blocks[block_idx];
            if block.decoded.is_some() {
                return None;
            }
            match block.shard_len {
                Some(expected) if expected != shard.data.len() => return None,
                None => block.shard_len = Some(shard.data.len()),
                Some(_) => {}
            }
            if block.shards[shard_idx].is_some() {
                return None;
            }

            block.shards[shard_idx] = Some(shard.data);
            block.received += 1;

            if block.received >= data_shards {
                let decoded_block = if block.shards[..data_shards].iter().all(Option::is_some) {
                    concat_data_shards(&block.shards[..data_shards])
                } else {
                    let rs = match self.codecs.get(&(data_shards, parity_shards)) {
                        Some(existing) => existing,
                        None => {
                            let created = build_codec(data_shards, parity_shards).ok()?;
                            self.codecs.insert((data_shards, parity_shards), created);
                            self.codecs
                                .get(&(data_shards, parity_shards))
                                .expect("codec just inserted")
                        }
                    };
                    if rs.reconstruct_data(&mut block.shards).is_err() {
                        return None;
                    }
                    concat_data_shards(&block.shards[..data_shards])
                };

                block.shards = Vec::new();
                block.decoded = Some(decoded_block);
                frame.completed_blocks += 1;
            }

            frame.completed_blocks == frame.block_count as usize
        };

        if !frame_ready {
            return None;
        }

        let frame = self.remove_inflight(frame_id)?;
        let orig_len = frame.orig_len as usize;
        let total_len: usize = frame
            .blocks
            .iter()
            .filter_map(|b| b.decoded.as_ref().map(Vec::len))
            .sum();
        let last_block_len = frame
            .blocks
            .last()
            .and_then(|b| b.decoded.as_ref().map(Vec::len))
            .unwrap_or(0);
        let prefix_len = total_len.saturating_sub(last_block_len);

        if orig_len < prefix_len || orig_len > total_len {
            return None;
        }

        let mut payload = Vec::with_capacity(total_len);
        for block in frame.blocks {
            if let Some(mut chunk) = block.decoded {
                payload.append(&mut chunk);
            }
        }
        payload.truncate(orig_len);

        self.mark_completed(frame_id);

        Some(ReassembledFrame {
            frame_id,
            is_idr: frame.is_idr,
            payload,
        })
    }

    fn remove_inflight(&mut self, frame_id: u32) -> Option<FrameBuffer> {
        self.insertion_order.retain(|&id| id != frame_id);
        self.inflight.remove(&frame_id)
    }

    fn mark_completed(&mut self, frame_id: u32) {
        if self.completed_set.insert(frame_id) {
            if self.completed_order.len() >= self.completed_cap {
                if let Some(oldest) = self.completed_order.pop_front() {
                    self.completed_set.remove(&oldest);
                }
            }
            self.completed_order.push_back(frame_id);
        }
    }
}

fn concat_data_shards(shards: &[Option<Vec<u8>>]) -> Vec<u8> {
    let total_len: usize = shards.iter().filter_map(|s| s.as_ref().map(Vec::len)).sum();
    let mut out = Vec::with_capacity(total_len);
    for shard in shards.iter().flatten() {
        out.extend_from_slice(shard);
    }
    out
}

fn build_codec(data_shards: usize, parity_shards: usize) -> Result<ReedSolomon, NetError> {
    if data_shards == 0 || parity_shards == 0 {
        return Err(NetError::InvalidFecParameters(format!(
            "data_shards ({data_shards}) and parity_shards ({parity_shards}) must both be >= 1"
        )));
    }
    let total_shards = data_shards.checked_add(parity_shards).ok_or_else(|| {
        NetError::InvalidFecParameters("data_shards + parity_shards overflowed".into())
    })?;
    if total_shards > GF256_MAX_SHARDS {
        return Err(NetError::InvalidFecParameters(format!(
            "total shards ({total_shards}) exceeds GF(2^8) maximum of {GF256_MAX_SHARDS}"
        )));
    }
    ReedSolomon::new(data_shards, parity_shards)
        .map_err(|err| NetError::InvalidFecParameters(err.to_string()))
}

fn validate_shard_geometry(
    orig_len: u32,
    data_shards: usize,
    parity_shards: usize,
    shard_idx: usize,
    block_idx: u16,
    block_count: u16,
    data_len: usize,
) -> Result<(), String> {
    if data_shards == 0 || parity_shards == 0 {
        return Err(format!(
            "data_shards ({data_shards}) and parity_shards ({parity_shards}) must both be >= 1"
        ));
    }
    let Some(total_shards) = data_shards.checked_add(parity_shards) else {
        return Err("total shard count overflow".into());
    };
    if total_shards > GF256_MAX_SHARDS {
        return Err(format!(
            "total shards ({total_shards}) exceeds GF(2^8) limit {GF256_MAX_SHARDS}"
        ));
    }
    if shard_idx >= total_shards {
        return Err(format!(
            "shard_idx ({shard_idx}) out of bounds for {total_shards} total shards"
        ));
    }
    if block_count == 0 || block_count > MAX_BLOCKS_PER_FRAME || block_idx >= block_count {
        return Err(format!(
            "block_idx ({block_idx}) / block_count ({block_count}) out of bounds (max {MAX_BLOCKS_PER_FRAME})"
        ));
    }
    let Some(block_capacity) = data_shards.checked_mul(MAX_SHARD_DATA_BYTES) else {
        return Err("FEC block capacity overflow".into());
    };
    let expected_blocks = if orig_len == 0 {
        1
    } else {
        (orig_len as usize).div_ceil(block_capacity)
    };
    if block_count as usize != expected_blocks {
        return Err(format!(
            "block_count ({block_count}) does not match expected {expected_blocks} for orig_len ({orig_len}) and data_shards ({data_shards})"
        ));
    }
    if data_len == 0 {
        return Err("FEC shard payload cannot be empty".into());
    }
    Ok(())
}
