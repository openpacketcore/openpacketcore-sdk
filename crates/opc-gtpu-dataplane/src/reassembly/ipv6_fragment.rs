//! Bounded, sans-IO RFC 8200 section 4.5 IPv6 fragment reassembly helper.
//!
//! Reassembles fragmented IPv6 packets keyed by a caller-supplied namespace or
//! tunnel `scope` plus the RFC 8200 section 4.5 `(Source Address, Destination
//! Address, Fragment Identification)` tuple. Each incomplete train expires
//! strictly 60 seconds after reception of its **first-arriving** fragment
//! ([`IPV6_FRAGMENT_REASSEMBLY_TIMEOUT`]), isolating timeout and overlap drops
//! (`RFC 5722`) to that single train while leaving concurrent in-flight trains
//! and unfragmented packets untouched. Atomic fragments (`Fragment Offset == 0`
//! and `M == 0`, `RFC 6946` / `RFC 8200` section 4.5) are processed
//! independently without interacting with buffered trains.
//!
//! This host-side primitive is independent of the eBPF tc datapath's outer-IPv6
//! fragment contract, which continues to report
//! [`GtpuDownlinkFragmentContract::Unsupported`](crate::GtpuDownlinkFragmentContract::Unsupported).

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};

/// RFC 8200 section 4.5 fragment reassembly timeout (60 seconds from reception
/// of the first-arriving fragment of a train).
pub const IPV6_FRAGMENT_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(60);

const IPV6_BASE_HEADER_LEN: usize = 40;
const IPV6_FRAGMENT_HEADER_LEN: usize = 8;
const NEXT_HEADER_HOP_BY_HOP: u8 = 0;
const NEXT_HEADER_ROUTING: u8 = 43;
const NEXT_HEADER_FRAGMENT: u8 = 44;
const NEXT_HEADER_AUTH: u8 = 51;
const NEXT_HEADER_DEST_OPTIONS: u8 = 60;
const MAX_UNFRAGMENTABLE_EXTENSIONS: usize = 8;

/// Resource limits for [`Ipv6FragmentReassembler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6FragmentReassemblyConfig {
    max_trains: usize,
    max_fragments_per_train: usize,
    max_inflight_bytes: usize,
}

impl Default for Ipv6FragmentReassemblyConfig {
    fn default() -> Self {
        Self {
            max_trains: 256,
            max_fragments_per_train: 64,
            max_inflight_bytes: 1_048_576,
        }
    }
}

impl Ipv6FragmentReassemblyConfig {
    /// Construct validated bounds (`max_trains >= 1`,
    /// `max_fragments_per_train >= 2`, `max_inflight_bytes >= 1280`).
    #[must_use]
    pub const fn new(
        max_trains: usize,
        max_fragments_per_train: usize,
        max_inflight_bytes: usize,
    ) -> Option<Self> {
        if max_trains == 0 || max_fragments_per_train < 2 || max_inflight_bytes < 1_280 {
            return None;
        }
        Some(Self {
            max_trains,
            max_fragments_per_train,
            max_inflight_bytes,
        })
    }

    /// Maximum concurrent incomplete fragment trains.
    #[must_use]
    pub const fn max_trains(&self) -> usize {
        self.max_trains
    }

    /// Maximum buffered fragments per train.
    #[must_use]
    pub const fn max_fragments_per_train(&self) -> usize {
        self.max_fragments_per_train
    }

    /// Maximum total buffered octets across all active trains.
    #[must_use]
    pub const fn max_inflight_bytes(&self) -> usize {
        self.max_inflight_bytes
    }
}

/// Scoped RFC 8200 section 4.5 fragment train key.
///
/// `Debug` redacts addresses, fragment identification, and scope.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6FragmentReassemblyKey {
    scope: u64,
    source: [u8; 16],
    destination: [u8; 16],
    identification: u32,
}

impl fmt::Debug for Ipv6FragmentReassemblyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ipv6FragmentReassemblyKey(<redacted>)")
    }
}

impl Ipv6FragmentReassemblyKey {
    /// Construct a scoped fragment reassembly key.
    #[must_use]
    pub const fn new(
        scope: u64,
        source: Ipv6Addr,
        destination: Ipv6Addr,
        identification: u32,
    ) -> Self {
        Self {
            scope,
            source: source.octets(),
            destination: destination.octets(),
            identification,
        }
    }
}

/// Value-free summary of one expired incomplete IPv6 fragment train.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6ExpiredFragmentTrain {
    /// Whether the offset-zero fragment had arrived before expiration
    /// (RFC 8200 section 4.5 ICMPv6 Time Exceeded precondition).
    pub first_fragment_received: bool,
    /// Number of buffered fragments discarded with this expired train.
    pub buffered_fragments: usize,
}

/// Value-free counters for [`Ipv6FragmentReassembler`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6FragmentReassemblyCounters {
    /// Complete unfragmented IPv6 packets observed without buffering.
    pub unfragmented_passthrough: u64,
    /// Complete IPv6 packets reassembled (including RFC 6946 atomic fragments).
    pub packets_reassembled: u64,
    /// Incomplete fragment trains discarded after the 60-second timeout.
    pub trains_expired: u64,
    /// Individual buffered fragments discarded when their train expired.
    pub fragments_discarded_expired: u64,
    /// Fragment trains silently discarded due to RFC 5722 / RFC 8200 overlaps.
    pub trains_discarded_overlap: u64,
    /// Malformed IPv6 or Fragment Header inputs rejected.
    pub malformed_fragments: u64,
    /// Fragments refused because active non-expired trains reached capacity.
    pub capacity_exhausted: u64,
}

/// Result of offering one IPv6 packet to [`Ipv6FragmentReassembler::ingest`].
#[derive(Clone, PartialEq, Eq)]
pub enum Ipv6FragmentReassemblyOutcome {
    /// The packet carries no IPv6 Fragment Header and needs no reassembly.
    Unfragmented,
    /// The fragment was accepted into its scoped train and awaits siblings.
    Buffered,
    /// All fragments of the train arrived (or an atomic fragment was stripped),
    /// yielding the complete unfragmented IPv6 packet.
    Reassembled(Bytes),
}

impl fmt::Debug for Ipv6FragmentReassemblyOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unfragmented => f.write_str("Unfragmented"),
            Self::Buffered => f.write_str("Buffered"),
            Self::Reassembled(bytes) => f
                .debug_struct("Reassembled")
                .field("packet_len", &bytes.len())
                .field("bytes", &"<redacted>")
                .finish(),
        }
    }
}

/// Value-free refusal reason for [`Ipv6FragmentReassembler::ingest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Ipv6FragmentReassemblyError {
    /// Base IPv6 header or pre-fragment extension header framing is invalid.
    #[error("malformed IPv6 header")]
    MalformedHeader,
    /// Pre-fragment extension header chain exceeded the bounded walk limit.
    #[error("IPv6 extension header chain too long")]
    ExtensionChainTooLong,
    /// IPv6 Fragment Header is truncated, empty, or carries invalid next-header type.
    #[error("malformed IPv6 fragment header")]
    MalformedFragmentHeader,
    /// Non-terminal fragment (`M == 1`) payload length is not a multiple of 8 octets.
    #[error("unaligned IPv6 fragment payload length")]
    UnalignedFragment,
    /// Reassembled IPv6 Payload Length would exceed 65,535 octets.
    #[error("reassembled IPv6 payload exceeds 65535 octets")]
    PayloadTooLarge,
    /// Overlapping fragment detected; the entire train was discarded (RFC 5722).
    #[error("overlapping IPv6 fragment discarded train")]
    OverlappingFragment,
    /// Fragment end conflicts with the train's previously observed tail length.
    #[error("conflicting IPv6 fragment tail length")]
    ConflictingLength,
    /// Reassembly table or byte budget is full of non-expired trains.
    #[error("IPv6 fragment reassembly capacity exhausted")]
    CapacityExhausted,
}

struct UnfragmentablePart {
    bytes: Bytes,
    prev_next_header_offset: usize,
    inner_next_header: u8,
}

struct FragmentSegment {
    offset: usize,
    bytes: Bytes,
}

impl FragmentSegment {
    fn end(&self) -> usize {
        self.offset.saturating_add(self.bytes.len())
    }
}

struct FragmentTrain {
    first_arrival: Instant,
    unfragmentable: Option<UnfragmentablePart>,
    total_fragmentable_len: Option<usize>,
    received_fragmentable_bytes: usize,
    buffered_bytes: usize,
    segments: Vec<FragmentSegment>,
}

impl FragmentTrain {
    fn new(first_arrival: Instant) -> Self {
        Self {
            first_arrival,
            unfragmentable: None,
            total_fragmentable_len: None,
            received_fragmentable_bytes: 0,
            buffered_bytes: 0,
            segments: Vec::new(),
        }
    }

    fn max_end(&self) -> usize {
        self.segments
            .iter()
            .map(FragmentSegment::end)
            .max()
            .unwrap_or(0)
    }
}

/// Bounded, sans-IO RFC 8200 section 4.5 IPv6 fragment reassembler.
pub struct Ipv6FragmentReassembler {
    config: Ipv6FragmentReassemblyConfig,
    trains: BTreeMap<Ipv6FragmentReassemblyKey, FragmentTrain>,
    inflight_bytes: usize,
    counters: Ipv6FragmentReassemblyCounters,
}

impl Default for Ipv6FragmentReassembler {
    fn default() -> Self {
        Self::with_config(Ipv6FragmentReassemblyConfig::default())
    }
}

impl fmt::Debug for Ipv6FragmentReassembler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ipv6FragmentReassembler")
            .field("config", &self.config)
            .field("active_trains", &self.trains.len())
            .field("inflight_bytes", &self.inflight_bytes)
            .field("counters", &self.counters)
            .finish()
    }
}

impl Ipv6FragmentReassembler {
    /// Construct a reassembler with explicit resource bounds.
    #[must_use]
    pub const fn with_config(config: Ipv6FragmentReassemblyConfig) -> Self {
        Self {
            config,
            trains: BTreeMap::new(),
            inflight_bytes: 0,
            counters: Ipv6FragmentReassemblyCounters {
                unfragmented_passthrough: 0,
                packets_reassembled: 0,
                trains_expired: 0,
                fragments_discarded_expired: 0,
                trains_discarded_overlap: 0,
                malformed_fragments: 0,
                capacity_exhausted: 0,
            },
        }
    }

    /// Number of currently active incomplete fragment trains.
    #[must_use]
    pub fn active_trains(&self) -> usize {
        self.trains.len()
    }

    /// Total octets currently buffered across incomplete fragment trains.
    #[must_use]
    pub const fn inflight_bytes(&self) -> usize {
        self.inflight_bytes
    }

    /// Snapshot value-free reassembly counters.
    #[must_use]
    pub const fn counters(&self) -> Ipv6FragmentReassemblyCounters {
        self.counters
    }

    /// Expire and discard ONLY incomplete trains whose 60-second RFC 8200
    /// section 4.5 reassembly deadline (`first_arrival + 60s`) has elapsed at
    /// `now`. Concurrent non-expired trains remain untouched.
    pub fn expire(&mut self, now: Instant) -> Vec<Ipv6ExpiredFragmentTrain> {
        let expired_keys: Vec<Ipv6FragmentReassemblyKey> = self
            .trains
            .iter()
            .filter_map(|(key, train)| {
                (now.saturating_duration_since(train.first_arrival)
                    >= IPV6_FRAGMENT_REASSEMBLY_TIMEOUT)
                    .then_some(*key)
            })
            .collect();

        let mut expired = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(train) = self.trains.remove(&key) {
                self.inflight_bytes = self.inflight_bytes.saturating_sub(train.buffered_bytes);
                let buffered_fragments = train.segments.len();
                self.counters.trains_expired = self.counters.trains_expired.saturating_add(1);
                self.counters.fragments_discarded_expired = self
                    .counters
                    .fragments_discarded_expired
                    .saturating_add(u64::try_from(buffered_fragments).unwrap_or(u64::MAX));
                expired.push(Ipv6ExpiredFragmentTrain {
                    first_fragment_received: train.unfragmentable.is_some(),
                    buffered_fragments,
                });
            }
        }
        expired
    }

    /// Process one IPv6 packet under caller-supplied tunnel/namespace `scope`
    /// at monotonic timestamp `now`.
    ///
    /// # Errors
    /// Returns a value-free [`Ipv6FragmentReassemblyError`] when framing,
    /// alignment, length, overlap, or capacity rules reject the packet.
    pub fn ingest(
        &mut self,
        scope: u64,
        packet: &[u8],
        now: Instant,
    ) -> Result<Ipv6FragmentReassemblyOutcome, Ipv6FragmentReassemblyError> {
        if packet.len() < IPV6_BASE_HEADER_LEN || packet[0] >> 4 != 6 {
            self.record_malformed();
            return Err(Ipv6FragmentReassemblyError::MalformedHeader);
        }
        let declared_payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
        let Some(declared_end) = IPV6_BASE_HEADER_LEN.checked_add(declared_payload_len) else {
            self.record_malformed();
            return Err(Ipv6FragmentReassemblyError::MalformedHeader);
        };
        let Some(packet) = packet.get(..declared_end) else {
            self.record_malformed();
            return Err(Ipv6FragmentReassemblyError::MalformedHeader);
        };

        let Some((frag_offset, prev_next_header_offset)) = self.locate_fragment_header(packet)?
        else {
            self.counters.unfragmented_passthrough =
                self.counters.unfragmented_passthrough.saturating_add(1);
            return Ok(Ipv6FragmentReassemblyOutcome::Unfragmented);
        };

        let Some(frag_hdr) = packet.get(frag_offset..frag_offset + IPV6_FRAGMENT_HEADER_LEN) else {
            self.record_malformed();
            return Err(Ipv6FragmentReassemblyError::MalformedFragmentHeader);
        };
        let inner_next_header = frag_hdr[0];
        if inner_next_header == NEXT_HEADER_HOP_BY_HOP || inner_next_header == NEXT_HEADER_FRAGMENT
        {
            self.record_malformed();
            return Err(Ipv6FragmentReassemblyError::MalformedFragmentHeader);
        }
        let off_and_flags = u16::from_be_bytes([frag_hdr[2], frag_hdr[3]]);
        let fragment_offset = usize::from(off_and_flags >> 3) * 8;
        let more_fragments = (off_and_flags & 1) != 0;
        let identification =
            u32::from_be_bytes([frag_hdr[4], frag_hdr[5], frag_hdr[6], frag_hdr[7]]);
        let unfragmentable = &packet[..frag_offset];
        let fragmentable = &packet[frag_offset + IPV6_FRAGMENT_HEADER_LEN..];

        // RFC 8200 section 4.5 / RFC 6946: atomic fragments (offset == 0, M == 0)
        // must be reassembled independently of any active fragment train sharing
        // the same (Source, Destination, Identification).
        if fragment_offset == 0 && !more_fragments {
            let unfrag_ext_len = unfragmentable.len() - IPV6_BASE_HEADER_LEN;
            let Some(total_payload) = unfrag_ext_len
                .checked_add(fragmentable.len())
                .and_then(|len| u16::try_from(len).ok())
            else {
                self.record_malformed();
                return Err(Ipv6FragmentReassemblyError::PayloadTooLarge);
            };
            let mut out = BytesMut::with_capacity(unfragmentable.len() + fragmentable.len());
            out.extend_from_slice(unfragmentable);
            out[prev_next_header_offset] = inner_next_header;
            out[4..6].copy_from_slice(&total_payload.to_be_bytes());
            out.extend_from_slice(fragmentable);
            self.counters.packets_reassembled = self.counters.packets_reassembled.saturating_add(1);
            return Ok(Ipv6FragmentReassemblyOutcome::Reassembled(out.freeze()));
        }

        // Sweep expired trains before validating or inserting into any train.
        let _ = self.expire(now);

        if fragmentable.is_empty() {
            self.record_malformed();
            return Err(Ipv6FragmentReassemblyError::MalformedFragmentHeader);
        }
        if more_fragments && !fragmentable.len().is_multiple_of(8) {
            self.record_malformed();
            return Err(Ipv6FragmentReassemblyError::UnalignedFragment);
        }
        let Some(frag_end) = fragment_offset.checked_add(fragmentable.len()) else {
            self.record_malformed();
            return Err(Ipv6FragmentReassemblyError::PayloadTooLarge);
        };
        let initial_ext_len = if fragment_offset == 0 {
            unfragmentable.len() - IPV6_BASE_HEADER_LEN
        } else {
            0
        };
        if initial_ext_len.saturating_add(frag_end) > usize::from(u16::MAX) {
            self.record_malformed();
            return Err(Ipv6FragmentReassemblyError::PayloadTooLarge);
        }

        let mut source = [0_u8; 16];
        source.copy_from_slice(&packet[8..24]);
        let mut destination = [0_u8; 16];
        destination.copy_from_slice(&packet[24..40]);
        let key = Ipv6FragmentReassemblyKey::new(
            scope,
            Ipv6Addr::from(source),
            Ipv6Addr::from(destination),
            identification,
        );

        let added_bytes = fragmentable.len().saturating_add(if fragment_offset == 0 {
            unfragmentable.len()
        } else {
            0
        });

        if let Some(train) = self.trains.get(&key) {
            // RFC 5722 / RFC 8200 section 4.5: overlapping fragments silently
            // discard the entire offending train without affecting others.
            let overlaps = (fragment_offset == 0 && train.unfragmentable.is_some())
                || train
                    .segments
                    .iter()
                    .any(|seg| fragment_offset < seg.end() && seg.offset < frag_end);
            if overlaps {
                self.discard_train(&key);
                self.counters.trains_discarded_overlap =
                    self.counters.trains_discarded_overlap.saturating_add(1);
                return Err(Ipv6FragmentReassemblyError::OverlappingFragment);
            }

            let length_conflict = if !more_fragments {
                train
                    .total_fragmentable_len
                    .is_some_and(|existing| existing != frag_end)
                    || train.max_end() > frag_end
            } else {
                train
                    .total_fragmentable_len
                    .is_some_and(|total| frag_end >= total)
            };
            if length_conflict {
                self.discard_train(&key);
                self.record_malformed();
                return Err(Ipv6FragmentReassemblyError::ConflictingLength);
            }

            let unfrag_ext_len = if fragment_offset == 0 {
                unfragmentable.len() - IPV6_BASE_HEADER_LEN
            } else {
                train
                    .unfragmentable
                    .as_ref()
                    .map_or(0, |u| u.bytes.len() - IPV6_BASE_HEADER_LEN)
            };
            let max_frag = train
                .max_end()
                .max(frag_end)
                .max(train.total_fragmentable_len.unwrap_or(0));
            if unfrag_ext_len.saturating_add(max_frag) > usize::from(u16::MAX) {
                self.discard_train(&key);
                self.record_malformed();
                return Err(Ipv6FragmentReassemblyError::PayloadTooLarge);
            }

            if train.segments.len() >= self.config.max_fragments_per_train
                || self.inflight_bytes.saturating_add(added_bytes) > self.config.max_inflight_bytes
            {
                self.counters.capacity_exhausted =
                    self.counters.capacity_exhausted.saturating_add(1);
                return Err(Ipv6FragmentReassemblyError::CapacityExhausted);
            }
        } else if self.trains.len() >= self.config.max_trains
            || self.inflight_bytes.saturating_add(added_bytes) > self.config.max_inflight_bytes
        {
            self.counters.capacity_exhausted = self.counters.capacity_exhausted.saturating_add(1);
            return Err(Ipv6FragmentReassemblyError::CapacityExhausted);
        }

        let train = self
            .trains
            .entry(key)
            .or_insert_with(|| FragmentTrain::new(now));
        if fragment_offset == 0 {
            train.unfragmentable = Some(UnfragmentablePart {
                bytes: Bytes::copy_from_slice(unfragmentable),
                prev_next_header_offset,
                inner_next_header,
            });
        }
        if !more_fragments {
            train.total_fragmentable_len = Some(frag_end);
        }
        train.segments.push(FragmentSegment {
            offset: fragment_offset,
            bytes: Bytes::copy_from_slice(fragmentable),
        });
        train.received_fragmentable_bytes = train
            .received_fragmentable_bytes
            .saturating_add(fragmentable.len());
        train.buffered_bytes = train.buffered_bytes.saturating_add(added_bytes);
        self.inflight_bytes = self.inflight_bytes.saturating_add(added_bytes);

        let complete = matches!(
            (&train.unfragmentable, train.total_fragmentable_len),
            (Some(_), Some(total)) if train.received_fragmentable_bytes == total
        );
        if !complete {
            return Ok(Ipv6FragmentReassemblyOutcome::Buffered);
        }

        let Some(mut completed) = self.trains.remove(&key) else {
            return Ok(Ipv6FragmentReassemblyOutcome::Buffered);
        };
        self.inflight_bytes = self.inflight_bytes.saturating_sub(completed.buffered_bytes);
        let Some(unfrag) = completed.unfragmentable else {
            return Err(Ipv6FragmentReassemblyError::MalformedFragmentHeader);
        };
        let total = completed.total_fragmentable_len.unwrap_or(0);
        let unfrag_ext_len = unfrag.bytes.len() - IPV6_BASE_HEADER_LEN;
        let Ok(payload_len) = u16::try_from(unfrag_ext_len.saturating_add(total)) else {
            self.record_malformed();
            return Err(Ipv6FragmentReassemblyError::PayloadTooLarge);
        };

        completed.segments.sort_by_key(|seg| seg.offset);
        let mut out = BytesMut::with_capacity(unfrag.bytes.len() + total);
        out.extend_from_slice(&unfrag.bytes);
        out[unfrag.prev_next_header_offset] = unfrag.inner_next_header;
        out[4..6].copy_from_slice(&payload_len.to_be_bytes());
        for segment in &completed.segments {
            out.extend_from_slice(&segment.bytes);
        }
        self.counters.packets_reassembled = self.counters.packets_reassembled.saturating_add(1);
        Ok(Ipv6FragmentReassemblyOutcome::Reassembled(out.freeze()))
    }

    fn locate_fragment_header(
        &mut self,
        packet: &[u8],
    ) -> Result<Option<(usize, usize)>, Ipv6FragmentReassemblyError> {
        let mut prev_next_header_offset = 6_usize;
        let mut next_header = packet[6];
        let mut offset = IPV6_BASE_HEADER_LEN;
        let mut steps = 0_usize;

        loop {
            if next_header == NEXT_HEADER_FRAGMENT {
                return Ok(Some((offset, prev_next_header_offset)));
            }
            let ext_len = match next_header {
                NEXT_HEADER_HOP_BY_HOP => {
                    if offset != IPV6_BASE_HEADER_LEN {
                        self.record_malformed();
                        return Err(Ipv6FragmentReassemblyError::MalformedHeader);
                    }
                    let Some(hdr) = packet.get(offset..offset + 2) else {
                        self.record_malformed();
                        return Err(Ipv6FragmentReassemblyError::MalformedHeader);
                    };
                    (usize::from(hdr[1]) + 1) * 8
                }
                NEXT_HEADER_ROUTING | NEXT_HEADER_DEST_OPTIONS => {
                    let Some(hdr) = packet.get(offset..offset + 2) else {
                        self.record_malformed();
                        return Err(Ipv6FragmentReassemblyError::MalformedHeader);
                    };
                    (usize::from(hdr[1]) + 1) * 8
                }
                NEXT_HEADER_AUTH => {
                    let Some(hdr) = packet.get(offset..offset + 2) else {
                        self.record_malformed();
                        return Err(Ipv6FragmentReassemblyError::MalformedHeader);
                    };
                    (usize::from(hdr[1]) + 2) * 4
                }
                _ => return Ok(None),
            };

            if steps >= MAX_UNFRAGMENTABLE_EXTENSIONS {
                self.record_malformed();
                return Err(Ipv6FragmentReassemblyError::ExtensionChainTooLong);
            }
            let Some(next_offset) = offset.checked_add(ext_len) else {
                self.record_malformed();
                return Err(Ipv6FragmentReassemblyError::MalformedHeader);
            };
            if packet.get(offset..next_offset).is_none() {
                self.record_malformed();
                return Err(Ipv6FragmentReassemblyError::MalformedHeader);
            }
            prev_next_header_offset = offset;
            next_header = packet[offset];
            offset = next_offset;
            steps += 1;
        }
    }

    fn discard_train(&mut self, key: &Ipv6FragmentReassemblyKey) {
        if let Some(train) = self.trains.remove(key) {
            self.inflight_bytes = self.inflight_bytes.saturating_sub(train.buffered_bytes);
        }
    }

    fn record_malformed(&mut self) {
        self.counters.malformed_fragments = self.counters.malformed_fragments.saturating_add(1);
    }
}
