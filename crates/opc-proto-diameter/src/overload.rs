//! Sans-IO RFC 7683 DOIC overload state & loss abatement engine and RFC 7944
//! DRMP priority message queue.
//!
//! This module implements an executable, bounded, deterministic Reacting-Node
//! Overload Control State (OCS) tracker and loss-algorithm abatement evaluator
//! per RFC 7683 §§4.3, 5.1, 5.2, 6, and 7, paired with a bounded 16-level
//! priority queue and wire priority extractor per RFC 7944 §§2, 6, 8, and 9.
//!
//! Note on specification section numbering:
//! - RFC 7683 §5.2 (`§§5.2.1–5.2.3`) defines Overload Control State (OCS)
//!   maintenance, sequence-number freshness, and validity-duration expiry
//!   (corresponding to `§4.2` / `§5.5` / `§5.6` in pre-RFC DOIC drafts), §6
//!   defines the `loss` abatement algorithm, and §7 defines the DOIC AVPs.
//! - RFC 7944 §§8–9 define `DRMP` (AVP Code 301, `PRIORITY_0`..=`PRIORITY_15`
//!   with default `PRIORITY_10`), whereas RFC 8583 defines separate informational
//!   `Load` reports.
//!
//! @spec IETF RFC7683 4.3, 5.1, 5.2, 6, 7
//! @spec IETF RFC7944 2, 6, 8, 9.1, 9.2

use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::fmt;
use std::time::{Duration, Instant};

use opc_protocol::{BorrowDecode, DecodeContext, DecodeError, DecodeErrorCode, SpecRef};

use crate::{base, ApplicationId, AvpCode, Message, OwnedMessage, RawAvp, DIAMETER_HEADER_LEN};

/// Diameter Routing Message Priority AVP code (RFC 7944 §9.1).
pub const AVP_DRMP: AvpCode = AvpCode::new(301);
/// OC-Supported-Features AVP code (RFC 7683 §7.1).
pub const AVP_OC_SUPPORTED_FEATURES: AvpCode = AvpCode::new(621);
/// OC-Feature-Vector AVP code (RFC 7683 §7.2).
pub const AVP_OC_FEATURE_VECTOR: AvpCode = AvpCode::new(622);
/// OC-OLR AVP code (RFC 7683 §7.3).
pub const AVP_OC_OLR: AvpCode = AvpCode::new(623);
/// OC-Sequence-Number AVP code (RFC 7683 §7.4).
pub const AVP_OC_SEQUENCE_NUMBER: AvpCode = AvpCode::new(624);
/// OC-Validity-Duration AVP code (RFC 7683 §7.5).
pub const AVP_OC_VALIDITY_DURATION: AvpCode = AvpCode::new(625);
/// OC-Report-Type AVP code (RFC 7683 §7.6).
pub const AVP_OC_REPORT_TYPE: AvpCode = AvpCode::new(626);
/// OC-Reduction-Percentage AVP code (RFC 7683 §7.7).
pub const AVP_OC_REDUCTION_PERCENTAGE: AvpCode = AvpCode::new(627);

/// RFC 7683 default loss-algorithm feature bit (`OLR_DEFAULT_ALGO`, §7.2).
pub const OC_LOSS_ALGORITHM_FEATURE_BIT: u64 = 0x1;
/// RFC 7683 §7.5 default validity duration in seconds when omitted.
pub const OC_DEFAULT_VALIDITY_DURATION_SECS: u32 = 30;
/// RFC 7683 §7.5 maximum valid `OC-Validity-Duration` in seconds.
pub const OC_MAX_VALIDITY_DURATION_SECS: u32 = 86_400;
/// RFC 7683 §7.7 maximum valid `OC-Reduction-Percentage`.
pub const OC_MAX_REDUCTION_PERCENTAGE: u8 = 100;
/// Default maximum number of tracked DOIC reporting targets.
pub const DEFAULT_MAX_DOIC_TARGETS: usize = 1_024;
/// Hard ceiling on tracked DOIC reporting targets.
pub const MAX_DOIC_TARGETS_LIMIT: usize = 65_536;
/// Hard ceiling on bounded DRMP priority queue capacity.
pub const MAX_DRMP_QUEUE_CAPACITY: usize = 65_536;

const SEQ_ROLLOVER_TOP_ONE_PERCENT: u64 = u64::MAX - (u64::MAX / 100);
const SEQ_ROLLOVER_BOTTOM_ONE_PERCENT: u64 = u64::MAX / 100;

/// Redaction-safe failure codes for DOIC overload tracking and DRMP queueing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DoicErrorCode {
    /// Configured capacity is zero or exceeds the hard defensive limit.
    InvalidCapacity,
    /// Expected an answer message (`R=0`) when ingesting `OC-OLR`.
    ExpectedAnswerMessage,
    /// Expected a request message (`R=1`) when evaluating outbound abatement.
    ExpectedRequestMessage,
    /// Missing or invalid `Origin-Host` / `Origin-Realm` / `Destination-Realm` / `Destination-Host`.
    InvalidIdentity,
    /// `OC-OLR` appeared without `OC-Supported-Features` (RFC 7683 §5.1.2).
    MissingSupportedFeatures,
    /// `OC-Feature-Vector` omitted support for the baseline loss algorithm.
    UnsupportedAbatementAlgorithm,
    /// `OC-OLR` omitted `OC-Sequence-Number`.
    MissingSequenceNumber,
    /// `OC-OLR` omitted `OC-Report-Type` or used an unknown enum value.
    InvalidReportType,
    /// Multiple `OC-OLR` AVPs in one answer carried the same `OC-Report-Type`.
    DuplicateReportType,
    /// `OC-Validity-Duration` exceeded `86_400` seconds (RFC 7683 §7.5).
    ValidityDurationOutOfRange,
    /// `OC-OLR` for the loss algorithm omitted `OC-Reduction-Percentage`.
    MissingReductionPercentage,
    /// `OC-Reduction-Percentage` exceeded `100` (RFC 7683 §7.7).
    ReductionPercentageOutOfRange,
    /// Monotonic expiry instant overflowed.
    TimestampOverflow,
    /// Malformed AVP framing, flags, width, or duplicate singleton AVP.
    MalformedAvp,
}

impl DoicErrorCode {
    /// Stable value-free diagnostic string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCapacity => "doic_invalid_capacity",
            Self::ExpectedAnswerMessage => "doic_expected_answer_message",
            Self::ExpectedRequestMessage => "doic_expected_request_message",
            Self::InvalidIdentity => "doic_invalid_identity",
            Self::MissingSupportedFeatures => "doic_missing_supported_features",
            Self::UnsupportedAbatementAlgorithm => "doic_unsupported_abatement_algorithm",
            Self::MissingSequenceNumber => "doic_missing_sequence_number",
            Self::InvalidReportType => "doic_invalid_report_type",
            Self::DuplicateReportType => "doic_duplicate_report_type",
            Self::ValidityDurationOutOfRange => "doic_validity_duration_out_of_range",
            Self::MissingReductionPercentage => "doic_missing_reduction_percentage",
            Self::ReductionPercentageOutOfRange => "doic_reduction_percentage_out_of_range",
            Self::TimestampOverflow => "doic_timestamp_overflow",
            Self::MalformedAvp => "doic_malformed_avp",
        }
    }
}

/// Redaction-safe error returned by DOIC overload tracking and DRMP helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DoicError {
    code: DoicErrorCode,
}

impl DoicError {
    pub(crate) const fn new(code: DoicErrorCode) -> Self {
        Self { code }
    }

    /// Return the stable error category.
    #[must_use]
    pub const fn code(self) -> DoicErrorCode {
        self.code
    }
}

impl fmt::Display for DoicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.as_str())
    }
}

impl Error for DoicError {}

/// RFC 7944 Diameter Routing Message Priority (`PRIORITY_0`..=`PRIORITY_15`).
///
/// Per RFC 7944 §2 and §8, a lower numeric value indicates higher relative
/// importance (`PRIORITY_0` is highest priority and `PRIORITY_15` is lowest).
/// Messages omitting the `DRMP` AVP default to [`Self::PRIORITY_10`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DrmpPriority(u8);

impl DrmpPriority {
    /// Highest priority (`0`).
    pub const PRIORITY_0: Self = Self(0);
    /// Priority `1`.
    pub const PRIORITY_1: Self = Self(1);
    /// Priority `2`.
    pub const PRIORITY_2: Self = Self(2);
    /// Priority `3`.
    pub const PRIORITY_3: Self = Self(3);
    /// Priority `4`.
    pub const PRIORITY_4: Self = Self(4);
    /// Priority `5`.
    pub const PRIORITY_5: Self = Self(5);
    /// Priority `6`.
    pub const PRIORITY_6: Self = Self(6);
    /// Priority `7`.
    pub const PRIORITY_7: Self = Self(7);
    /// Priority `8`.
    pub const PRIORITY_8: Self = Self(8);
    /// Priority `9`.
    pub const PRIORITY_9: Self = Self(9);
    /// Default priority (`10`) when `DRMP` is absent (RFC 7944 §8, §9.1).
    pub const PRIORITY_10: Self = Self(10);
    /// Priority `11`.
    pub const PRIORITY_11: Self = Self(11);
    /// Priority `12`.
    pub const PRIORITY_12: Self = Self(12);
    /// Priority `13`.
    pub const PRIORITY_13: Self = Self(13);
    /// Priority `14`.
    pub const PRIORITY_14: Self = Self(14);
    /// Lowest priority (`15`).
    pub const PRIORITY_15: Self = Self(15);

    /// Alias for [`Self::PRIORITY_0`].
    pub const HIGHEST: Self = Self::PRIORITY_0;
    /// Alias for [`Self::PRIORITY_15`].
    pub const LOWEST: Self = Self::PRIORITY_15;
    /// Alias for [`Self::PRIORITY_10`].
    pub const DEFAULT: Self = Self::PRIORITY_10;

    /// Construct a priority from `0..=15`.
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        if value <= 15 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Construct a priority from a 32-bit Diameter Enumerated wire value.
    #[must_use]
    pub const fn from_enumerated(value: u32) -> Option<Self> {
        if value <= 15 {
            Some(Self(value as u8))
        } else {
            None
        }
    }

    /// Return the numeric RFC 7944 value (`0..=15`).
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }

    /// Return true when `self` has strictly higher scheduling importance than `other`.
    #[must_use]
    pub const fn is_higher_priority_than(self, other: Self) -> bool {
        self.0 < other.0
    }

    /// Compare scheduling importance (`PRIORITY_0 > PRIORITY_1 > ... > PRIORITY_15`).
    #[must_use]
    pub fn importance_cmp(self, other: Self) -> Ordering {
        other.0.cmp(&self.0)
    }
}

impl Default for DrmpPriority {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(feature = "app-swm")]
impl From<crate::apps::swm::SwmRoutingMessagePriority> for DrmpPriority {
    fn from(value: crate::apps::swm::SwmRoutingMessagePriority) -> Self {
        Self(value.value())
    }
}

#[cfg(feature = "app-swm")]
impl From<DrmpPriority> for crate::apps::swm::SwmRoutingMessagePriority {
    fn from(value: DrmpPriority) -> Self {
        // Both types enforce the exact 0..=15 invariant.
        Self::new(value.0).unwrap_or(Self::DEFAULT_PRIORITY_10)
    }
}

/// Extract an explicit `DRMP` AVP (`Code 301`) from a Diameter message, if present.
///
/// Validates RFC 7944 §9.1–9.2 framing: IETF namespace (`V=0`), `P=0` (an
/// understood `M` bit is accepted), singleton occurrence, four-octet
/// `Enumerated` width, and assigned values `0..=15`.
pub fn extract_optional_drmp_priority(
    message: &Message<'_>,
    ctx: DecodeContext,
) -> Result<Option<DrmpPriority>, DecodeError> {
    const fn spec_drmp() -> SpecRef {
        SpecRef::new("ietf", "RFC7944", "9.1")
    }
    const fn spec_avp() -> SpecRef {
        SpecRef::new("ietf", "RFC6733", "4")
    }

    let mut found: Option<DrmpPriority> = None;
    let mut remaining = message.raw_avps;
    let mut relative_offset = 0usize;
    let mut count = 0usize;

    while !remaining.is_empty() {
        let offset = DIAMETER_HEADER_LEN
            .checked_add(relative_offset)
            .ok_or_else(|| {
                DecodeError::new(DecodeErrorCode::LengthOverflow, DIAMETER_HEADER_LEN)
                    .with_spec_ref(spec_avp())
            })?;
        count = count.checked_add(1).ok_or_else(|| {
            DecodeError::new(DecodeErrorCode::LengthOverflow, offset).with_spec_ref(spec_avp())
        })?;
        if count > ctx.max_ies {
            return Err(DecodeError::new(DecodeErrorCode::IeCountExceeded, offset)
                .with_spec_ref(spec_avp()));
        }

        let before = remaining.len();
        let (next, avp) =
            RawAvp::decode(remaining, ctx).map_err(|err| shift_decode_error(err, offset))?;
        let consumed = before - next.len();

        if avp.header.vendor_id.is_some_and(|v| v.get() == 0) {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "Diameter AVP Vendor-Id must not be zero when V bit is set",
                },
                offset,
            )
            .with_spec_ref(spec_avp()));
        }

        if avp.header.code == AVP_DRMP && avp.header.vendor_id.is_none() {
            if avp.header.flags.is_protected() {
                return Err(DecodeError::new(
                    DecodeErrorCode::Structural {
                        reason: "DRMP AVP must not set the Protected (P) flag",
                    },
                    offset.saturating_add(4),
                )
                .with_spec_ref(spec_drmp()));
            }
            if found.is_some() {
                return Err(DecodeError::new(DecodeErrorCode::DuplicateIe, offset)
                    .with_spec_ref(spec_drmp()));
            }
            let value_offset = offset.saturating_add(avp.header.header_len());
            let raw_val = match avp.value {
                [a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
                _ => {
                    return Err(DecodeError::new(
                        DecodeErrorCode::InvalidLength {
                            reason: "DRMP Enumerated AVP value must be 4 octets",
                        },
                        value_offset,
                    )
                    .with_spec_ref(spec_drmp()));
                }
            };
            let priority = DrmpPriority::from_enumerated(raw_val).ok_or_else(|| {
                DecodeError::new(
                    DecodeErrorCode::InvalidEnumValue {
                        field: "DRMP",
                        value: u64::from(raw_val),
                    },
                    value_offset,
                )
                .with_spec_ref(spec_drmp())
            })?;
            found = Some(priority);
        }

        relative_offset = relative_offset.checked_add(consumed).ok_or_else(|| {
            DecodeError::new(DecodeErrorCode::LengthOverflow, offset).with_spec_ref(spec_avp())
        })?;
        remaining = next;
    }

    Ok(found)
}

/// Extract the effective RFC 7944 `DRMP` priority from a Diameter message,
/// defaulting to [`DrmpPriority::PRIORITY_10`] when the `DRMP` AVP is absent.
pub fn extract_drmp_priority(
    message: &Message<'_>,
    ctx: DecodeContext,
) -> Result<DrmpPriority, DecodeError> {
    extract_optional_drmp_priority(message, ctx).map(|opt| opt.unwrap_or(DrmpPriority::DEFAULT))
}

/// Redaction-safe error returned when pushing into a full [`DrmpPriorityQueue`].
pub struct DrmpQueueFullError<T> {
    priority: DrmpPriority,
    item: T,
}

impl<T> DrmpQueueFullError<T> {
    /// Return the priority of the rejected item.
    #[must_use]
    pub const fn priority(&self) -> DrmpPriority {
        self.priority
    }

    /// Recover the rejected item.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.item
    }
}

impl<T> fmt::Debug for DrmpQueueFullError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DrmpQueueFullError")
            .field("priority", &self.priority)
            .finish()
    }
}

impl<T> fmt::Display for DrmpQueueFullError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("drmp_priority_queue_full")
    }
}

impl<T> Error for DrmpQueueFullError<T> {}

/// Redaction-safe failure when enqueueing an [`OwnedMessage`] by wire `DRMP`.
pub enum DrmpMessageEnqueueError {
    /// Wire `DRMP` AVP or message framing was malformed.
    MalformedDrmp {
        /// Decode error describing the malformed AVP.
        error: Box<DecodeError>,
        /// Original message recovered intact.
        message: Box<OwnedMessage>,
    },
    /// Queue was at capacity.
    Full(Box<DrmpQueueFullError<OwnedMessage>>),
}

impl fmt::Debug for DrmpMessageEnqueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedDrmp { error, .. } => f
                .debug_struct("DrmpMessageEnqueueError::MalformedDrmp")
                .field("error", error)
                .finish(),
            Self::Full(full) => fmt::Debug::fmt(full, f),
        }
    }
}

impl fmt::Display for DrmpMessageEnqueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedDrmp { .. } => f.write_str("drmp_message_malformed_priority"),
            Self::Full(_) => f.write_str("drmp_priority_queue_full"),
        }
    }
}

impl Error for DrmpMessageEnqueueError {}

/// Bounded RFC 7944 DRMP priority queue preserving strict FIFO order per priority.
///
/// Sixteen per-priority FIFO lanes (`0..=15`) guarantee $O(1)$ insertion and
/// dequeue in exact RFC 7944 priority order (`PRIORITY_0` highest through
/// `PRIORITY_15` lowest) without sequence-counter wraparound.
pub struct DrmpPriorityQueue<T> {
    lanes: [VecDeque<T>; 16],
    len: usize,
    max_capacity: usize,
}

impl<T> DrmpPriorityQueue<T> {
    /// Construct a bounded DRMP priority queue with `1..=MAX_DRMP_QUEUE_CAPACITY`.
    pub fn new(max_capacity: usize) -> Result<Self, DoicError> {
        if max_capacity == 0 || max_capacity > MAX_DRMP_QUEUE_CAPACITY {
            return Err(DoicError::new(DoicErrorCode::InvalidCapacity));
        }
        Ok(Self {
            lanes: std::array::from_fn(|_| VecDeque::new()),
            len: 0,
            max_capacity,
        })
    }

    /// Enqueue an item at `priority`, failing closed when full.
    pub fn push(&mut self, priority: DrmpPriority, item: T) -> Result<(), DrmpQueueFullError<T>> {
        if self.len >= self.max_capacity {
            return Err(DrmpQueueFullError { priority, item });
        }
        self.lanes[usize::from(priority.0)].push_back(item);
        self.len += 1;
        Ok(())
    }

    /// Enqueue an item at `priority`, evicting the oldest item of the lowest
    /// strictly-inferior priority (`15` down to `priority + 1`) when full.
    pub fn push_evicting_lower_priority(
        &mut self,
        priority: DrmpPriority,
        item: T,
    ) -> Result<Option<(DrmpPriority, T)>, DrmpQueueFullError<T>> {
        if self.len < self.max_capacity {
            self.lanes[usize::from(priority.0)].push_back(item);
            self.len += 1;
            return Ok(None);
        }

        let min_victim_lane = usize::from(priority.0).saturating_add(1);
        for lane_idx in (min_victim_lane..16).rev() {
            if let Some(evicted) = self.lanes[lane_idx].pop_front() {
                self.lanes[usize::from(priority.0)].push_back(item);
                let evicted_prio = DrmpPriority(lane_idx as u8);
                return Ok(Some((evicted_prio, evicted)));
            }
        }

        Err(DrmpQueueFullError { priority, item })
    }

    /// Dequeue the highest-priority item (`PRIORITY_0` first), FIFO within priority.
    pub fn pop(&mut self) -> Option<(DrmpPriority, T)> {
        if self.len == 0 {
            return None;
        }
        for (lane_idx, lane) in self.lanes.iter_mut().enumerate() {
            if let Some(item) = lane.pop_front() {
                self.len -= 1;
                return Some((DrmpPriority(lane_idx as u8), item));
            }
        }
        None
    }

    /// Dequeue only the item value of the highest-priority entry.
    pub fn pop_item(&mut self) -> Option<T> {
        self.pop().map(|(_, item)| item)
    }

    /// Inspect the next item to be dequeued without removing it.
    #[must_use]
    pub fn peek(&self) -> Option<(DrmpPriority, &T)> {
        if self.len == 0 {
            return None;
        }
        for (lane_idx, lane) in self.lanes.iter().enumerate() {
            if let Some(item) = lane.front() {
                return Some((DrmpPriority(lane_idx as u8), item));
            }
        }
        None
    }

    /// Total queued items across all 16 priority levels.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Return true when the queue contains no items.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return true when `len() == capacity()`.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len >= self.max_capacity
    }

    /// Maximum total items permitted in the queue.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.max_capacity
    }

    /// Remaining free slots in the queue.
    #[must_use]
    pub const fn remaining_capacity(&self) -> usize {
        self.max_capacity.saturating_sub(self.len)
    }

    /// Queued count at one specific priority level.
    #[must_use]
    pub fn len_at_priority(&self, priority: DrmpPriority) -> usize {
        self.lanes[usize::from(priority.0)].len()
    }

    /// Remove all queued items.
    pub fn clear(&mut self) {
        for lane in &mut self.lanes {
            lane.clear();
        }
        self.len = 0;
    }
}

impl DrmpPriorityQueue<OwnedMessage> {
    /// Extract `DRMP` from `message` (defaulting to `PRIORITY_10`) and enqueue it.
    pub fn push_message(
        &mut self,
        message: OwnedMessage,
        ctx: DecodeContext,
    ) -> Result<DrmpPriority, DrmpMessageEnqueueError> {
        let priority = {
            let borrowed = Message {
                header: message.header.clone(),
                raw_avps: &message.raw_avps,
                tail: &[],
            };
            match extract_drmp_priority(&borrowed, ctx) {
                Ok(p) => p,
                Err(error) => {
                    return Err(DrmpMessageEnqueueError::MalformedDrmp {
                        error: Box::new(error),
                        message: Box::new(message),
                    });
                }
            }
        };
        self.push(priority, message)
            .map(|()| priority)
            .map_err(|full| DrmpMessageEnqueueError::Full(Box::new(full)))
    }

    /// Extract `DRMP` from `message` (defaulting to `PRIORITY_10`) and enqueue it,
    /// evicting the oldest lower-priority message if the queue is full.
    pub fn push_message_evicting_lower_priority(
        &mut self,
        message: OwnedMessage,
        ctx: DecodeContext,
    ) -> Result<(DrmpPriority, Option<(DrmpPriority, OwnedMessage)>), DrmpMessageEnqueueError> {
        let priority = {
            let borrowed = Message {
                header: message.header.clone(),
                raw_avps: &message.raw_avps,
                tail: &[],
            };
            match extract_drmp_priority(&borrowed, ctx) {
                Ok(p) => p,
                Err(error) => {
                    return Err(DrmpMessageEnqueueError::MalformedDrmp {
                        error: Box::new(error),
                        message: Box::new(message),
                    });
                }
            }
        };
        self.push_evicting_lower_priority(priority, message)
            .map(|evicted| (priority, evicted))
            .map_err(|full| DrmpMessageEnqueueError::Full(Box::new(full)))
    }
}

impl<T> fmt::Debug for DrmpPriorityQueue<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DrmpPriorityQueue")
            .field("len", &self.len)
            .field("max_capacity", &self.max_capacity)
            .finish()
    }
}

/// Scope of an RFC 7683 overload report (`OC-Report-Type`, §7.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OcReportType {
    /// Host overload report (`0`), keyed by `Origin-Host`.
    Host,
    /// Realm overload report (`1`), keyed by `Origin-Realm`.
    Realm,
}

impl OcReportType {
    /// Return the RFC 7683 Enumerated wire value.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::Host => 0,
            Self::Realm => 1,
        }
    }

    /// Parse an RFC 7683 Enumerated wire value.
    #[must_use]
    pub const fn from_value(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Host),
            1 => Some(Self::Realm),
            _ => None,
        }
    }
}

#[cfg(feature = "app-swm")]
impl TryFrom<crate::apps::swm::SwmOcReportType> for OcReportType {
    type Error = DoicError;

    fn try_from(value: crate::apps::swm::SwmOcReportType) -> Result<Self, Self::Error> {
        Self::from_value(value.value()).ok_or(DoicError::new(DoicErrorCode::InvalidReportType))
    }
}

/// Validated RFC 7683 loss-algorithm `OC-OLR` report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcOlrReport {
    sequence_number: u64,
    report_type: OcReportType,
    validity_duration_secs: Option<u32>,
    reduction_percentage: u8,
}

impl OcOlrReport {
    /// Construct a validated RFC 7683 loss-algorithm overload report.
    pub fn new_loss(
        sequence_number: u64,
        report_type: OcReportType,
        validity_duration_secs: Option<u32>,
        reduction_percentage: u8,
    ) -> Result<Self, DoicError> {
        if validity_duration_secs.is_some_and(|secs| secs > OC_MAX_VALIDITY_DURATION_SECS) {
            return Err(DoicError::new(DoicErrorCode::ValidityDurationOutOfRange));
        }
        if reduction_percentage > OC_MAX_REDUCTION_PERCENTAGE {
            return Err(DoicError::new(DoicErrorCode::ReductionPercentageOutOfRange));
        }
        Ok(Self {
            sequence_number,
            report_type,
            validity_duration_secs,
            reduction_percentage,
        })
    }

    /// Return `OC-Sequence-Number`.
    #[must_use]
    pub const fn sequence_number(&self) -> u64 {
        self.sequence_number
    }

    /// Return `OC-Report-Type`.
    #[must_use]
    pub const fn report_type(&self) -> OcReportType {
        self.report_type
    }

    /// Return raw wire `OC-Validity-Duration` if explicitly present.
    #[must_use]
    pub const fn wire_validity_duration(&self) -> Option<u32> {
        self.validity_duration_secs
    }

    /// Return effective validity duration in seconds (`30` when absent per RFC 7683 §7.5).
    #[must_use]
    pub const fn effective_validity_duration_secs(&self) -> u32 {
        match self.validity_duration_secs {
            Some(secs) => secs,
            None => OC_DEFAULT_VALIDITY_DURATION_SECS,
        }
    }

    /// Return `OC-Reduction-Percentage` (`0..=100`).
    #[must_use]
    pub const fn reduction_percentage(&self) -> u8 {
        self.reduction_percentage
    }
}

#[cfg(feature = "app-swm")]
impl TryFrom<&crate::apps::swm::SwmOcOlr> for OcOlrReport {
    type Error = DoicError;

    fn try_from(value: &crate::apps::swm::SwmOcOlr) -> Result<Self, Self::Error> {
        let report_type = OcReportType::try_from(value.report_type())?;
        if value
            .wire_validity_duration()
            .is_some_and(|secs| secs > OC_MAX_VALIDITY_DURATION_SECS)
        {
            return Err(DoicError::new(DoicErrorCode::ValidityDurationOutOfRange));
        }
        let raw_reduction = value
            .wire_reduction_percentage()
            .ok_or(DoicError::new(DoicErrorCode::MissingReductionPercentage))?;
        let reduction = u8::try_from(raw_reduction)
            .ok()
            .filter(|pct| *pct <= OC_MAX_REDUCTION_PERCENTAGE)
            .ok_or(DoicError::new(DoicErrorCode::ReductionPercentageOutOfRange))?;
        Self::new_loss(
            value.sequence_number(),
            report_type,
            value.wire_validity_duration(),
            reduction,
        )
    }
}

/// Abatement algorithm policy for RFC 7683 §6 loss throttling decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LossAbatementPolicy {
    /// Uniform deterministic RFC 7683 §6.3 loss reduction across requests.
    #[default]
    DeterministicLoss,
    /// RFC 7944 §8 priority-aware loss reduction scaling by [`DrmpPriority`].
    DrmpPriorityAware,
}

/// Configuration for [`DoicOverloadTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoicTrackerConfig {
    max_entries: usize,
    abatement_policy: LossAbatementPolicy,
}

impl Default for DoicTrackerConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_DOIC_TARGETS,
            abatement_policy: LossAbatementPolicy::DeterministicLoss,
        }
    }
}

impl DoicTrackerConfig {
    /// Set maximum tracked reporting endpoints (`1..=MAX_DOIC_TARGETS_LIMIT`).
    #[must_use]
    pub const fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Select uniform or DRMP-priority-aware loss abatement.
    #[must_use]
    pub const fn with_abatement_policy(mut self, abatement_policy: LossAbatementPolicy) -> Self {
        self.abatement_policy = abatement_policy;
        self
    }
}

/// Result of applying one `OC-OLR` report to [`DoicOverloadTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OlrUpdateOutcome {
    /// A new active overload condition was created.
    Activated {
        /// Host or realm scope.
        report_type: OcReportType,
        /// Accepted sequence number.
        sequence_number: u64,
        /// Requested loss percentage (`0..=100`).
        reduction_percentage: u8,
        /// Monotonic expiration timestamp.
        expires_at: Instant,
    },
    /// An existing active overload condition was updated by a newer sequence number.
    Updated {
        /// Host or realm scope.
        report_type: OcReportType,
        /// Accepted sequence number.
        sequence_number: u64,
        /// Updated loss percentage (`0..=100`).
        reduction_percentage: u8,
        /// Updated monotonic expiration timestamp.
        expires_at: Instant,
    },
    /// Active overload was immediately terminated via `OC-Validity-Duration == 0` (RFC 7683 §5.2.1.3).
    Terminated {
        /// Host or realm scope.
        report_type: OcReportType,
        /// Terminating sequence number.
        sequence_number: u64,
    },
    /// Report was silently ignored because `sequence_number <= active_sequence_number` (RFC 7683 §5.2.1.3).
    IgnoredStaleSequence {
        /// Host or realm scope.
        report_type: OcReportType,
        /// Received stale/duplicate sequence number.
        received_sequence_number: u64,
        /// Currently retained sequence number.
        active_sequence_number: u64,
    },
}

/// Snapshot of an active non-expired DOIC overload condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveOverloadSnapshot {
    /// Host or realm report scope.
    pub report_type: OcReportType,
    /// Active `OC-Sequence-Number`.
    pub sequence_number: u64,
    /// Active `OC-Reduction-Percentage` (`0..=100`).
    pub reduction_percentage: u8,
    /// Monotonic expiration timestamp.
    pub expires_at: Instant,
}

impl ActiveOverloadSnapshot {
    /// Return remaining validity duration at `now`.
    #[must_use]
    pub fn remaining_validity(&self, now: Instant) -> Duration {
        self.expires_at.saturating_duration_since(now)
    }
}

/// Outbound request decision produced by [`DoicOverloadTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbatementDecision {
    /// Request is admitted for normal routing.
    Forward,
    /// Request was selected for overload abatement (throttling or diversion).
    Throttle {
        /// Scope of the matching overload entry.
        report_type: OcReportType,
        /// Active sequence number of the matching report.
        sequence_number: u64,
        /// Raw `OC-Reduction-Percentage` of the matching report.
        reduction_percentage: u8,
        /// Effective reduction percentage applied after priority policy (`0..=100`).
        effective_reduction_percentage: u8,
    },
}

impl AbatementDecision {
    /// Return true when the request was selected for overload abatement.
    #[must_use]
    pub const fn is_throttled(&self) -> bool {
        matches!(self, Self::Throttle { .. })
    }

    /// Return true when the request should proceed normally.
    #[must_use]
    pub const fn should_forward(&self) -> bool {
        matches!(self, Self::Forward)
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct OcsKey {
    application_id: ApplicationId,
    report_type: OcReportType,
    canonical_target: String,
}

#[derive(Clone, Copy)]
enum OcsPhase {
    Active {
        reduction_percentage: u8,
        expires_at: Instant,
    },
    TerminatedFence {
        fence_until: Instant,
    },
}

impl OcsPhase {
    const fn deadline(self) -> Instant {
        match self {
            Self::Active { expires_at, .. } => expires_at,
            Self::TerminatedFence { fence_until } => fence_until,
        }
    }

    const fn is_terminated_fence(self) -> bool {
        matches!(self, Self::TerminatedFence { .. })
    }
}

struct OcsEntry {
    sequence_number: u64,
    phase: OcsPhase,
    insertion_order: u64,
    uniform_accumulator: u16,
    priority_accumulators: [u16; 16],
}

impl OcsEntry {
    fn reset_accumulators(&mut self) {
        self.uniform_accumulator = 0;
        self.priority_accumulators = [0; 16];
    }
}

/// Bounded sans-IO RFC 7683 DOIC Reacting-Node Overload Control State tracker.
pub struct DoicOverloadTracker {
    config: DoicTrackerConfig,
    entries: HashMap<OcsKey, OcsEntry>,
    next_insertion_order: u64,
}

impl DoicOverloadTracker {
    /// Construct a bounded DOIC overload tracker.
    pub fn new(config: DoicTrackerConfig) -> Result<Self, DoicError> {
        if config.max_entries == 0 || config.max_entries > MAX_DOIC_TARGETS_LIMIT {
            return Err(DoicError::new(DoicErrorCode::InvalidCapacity));
        }
        Ok(Self {
            config,
            entries: HashMap::new(),
            next_insertion_order: 0,
        })
    }

    /// Construct a tracker with default capacity and deterministic loss abatement.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            config: DoicTrackerConfig::default(),
            entries: HashMap::new(),
            next_insertion_order: 0,
        }
    }

    /// Parse and apply any `OC-OLR` reports carried in a Diameter answer message.
    pub fn ingest_answer(
        &mut self,
        answer: &Message<'_>,
        now: Instant,
        ctx: DecodeContext,
    ) -> Result<Vec<OlrUpdateOutcome>, DoicError> {
        if answer.header.flags.is_request() {
            return Err(DoicError::new(DoicErrorCode::ExpectedAnswerMessage));
        }
        if ctx.max_depth == 0 {
            return Err(DoicError::new(DoicErrorCode::MalformedAvp));
        }

        let mut origin_host: Option<String> = None;
        let mut origin_realm: Option<String> = None;
        let mut supported_features: Option<u64> = None;
        let mut olrs: Vec<OcOlrReport> = Vec::new();
        let mut seen_host_report = false;
        let mut seen_realm_report = false;

        let mut remaining = answer.raw_avps;
        let mut count = 0usize;
        while !remaining.is_empty() {
            count = count
                .checked_add(1)
                .ok_or(DoicError::new(DoicErrorCode::MalformedAvp))?;
            if count > ctx.max_ies {
                return Err(DoicError::new(DoicErrorCode::MalformedAvp));
            }
            let (next, avp) = RawAvp::decode(remaining, ctx)
                .map_err(|_| DoicError::new(DoicErrorCode::MalformedAvp))?;
            remaining = next;

            if avp.header.vendor_id.is_some_and(|v| v.get() == 0) {
                return Err(DoicError::new(DoicErrorCode::MalformedAvp));
            }
            if avp.header.vendor_id.is_some() {
                continue;
            }

            if avp.header.code == base::AVP_ORIGIN_HOST {
                if avp.header.flags.is_protected() || origin_host.is_some() {
                    return Err(DoicError::new(DoicErrorCode::MalformedAvp));
                }
                origin_host = Some(parse_diameter_identity(avp.value)?);
            } else if avp.header.code == base::AVP_ORIGIN_REALM {
                if avp.header.flags.is_protected() || origin_realm.is_some() {
                    return Err(DoicError::new(DoicErrorCode::MalformedAvp));
                }
                origin_realm = Some(parse_diameter_identity(avp.value)?);
            } else if avp.header.code == AVP_OC_SUPPORTED_FEATURES {
                if avp.header.flags.is_protected() || supported_features.is_some() {
                    return Err(DoicError::new(DoicErrorCode::MalformedAvp));
                }
                supported_features = Some(parse_oc_supported_features_group(avp.value, ctx)?);
            } else if avp.header.code == AVP_OC_OLR {
                if avp.header.flags.is_protected() {
                    return Err(DoicError::new(DoicErrorCode::MalformedAvp));
                }
                let report = parse_oc_olr_group(avp.value, ctx)?;
                match report.report_type() {
                    OcReportType::Host => {
                        if seen_host_report {
                            return Err(DoicError::new(DoicErrorCode::DuplicateReportType));
                        }
                        seen_host_report = true;
                    }
                    OcReportType::Realm => {
                        if seen_realm_report {
                            return Err(DoicError::new(DoicErrorCode::DuplicateReportType));
                        }
                        seen_realm_report = true;
                    }
                }
                olrs.push(report);
            }
        }

        if olrs.is_empty() {
            return Ok(Vec::new());
        }

        let feature_vector =
            supported_features.ok_or(DoicError::new(DoicErrorCode::MissingSupportedFeatures))?;
        if feature_vector & OC_LOSS_ALGORITHM_FEATURE_BIT == 0 {
            return Err(DoicError::new(DoicErrorCode::UnsupportedAbatementAlgorithm));
        }

        let mut outcomes = Vec::with_capacity(olrs.len());
        for report in &olrs {
            let target = match report.report_type() {
                OcReportType::Host => origin_host
                    .as_deref()
                    .ok_or(DoicError::new(DoicErrorCode::InvalidIdentity))?,
                OcReportType::Realm => origin_realm
                    .as_deref()
                    .ok_or(DoicError::new(DoicErrorCode::InvalidIdentity))?,
            };
            outcomes.push(self.apply_report(answer.header.application_id, target, report, now)?);
        }
        Ok(outcomes)
    }

    /// Apply a validated [`OcOlrReport`] for `(application_id, origin_identity)`.
    pub fn apply_report(
        &mut self,
        application_id: ApplicationId,
        origin_identity: &str,
        report: &OcOlrReport,
        now: Instant,
    ) -> Result<OlrUpdateOutcome, DoicError> {
        let canonical_target = canonicalize_diameter_identity(origin_identity)?;
        self.prune_expired(now);

        let key = OcsKey {
            application_id,
            report_type: report.report_type(),
            canonical_target,
        };
        let validity_secs = report.effective_validity_duration_secs();

        if let Some(existing) = self.entries.get_mut(&key) {
            let active_seq = existing.sequence_number;
            if !is_strictly_newer_sequence(report.sequence_number(), active_seq) {
                return Ok(OlrUpdateOutcome::IgnoredStaleSequence {
                    report_type: report.report_type(),
                    received_sequence_number: report.sequence_number(),
                    active_sequence_number: active_seq,
                });
            }

            if validity_secs == 0 {
                let prior_deadline = existing.phase.deadline();
                if prior_deadline > now {
                    existing.sequence_number = report.sequence_number();
                    existing.phase = OcsPhase::TerminatedFence {
                        fence_until: prior_deadline,
                    };
                    existing.reset_accumulators();
                } else {
                    self.entries.remove(&key);
                }
                return Ok(OlrUpdateOutcome::Terminated {
                    report_type: report.report_type(),
                    sequence_number: report.sequence_number(),
                });
            }

            let expires_at = now
                .checked_add(Duration::from_secs(u64::from(validity_secs)))
                .ok_or(DoicError::new(DoicErrorCode::TimestampOverflow))?;
            let was_active = matches!(existing.phase, OcsPhase::Active { .. });
            existing.sequence_number = report.sequence_number();
            existing.phase = OcsPhase::Active {
                reduction_percentage: report.reduction_percentage(),
                expires_at,
            };
            existing.reset_accumulators();

            return Ok(if was_active {
                OlrUpdateOutcome::Updated {
                    report_type: report.report_type(),
                    sequence_number: report.sequence_number(),
                    reduction_percentage: report.reduction_percentage(),
                    expires_at,
                }
            } else {
                OlrUpdateOutcome::Activated {
                    report_type: report.report_type(),
                    sequence_number: report.sequence_number(),
                    reduction_percentage: report.reduction_percentage(),
                    expires_at,
                }
            });
        }

        if validity_secs == 0 {
            return Ok(OlrUpdateOutcome::Terminated {
                report_type: report.report_type(),
                sequence_number: report.sequence_number(),
            });
        }

        let expires_at = now
            .checked_add(Duration::from_secs(u64::from(validity_secs)))
            .ok_or(DoicError::new(DoicErrorCode::TimestampOverflow))?;

        if self.entries.len() >= self.config.max_entries {
            self.evict_one();
        }

        let insertion_order = self.next_insertion_order;
        self.next_insertion_order = self.next_insertion_order.wrapping_add(1);
        self.entries.insert(
            key,
            OcsEntry {
                sequence_number: report.sequence_number(),
                phase: OcsPhase::Active {
                    reduction_percentage: report.reduction_percentage(),
                    expires_at,
                },
                insertion_order,
                uniform_accumulator: 0,
                priority_accumulators: [0; 16],
            },
        );

        Ok(OlrUpdateOutcome::Activated {
            report_type: report.report_type(),
            sequence_number: report.sequence_number(),
            reduction_percentage: report.reduction_percentage(),
            expires_at,
        })
    }

    /// Evaluate an outbound Diameter request message against active OCS entries.
    pub fn evaluate_request(
        &mut self,
        request: &Message<'_>,
        now: Instant,
        ctx: DecodeContext,
    ) -> Result<AbatementDecision, DoicError> {
        if !request.header.flags.is_request() {
            return Err(DoicError::new(DoicErrorCode::ExpectedRequestMessage));
        }

        let priority = extract_drmp_priority(request, ctx)
            .map_err(|_| DoicError::new(DoicErrorCode::MalformedAvp))?;
        let mut destination_realm: Option<String> = None;
        let mut destination_host: Option<String> = None;

        let mut remaining = request.raw_avps;
        let mut count = 0usize;
        while !remaining.is_empty() {
            count = count
                .checked_add(1)
                .ok_or(DoicError::new(DoicErrorCode::MalformedAvp))?;
            if count > ctx.max_ies {
                return Err(DoicError::new(DoicErrorCode::MalformedAvp));
            }
            let (next, avp) = RawAvp::decode(remaining, ctx)
                .map_err(|_| DoicError::new(DoicErrorCode::MalformedAvp))?;
            remaining = next;

            if avp.header.vendor_id.is_some() {
                continue;
            }
            if avp.header.code == base::AVP_DESTINATION_REALM {
                if avp.header.flags.is_protected() || destination_realm.is_some() {
                    return Err(DoicError::new(DoicErrorCode::MalformedAvp));
                }
                destination_realm = Some(parse_diameter_identity(avp.value)?);
            } else if avp.header.code == base::AVP_DESTINATION_HOST {
                if avp.header.flags.is_protected() || destination_host.is_some() {
                    return Err(DoicError::new(DoicErrorCode::MalformedAvp));
                }
                destination_host = Some(parse_diameter_identity(avp.value)?);
            }
        }

        let realm = destination_realm.ok_or(DoicError::new(DoicErrorCode::InvalidIdentity))?;
        self.evaluate_outbound(
            request.header.application_id,
            &realm,
            destination_host.as_deref(),
            priority,
            now,
        )
    }

    /// Evaluate an outbound request tuple against active OCS entries.
    pub fn evaluate_outbound(
        &mut self,
        application_id: ApplicationId,
        destination_realm: &str,
        destination_host: Option<&str>,
        priority: DrmpPriority,
        now: Instant,
    ) -> Result<AbatementDecision, DoicError> {
        let canonical_realm = canonicalize_diameter_identity(destination_realm)?;
        let lookup_key = if let Some(host) = destination_host {
            OcsKey {
                application_id,
                report_type: OcReportType::Host,
                canonical_target: canonicalize_diameter_identity(host)?,
            }
        } else {
            OcsKey {
                application_id,
                report_type: OcReportType::Realm,
                canonical_target: canonical_realm,
            }
        };

        let Some(entry) = self.entries.get_mut(&lookup_key) else {
            return Ok(AbatementDecision::Forward);
        };

        let OcsPhase::Active {
            reduction_percentage,
            expires_at,
        } = entry.phase
        else {
            if entry.phase.deadline() <= now {
                self.entries.remove(&lookup_key);
            }
            return Ok(AbatementDecision::Forward);
        };

        if now >= expires_at {
            self.entries.remove(&lookup_key);
            return Ok(AbatementDecision::Forward);
        }

        let effective_pct = compute_effective_reduction(
            reduction_percentage,
            priority,
            self.config.abatement_policy,
        );
        if effective_pct == 0 {
            return Ok(AbatementDecision::Forward);
        }
        if effective_pct >= 100 {
            return Ok(AbatementDecision::Throttle {
                report_type: lookup_key.report_type,
                sequence_number: entry.sequence_number,
                reduction_percentage,
                effective_reduction_percentage: 100,
            });
        }

        let acc = match self.config.abatement_policy {
            LossAbatementPolicy::DeterministicLoss => &mut entry.uniform_accumulator,
            LossAbatementPolicy::DrmpPriorityAware => {
                &mut entry.priority_accumulators[usize::from(priority.0)]
            }
        };
        *acc = acc.saturating_add(u16::from(effective_pct));
        if *acc >= 100 {
            *acc -= 100;
            Ok(AbatementDecision::Throttle {
                report_type: lookup_key.report_type,
                sequence_number: entry.sequence_number,
                reduction_percentage,
                effective_reduction_percentage: effective_pct,
            })
        } else {
            Ok(AbatementDecision::Forward)
        }
    }

    /// Inspect an active non-expired host overload entry, if any.
    #[must_use]
    pub fn active_host_overload(
        &self,
        application_id: ApplicationId,
        host: &str,
        now: Instant,
    ) -> Option<ActiveOverloadSnapshot> {
        self.lookup_snapshot(application_id, OcReportType::Host, host, now)
    }

    /// Inspect an active non-expired realm overload entry, if any.
    #[must_use]
    pub fn active_realm_overload(
        &self,
        application_id: ApplicationId,
        realm: &str,
        now: Instant,
    ) -> Option<ActiveOverloadSnapshot> {
        self.lookup_snapshot(application_id, OcReportType::Realm, realm, now)
    }

    fn lookup_snapshot(
        &self,
        application_id: ApplicationId,
        report_type: OcReportType,
        target: &str,
        now: Instant,
    ) -> Option<ActiveOverloadSnapshot> {
        let canonical_target = canonicalize_diameter_identity(target).ok()?;
        let key = OcsKey {
            application_id,
            report_type,
            canonical_target,
        };
        let entry = self.entries.get(&key)?;
        match entry.phase {
            OcsPhase::Active {
                reduction_percentage,
                expires_at,
            } if now < expires_at => Some(ActiveOverloadSnapshot {
                report_type,
                sequence_number: entry.sequence_number,
                reduction_percentage,
                expires_at,
            }),
            _ => None,
        }
    }

    /// Prune all entries expired at or before `now`.
    pub fn prune_expired(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.phase.deadline() > now);
        before - self.entries.len()
    }

    fn evict_one(&mut self) {
        let victim = self
            .entries
            .iter()
            .min_by(|(_, a), (_, b)| {
                // Evict terminated fences before active overloads, then soonest deadline,
                // then oldest insertion_order.
                b.phase
                    .is_terminated_fence()
                    .cmp(&a.phase.is_terminated_fence())
                    .then_with(|| a.phase.deadline().cmp(&b.phase.deadline()))
                    .then_with(|| a.insertion_order.cmp(&b.insertion_order))
            })
            .map(|(k, _)| k.clone());
        if let Some(key) = victim {
            self.entries.remove(&key);
        }
    }

    /// Total currently retained slots (including active sequence fences).
    #[must_use]
    pub fn tracked_len(&self) -> usize {
        self.entries.len()
    }

    /// Count of currently active non-expired overload entries at `now`.
    #[must_use]
    pub fn active_count(&self, now: Instant) -> usize {
        self.entries
            .values()
            .filter(|entry| {
                matches!(
                    entry.phase,
                    OcsPhase::Active { expires_at, .. } if now < expires_at
                )
            })
            .count()
    }

    /// Configured maximum tracked targets.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.config.max_entries
    }
}

impl fmt::Debug for DoicOverloadTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoicOverloadTracker")
            .field("tracked_len", &self.entries.len())
            .field("max_entries", &self.config.max_entries)
            .field("abatement_policy", &self.config.abatement_policy)
            .finish()
    }
}

const fn is_strictly_newer_sequence(received: u64, active: u64) -> bool {
    if received > active {
        return true;
    }
    active >= SEQ_ROLLOVER_TOP_ONE_PERCENT && received <= SEQ_ROLLOVER_BOTTOM_ONE_PERCENT
}

const fn compute_effective_reduction(
    reduction_percentage: u8,
    priority: DrmpPriority,
    policy: LossAbatementPolicy,
) -> u8 {
    if reduction_percentage == 0 {
        return 0;
    }
    if reduction_percentage >= 100 {
        return 100;
    }
    match policy {
        LossAbatementPolicy::DeterministicLoss => reduction_percentage,
        LossAbatementPolicy::DrmpPriorityAware => {
            let r = reduction_percentage as u32;
            let p = priority.0 as u32;
            if p <= 10 {
                ((r * p) / 10) as u8
            } else {
                let extra = ((100 - r) * (p - 10)) / 5;
                let total = r + extra;
                if total >= 100 {
                    100
                } else {
                    total as u8
                }
            }
        }
    }
}

fn parse_diameter_identity(value: &[u8]) -> Result<String, DoicError> {
    let text =
        std::str::from_utf8(value).map_err(|_| DoicError::new(DoicErrorCode::InvalidIdentity))?;
    if !is_valid_diameter_identity(text) {
        return Err(DoicError::new(DoicErrorCode::InvalidIdentity));
    }
    Ok(text.to_owned())
}

fn canonicalize_diameter_identity(identity: &str) -> Result<String, DoicError> {
    let trimmed = identity.strip_suffix('.').unwrap_or(identity);
    if !is_valid_diameter_identity(trimmed) {
        return Err(DoicError::new(DoicErrorCode::InvalidIdentity));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn is_valid_diameter_identity(identity: &str) -> bool {
    !identity.is_empty()
        && identity.is_ascii()
        && !identity
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn parse_oc_supported_features_group(value: &[u8], ctx: DecodeContext) -> Result<u64, DoicError> {
    let mut feature_vector: Option<u64> = None;
    let mut remaining = value;
    let mut count = 0usize;

    while !remaining.is_empty() {
        count = count
            .checked_add(1)
            .ok_or(DoicError::new(DoicErrorCode::MalformedAvp))?;
        if count > ctx.max_ies {
            return Err(DoicError::new(DoicErrorCode::MalformedAvp));
        }
        let (next, child) = RawAvp::decode(remaining, ctx)
            .map_err(|_| DoicError::new(DoicErrorCode::MalformedAvp))?;
        remaining = next;

        if child.header.vendor_id.is_some_and(|v| v.get() == 0) {
            return Err(DoicError::new(DoicErrorCode::MalformedAvp));
        }
        if child.header.vendor_id.is_none() && child.header.code == AVP_OC_FEATURE_VECTOR {
            if child.header.flags.is_protected() || feature_vector.is_some() {
                return Err(DoicError::new(DoicErrorCode::MalformedAvp));
            }
            let bits = match child.value {
                [a, b, c, d, e, f, g, h] => u64::from_be_bytes([*a, *b, *c, *d, *e, *f, *g, *h]),
                _ => return Err(DoicError::new(DoicErrorCode::MalformedAvp)),
            };
            feature_vector = Some(bits);
        } else if child.header.flags.is_mandatory() {
            return Err(DoicError::new(DoicErrorCode::MalformedAvp));
        }
    }

    Ok(feature_vector.unwrap_or(OC_LOSS_ALGORITHM_FEATURE_BIT))
}

fn parse_oc_olr_group(value: &[u8], ctx: DecodeContext) -> Result<OcOlrReport, DoicError> {
    let mut seq: Option<u64> = None;
    let mut report_type: Option<OcReportType> = None;
    let mut validity_secs: Option<u32> = None;
    let mut reduction_pct: Option<u8> = None;

    let mut remaining = value;
    let mut count = 0usize;
    while !remaining.is_empty() {
        count = count
            .checked_add(1)
            .ok_or(DoicError::new(DoicErrorCode::MalformedAvp))?;
        if count > ctx.max_ies {
            return Err(DoicError::new(DoicErrorCode::MalformedAvp));
        }
        let (next, child) = RawAvp::decode(remaining, ctx)
            .map_err(|_| DoicError::new(DoicErrorCode::MalformedAvp))?;
        remaining = next;

        if child.header.vendor_id.is_some_and(|v| v.get() == 0) {
            return Err(DoicError::new(DoicErrorCode::MalformedAvp));
        }
        if child.header.vendor_id.is_some() {
            if child.header.flags.is_mandatory() {
                return Err(DoicError::new(DoicErrorCode::MalformedAvp));
            }
            continue;
        }

        if child.header.code == AVP_OC_SEQUENCE_NUMBER {
            if child.header.flags.is_protected() || seq.is_some() {
                return Err(DoicError::new(DoicErrorCode::MalformedAvp));
            }
            let val = match child.value {
                [a, b, c, d, e, f, g, h] => u64::from_be_bytes([*a, *b, *c, *d, *e, *f, *g, *h]),
                _ => return Err(DoicError::new(DoicErrorCode::MalformedAvp)),
            };
            seq = Some(val);
        } else if child.header.code == AVP_OC_REPORT_TYPE {
            if child.header.flags.is_protected() || report_type.is_some() {
                return Err(DoicError::new(DoicErrorCode::MalformedAvp));
            }
            let raw = match child.value {
                [a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
                _ => return Err(DoicError::new(DoicErrorCode::MalformedAvp)),
            };
            let rt = OcReportType::from_value(raw)
                .ok_or(DoicError::new(DoicErrorCode::InvalidReportType))?;
            report_type = Some(rt);
        } else if child.header.code == AVP_OC_VALIDITY_DURATION {
            if child.header.flags.is_protected() || validity_secs.is_some() {
                return Err(DoicError::new(DoicErrorCode::MalformedAvp));
            }
            let raw = match child.value {
                [a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
                _ => return Err(DoicError::new(DoicErrorCode::MalformedAvp)),
            };
            if raw > OC_MAX_VALIDITY_DURATION_SECS {
                return Err(DoicError::new(DoicErrorCode::ValidityDurationOutOfRange));
            }
            validity_secs = Some(raw);
        } else if child.header.code == AVP_OC_REDUCTION_PERCENTAGE {
            if child.header.flags.is_protected() || reduction_pct.is_some() {
                return Err(DoicError::new(DoicErrorCode::MalformedAvp));
            }
            let raw = match child.value {
                [a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
                _ => return Err(DoicError::new(DoicErrorCode::MalformedAvp)),
            };
            let pct = u8::try_from(raw)
                .ok()
                .filter(|v| *v <= OC_MAX_REDUCTION_PERCENTAGE)
                .ok_or(DoicError::new(DoicErrorCode::ReductionPercentageOutOfRange))?;
            reduction_pct = Some(pct);
        } else if child.header.flags.is_mandatory() {
            return Err(DoicError::new(DoicErrorCode::MalformedAvp));
        }
    }

    let sequence_number = seq.ok_or(DoicError::new(DoicErrorCode::MissingSequenceNumber))?;
    let report_type = report_type.ok_or(DoicError::new(DoicErrorCode::InvalidReportType))?;
    let reduction_percentage =
        reduction_pct.ok_or(DoicError::new(DoicErrorCode::MissingReductionPercentage))?;

    OcOlrReport::new_loss(
        sequence_number,
        report_type,
        validity_secs,
        reduction_percentage,
    )
}

fn shift_decode_error(error: DecodeError, delta: usize) -> DecodeError {
    let shifted = DecodeError::new(error.code().clone(), error.offset().saturating_add(delta));
    match error.spec_ref().cloned() {
        Some(spec) => shifted.with_spec_ref(spec),
        None => shifted,
    }
}
