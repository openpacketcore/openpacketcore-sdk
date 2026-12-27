#![forbid(unsafe_code)]

//! Transport-neutral PFCP Heartbeat association liveness and peer-restart
//! supervision state machine (3GPP TS 29.244 §§6.2.1, 6.2.2, 6.4, 7.4.2, 8.2.65;
//! TS 23.007 §19A; TS 23.527 §4.2).
//!
//! This module implements a deterministic, bounded, monotonic-clock-driven
//! sans-IO supervisor for PFCP node-level Heartbeat Request (`1`) and Heartbeat
//! Response (`2`) exchanges. Socket I/O, UDP port management, and session
//! restoration policy remain caller-owned.
//!
//! @spec 3GPP TS29244 R18 6.2.1, 6.2.2, 6.4, 7.4.2, 8.2.65
//! @spec 3GPP TS23007 R18 19A
//! @spec 3GPP TS23527 R18 4.2

use bytes::Bytes;
use opc_protocol::{BorrowDecode, DecodeContext, DecodeError};
use thiserror::Error;

use crate::ie::{decode_typed_ie_sequence, RecoveryTimeStamp, TypedIe};
use crate::profile::{validate_production_v1, ProfileValidationError};
use crate::{Header, IeType, InformationElement, Message, MessageType, OwnedMessage};

/// Maximum 24-bit PFCP sequence number (`0x00FF_FFFF`, TS 29.244 §7.2.2.1).
pub const MAX_PFCP_SEQUENCE_NUMBER: u32 = 0x00FF_FFFF;

/// Caller-supplied monotonic timestamp in milliseconds.
///
/// The value need not represent wall-clock time; callers must supply a single
/// non-decreasing clock domain to one [`PfcpHeartbeatSupervisor`] instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PfcpMonotonicMillis(u64);

impl PfcpMonotonicMillis {
    /// Construct a monotonic timestamp from milliseconds.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Return the contained millisecond value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Advance this timestamp by `delta_millis`, saturating at `u64::MAX`.
    #[must_use]
    pub const fn saturating_add(self, delta_millis: u64) -> Self {
        Self(self.0.saturating_add(delta_millis))
    }
}

/// Configuration validation error for [`PfcpHeartbeatConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PfcpHeartbeatConfigError {
    /// Periodic heartbeat interval must be non-zero.
    #[error("PFCP heartbeat interval must be greater than zero")]
    ZeroHeartbeatInterval,
    /// Retransmission timeout `T1` must be non-zero.
    #[error("PFCP heartbeat request timeout T1 must be greater than zero")]
    ZeroRequestTimeout,
    /// Initial sequence number exceeds the 24-bit PFCP header field.
    #[error("PFCP sequence number {sequence_number:#x} exceeds 24-bit maximum 0x00ff_ffff")]
    SequenceNumberOutOfRange {
        /// Out-of-range sequence number supplied by the caller.
        sequence_number: u32,
    },
}

/// Timer and retry policy for [`PfcpHeartbeatSupervisor`].
///
/// Per TS 29.244 §6.2.1 and §6.4, the periodic probe interval, request timeout
/// `T1`, and maximum retransmission count `N1` are configurable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PfcpHeartbeatConfig {
    heartbeat_interval_millis: u64,
    request_timeout_millis: u64,
    max_retries: u8,
    initial_sequence_number: u32,
}

impl Default for PfcpHeartbeatConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval_millis: 10_000,
            request_timeout_millis: 3_000,
            max_retries: 3,
            initial_sequence_number: 1,
        }
    }
}

impl PfcpHeartbeatConfig {
    /// Construct a validated PFCP heartbeat policy.
    ///
    /// - `heartbeat_interval_millis`: idle delay before emitting the next
    ///   `HeartbeatRequest` (must be `> 0`).
    /// - `request_timeout_millis`: `T1` timeout waiting for a matching
    ///   `HeartbeatResponse` before retransmitting or failing (must be `> 0`).
    /// - `max_retries`: `N1` maximum retransmissions after the initial
    ///   `HeartbeatRequest` before transitioning to [`PfcpAssociationState::TimedOut`].
    ///
    /// # Errors
    ///
    /// Returns [`PfcpHeartbeatConfigError`] if either timer duration is zero.
    pub const fn new(
        heartbeat_interval_millis: u64,
        request_timeout_millis: u64,
        max_retries: u8,
    ) -> Result<Self, PfcpHeartbeatConfigError> {
        if heartbeat_interval_millis == 0 {
            return Err(PfcpHeartbeatConfigError::ZeroHeartbeatInterval);
        }
        if request_timeout_millis == 0 {
            return Err(PfcpHeartbeatConfigError::ZeroRequestTimeout);
        }
        Ok(Self {
            heartbeat_interval_millis,
            request_timeout_millis,
            max_retries,
            initial_sequence_number: 1,
        })
    }

    /// Override the initial 24-bit PFCP sequence number (`0..=0x00FF_FFFF`).
    ///
    /// # Errors
    ///
    /// Returns [`PfcpHeartbeatConfigError::SequenceNumberOutOfRange`] when
    /// `sequence_number > MAX_PFCP_SEQUENCE_NUMBER`.
    pub const fn with_initial_sequence_number(
        mut self,
        sequence_number: u32,
    ) -> Result<Self, PfcpHeartbeatConfigError> {
        if sequence_number > MAX_PFCP_SEQUENCE_NUMBER {
            return Err(PfcpHeartbeatConfigError::SequenceNumberOutOfRange { sequence_number });
        }
        self.initial_sequence_number = sequence_number;
        Ok(self)
    }

    /// Periodic idle keepalive interval in milliseconds.
    #[must_use]
    pub const fn heartbeat_interval_millis(self) -> u64 {
        self.heartbeat_interval_millis
    }

    /// Request timeout `T1` in milliseconds.
    #[must_use]
    pub const fn request_timeout_millis(self) -> u64 {
        self.request_timeout_millis
    }

    /// Maximum retransmission count `N1` after the initial request.
    #[must_use]
    pub const fn max_retries(self) -> u8 {
        self.max_retries
    }

    /// Initial 24-bit sequence number allocated to the first probe.
    #[must_use]
    pub const fn initial_sequence_number(self) -> u32 {
        self.initial_sequence_number
    }
}

/// Current liveness state of a supervised PFCP peer association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PfcpAssociationState {
    /// No Heartbeat probe is currently in flight; the next probe is scheduled
    /// at `next_probe_at`.
    Idle {
        /// Monotonic timestamp at which the next `HeartbeatRequest` is due.
        next_probe_at: PfcpMonotonicMillis,
    },
    /// A `HeartbeatRequest` with `sequence_number` is in flight awaiting a
    /// matching `HeartbeatResponse`.
    Probing {
        /// 24-bit sequence number of the in-flight `HeartbeatRequest`.
        sequence_number: u32,
        /// Number of retransmissions already sent for this probe (`0..=N1`).
        retries_sent: u8,
        /// Monotonic deadline (`T1`) for the current attempt.
        deadline: PfcpMonotonicMillis,
    },
    /// Terminal path-failure state reached after `N1` retransmissions expired
    /// without a matching `HeartbeatResponse` (TS 29.244 §6.2.1).
    TimedOut {
        /// 24-bit sequence number of the unanswered `HeartbeatRequest`.
        failed_sequence_number: u32,
        /// Number of retransmissions exhausted (`N1`).
        retries_exhausted: u8,
        /// Monotonic timestamp at which the final `T1` timeout expired.
        timed_out_at: PfcpMonotonicMillis,
    },
}

impl PfcpAssociationState {
    /// Whether the association has permanently timed out pending re-association.
    #[must_use]
    pub const fn is_timed_out(self) -> bool {
        matches!(self, Self::TimedOut { .. })
    }

    /// Whether an outbound Heartbeat probe is currently awaiting a response.
    #[must_use]
    pub const fn is_probing(self) -> bool {
        matches!(self, Self::Probing { .. })
    }
}

/// Peer `RecoveryTimeStamp` comparison outcome (TS 29.244 §6.2.2; TS 23.007 §19A;
/// TS 23.527 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PfcpPeerRecoveryObservation {
    /// First `RecoveryTimeStamp` recorded for this peer.
    Initial {
        /// Newly stored peer recovery timestamp.
        current: RecoveryTimeStamp,
    },
    /// Received `RecoveryTimeStamp` equals the previously stored peer value.
    Unchanged {
        /// Unchanged peer recovery timestamp.
        current: RecoveryTimeStamp,
    },
    /// Received `RecoveryTimeStamp` is strictly newer (`current > previous`),
    /// proving that the peer PFCP entity has restarted.
    PeerRestartDetected {
        /// Previously stored peer recovery timestamp.
        previous: RecoveryTimeStamp,
        /// Newly stored peer recovery timestamp replacing `previous`.
        current: RecoveryTimeStamp,
    },
}

/// Action returned by [`PfcpHeartbeatSupervisor::on_tick`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PfcpHeartbeatTickOutcome {
    /// No timer has expired yet, or the supervisor is in terminal `TimedOut`.
    NoAction {
        /// Next monotonic timer deadline, or `None` when `TimedOut`.
        next_deadline: Option<PfcpMonotonicMillis>,
    },
    /// Caller must transmit `message` (`HeartbeatRequest`) to the peer.
    SendRequest {
        /// Ready-to-encode PFCP `HeartbeatRequest` carrying `sequence_number`
        /// and the local `RecoveryTimeStamp`.
        message: OwnedMessage,
        /// 24-bit PFCP sequence number in `message.header.sequence_number`.
        sequence_number: u32,
        /// Retry index: `0` for the initial probe transmission, `1..=N1` for
        /// retransmissions reusing the same `sequence_number`.
        retry: u8,
        /// Monotonic `T1` deadline for this transmission attempt.
        deadline: PfcpMonotonicMillis,
    },
    /// All `N1` retransmissions expired without a matching `HeartbeatResponse`;
    /// the association has entered [`PfcpAssociationState::TimedOut`].
    TimedOut {
        /// 24-bit sequence number of the failed probe.
        sequence_number: u32,
        /// Number of retransmissions sent before timeout (`N1`).
        retries_sent: u8,
    },
}

/// Outcome returned when processing an inbound `HeartbeatRequest`
/// (TS 29.244 §6.2.2.2, §7.4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfcpHeartbeatRequestOutcome {
    /// Ready-to-encode `HeartbeatResponse` echoing the request's 24-bit
    /// `sequence_number` and carrying the local `RecoveryTimeStamp`.
    pub response: OwnedMessage,
    /// Echoed 24-bit sequence number.
    pub sequence_number: u32,
    /// Peer restart / continuity observation from the request's
    /// `RecoveryTimeStamp`.
    pub peer_recovery: PfcpPeerRecoveryObservation,
}

/// Outcome returned when processing an inbound `HeartbeatResponse`
/// (TS 29.244 §6.2.2, §7.4.2; TS 23.527 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PfcpHeartbeatResponseOutcome {
    /// Matching `HeartbeatResponse` accepted; peer did not restart and the
    /// next probe is scheduled after `heartbeat_interval_millis`.
    Healthy {
        /// Matched 24-bit sequence number.
        sequence_number: u32,
        /// Peer `RecoveryTimeStamp` carried in the response.
        peer_recovery: RecoveryTimeStamp,
        /// `true` if this response established the initial stored peer
        /// `RecoveryTimeStamp`.
        initial_observation: bool,
    },
    /// Matching `HeartbeatResponse` accepted and its `RecoveryTimeStamp` was
    /// strictly greater than `previous`, indicating a peer restart per
    /// TS 29.244 §6.2.2 / TS 23.527 §4.2.
    PeerRestartDetected {
        /// Matched 24-bit sequence number.
        sequence_number: u32,
        /// Previously stored peer `RecoveryTimeStamp`.
        previous: RecoveryTimeStamp,
        /// Newly stored peer `RecoveryTimeStamp`.
        current: RecoveryTimeStamp,
    },
    /// Response `sequence_number` did not match an active in-flight probe and
    /// was safely ignored without clearing any active probe or retry state.
    StaleOrUnmatchedSequence {
        /// Sequence number carried by the ignored `HeartbeatResponse`.
        received_sequence_number: u32,
        /// Currently active in-flight probe sequence number, if any.
        expected_sequence_number: Option<u32>,
    },
}

/// Redaction-safe operational snapshot of [`PfcpHeartbeatSupervisor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PfcpHeartbeatSnapshot {
    /// Current association state.
    pub state: PfcpAssociationState,
    /// Local node `RecoveryTimeStamp`.
    pub local_recovery: RecoveryTimeStamp,
    /// Stored remote peer `RecoveryTimeStamp`, if learned.
    pub peer_recovery: Option<RecoveryTimeStamp>,
    /// Next 24-bit sequence number to allocate for a new probe.
    pub next_sequence_number: u32,
    /// Initial `HeartbeatRequest` probes emitted.
    pub requests_sent: u64,
    /// `HeartbeatRequest` retransmissions emitted on `T1` expiry.
    pub retransmissions_sent: u64,
    /// Inbound `HeartbeatRequest` messages answered.
    pub requests_received: u64,
    /// Matching inbound `HeartbeatResponse` messages accepted.
    pub responses_accepted: u64,
    /// Inbound `HeartbeatResponse` messages ignored due to stale/unmatched
    /// sequence numbers.
    pub stale_responses_ignored: u64,
    /// Peer restart events (`current > previous`) observed.
    pub peer_restarts_detected: u64,
    /// Regressed peer `RecoveryTimeStamp` messages (`current < previous`)
    /// discarded per TS 23.007 §19A.
    pub timestamp_regressions: u64,
}

/// Structured, redaction-safe error returned while processing inbound PFCP
/// Heartbeat messages.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PfcpHeartbeatError {
    /// Wire bytes failed structural PFCP decoding.
    #[error("failed to decode PFCP heartbeat message: {source}")]
    WireDecode {
        /// Underlying wire decode error.
        source: DecodeError,
    },
    /// Wire buffer carried trailing bytes beyond the declared PFCP message.
    #[error("unexpected trailing bytes ({trailing_len}) after PFCP heartbeat message")]
    TrailingBytes {
        /// Number of unconsumed trailing octets.
        trailing_len: usize,
    },
    /// Decoded message was not the expected Heartbeat message type.
    #[error("unexpected PFCP message type {actual}; expected {expected}")]
    UnexpectedMessageType {
        /// Expected numeric message type (`1` or `2`).
        expected: u8,
        /// Observed numeric message type.
        actual: u8,
    },
    /// Message failed PFCP Production Profile v1 validation (for example,
    /// illegal SEID presence, missing mandatory `Recovery Time Stamp` IE, or
    /// duplicate `Recovery Time Stamp` IE).
    #[error("invalid PFCP heartbeat message semantics: {source}")]
    ProfileValidation {
        /// Underlying profile validation error.
        source: ProfileValidationError,
    },
    /// Association has already transitioned to terminal `TimedOut` state.
    #[error("PFCP association has timed out and requires explicit re-association")]
    AssociationTimedOut,
    /// Received `RecoveryTimeStamp` is strictly smaller than the previously
    /// stored peer value (`current < previous`), so the message and timestamp
    /// were discarded per TS 23.007 §19A / TS 29.244 §6.2.2.
    #[error(
        "discarded regressed peer Recovery Time Stamp {current_seconds} (< stored {previous_seconds})"
    )]
    RecoveryTimeStampRegression {
        /// Previously stored peer recovery timestamp (retained).
        previous: RecoveryTimeStamp,
        /// Regressed recovery timestamp from the discarded message.
        current: RecoveryTimeStamp,
        /// Stored seconds for Display formatting.
        previous_seconds: u32,
        /// Regressed seconds for Display formatting.
        current_seconds: u32,
    },
}

/// Extract and validate the mandatory `RecoveryTimeStamp` IE from a decoded
/// PFCP `HeartbeatRequest` (`1`) or `HeartbeatResponse` (`2`).
///
/// Enforces TS 29.244 §7.4.2 and §7.2.2:
/// - `header.message_type` matches `expected_type`
/// - `S == 0` (`header.s == false` and `header.seid.is_none()`)
/// - Exactly one valid `RecoveryTimeStamp` IE (type `96`, 4 octets) is present
/// - Optional or unknown extension IEs (such as `Source IP Address`, IE `192`)
///   are tolerated according to `ctx`.
///
/// # Errors
///
/// Returns [`PfcpHeartbeatError`] on wrong message type, SEID presence, missing
/// or duplicate `RecoveryTimeStamp`, or malformed IE framing.
pub fn extract_heartbeat_recovery(
    header: &Header,
    ies: &[InformationElement],
    expected_type: MessageType,
    ctx: DecodeContext,
) -> Result<RecoveryTimeStamp, PfcpHeartbeatError> {
    let expected = expected_type as u8;
    if header.message_type != expected {
        return Err(PfcpHeartbeatError::UnexpectedMessageType {
            expected,
            actual: header.message_type,
        });
    }

    validate_production_v1(header, ies, ctx)
        .map_err(|source| PfcpHeartbeatError::ProfileValidation { source })?;

    let mut found: Option<RecoveryTimeStamp> = None;
    for ie in ies {
        if ie.ie_type != IeType::RecoveryTimeStamp as u16 {
            continue;
        }
        let mut encoded = bytes::BytesMut::with_capacity(ie.wire_len());
        ie.encode(&mut encoded)
            .map_err(|_| PfcpHeartbeatError::ProfileValidation {
                source: ProfileValidationError::RawEncode {
                    scope: "Heartbeat Recovery Time Stamp",
                },
            })?;
        let typed = decode_typed_ie_sequence(&encoded, ctx, 0).map_err(|source| {
            PfcpHeartbeatError::ProfileValidation {
                source: ProfileValidationError::TypedDecode {
                    scope: "Heartbeat Recovery Time Stamp",
                    source,
                },
            }
        })?;
        for entry in typed {
            if let TypedIe::RecoveryTimeStamp(ts) = entry {
                found = Some(ts);
            }
        }
    }

    found.ok_or(PfcpHeartbeatError::ProfileValidation {
        source: ProfileValidationError::MissingIe {
            scope: if expected == MessageType::HeartbeatRequest as u8 {
                "Heartbeat Request"
            } else {
                "Heartbeat Response"
            },
            ie: "Recovery Time Stamp",
        },
    })
}

fn build_heartbeat_message(
    message_type: MessageType,
    sequence_number: u32,
    recovery: RecoveryTimeStamp,
) -> OwnedMessage {
    let seq = sequence_number & MAX_PFCP_SEQUENCE_NUMBER;
    let value = Bytes::copy_from_slice(&recovery.seconds.to_be_bytes());
    OwnedMessage {
        header: Header {
            version: 1,
            spare: 0,
            fo: false,
            mp: false,
            s: false,
            message_type: message_type as u8,
            length: 12,
            seid: None,
            sequence_number: seq,
            message_priority: None,
            spare_octet: 0,
        },
        ies: vec![InformationElement {
            ie_type: IeType::RecoveryTimeStamp as u16,
            enterprise_id: 0,
            value,
        }],
    }
}

/// Deterministic, bounded sans-IO PFCP Heartbeat association supervisor
/// (TS 29.244 §§6.2.1, 6.2.2, 7.4.2; TS 23.007 §19A; TS 23.527 §4.2).
#[derive(Debug, Clone)]
pub struct PfcpHeartbeatSupervisor {
    config: PfcpHeartbeatConfig,
    local_recovery: RecoveryTimeStamp,
    peer_recovery: Option<RecoveryTimeStamp>,
    state: PfcpAssociationState,
    next_sequence_number: u32,
    requests_sent: u64,
    retransmissions_sent: u64,
    requests_received: u64,
    responses_accepted: u64,
    stale_responses_ignored: u64,
    peer_restarts_detected: u64,
    timestamp_regressions: u64,
}

impl PfcpHeartbeatSupervisor {
    /// Create a new PFCP Heartbeat supervisor starting in
    /// [`PfcpAssociationState::Idle`] with the first probe scheduled at
    /// `start_at + config.heartbeat_interval_millis()`.
    ///
    /// Pass `initial_peer_recovery = None` for standard 5GC N4 operation where
    /// TS 23.527 §4.2 / TS 23.007 §19A learn the peer's `RecoveryTimeStamp`
    /// from Heartbeat exchanges (ignoring Association Setup timestamps), or
    /// `Some(ts)` when seeding a previously verified Heartbeat timestamp.
    #[must_use]
    pub fn new(
        config: PfcpHeartbeatConfig,
        local_recovery: RecoveryTimeStamp,
        initial_peer_recovery: Option<RecoveryTimeStamp>,
        start_at: PfcpMonotonicMillis,
    ) -> Self {
        let next_probe_at = start_at.saturating_add(config.heartbeat_interval_millis());
        Self {
            config,
            local_recovery,
            peer_recovery: initial_peer_recovery,
            state: PfcpAssociationState::Idle { next_probe_at },
            next_sequence_number: config.initial_sequence_number() & MAX_PFCP_SEQUENCE_NUMBER,
            requests_sent: 0,
            retransmissions_sent: 0,
            requests_received: 0,
            responses_accepted: 0,
            stale_responses_ignored: 0,
            peer_restarts_detected: 0,
            timestamp_regressions: 0,
        }
    }

    /// Return the configured timer and retry policy.
    #[must_use]
    pub const fn config(&self) -> PfcpHeartbeatConfig {
        self.config
    }

    /// Return the current association supervision state.
    #[must_use]
    pub const fn state(&self) -> PfcpAssociationState {
        self.state
    }

    /// Return the local node `RecoveryTimeStamp` sent in Heartbeat messages.
    #[must_use]
    pub const fn local_recovery(&self) -> RecoveryTimeStamp {
        self.local_recovery
    }

    /// Return the most recent validated peer `RecoveryTimeStamp`, if any.
    #[must_use]
    pub const fn peer_recovery(&self) -> Option<RecoveryTimeStamp> {
        self.peer_recovery
    }

    /// Return the next monotonic deadline at which [`Self::on_tick`] requires
    /// service, or `None` if the association is in terminal `TimedOut`.
    #[must_use]
    pub const fn next_deadline(&self) -> Option<PfcpMonotonicMillis> {
        match self.state {
            PfcpAssociationState::Idle { next_probe_at } => Some(next_probe_at),
            PfcpAssociationState::Probing { deadline, .. } => Some(deadline),
            PfcpAssociationState::TimedOut { .. } => None,
        }
    }

    /// Capture a redaction-safe snapshot of state and counters.
    #[must_use]
    pub const fn snapshot(&self) -> PfcpHeartbeatSnapshot {
        PfcpHeartbeatSnapshot {
            state: self.state,
            local_recovery: self.local_recovery,
            peer_recovery: self.peer_recovery,
            next_sequence_number: self.next_sequence_number,
            requests_sent: self.requests_sent,
            retransmissions_sent: self.retransmissions_sent,
            requests_received: self.requests_received,
            responses_accepted: self.responses_accepted,
            stale_responses_ignored: self.stale_responses_ignored,
            peer_restarts_detected: self.peer_restarts_detected,
            timestamp_regressions: self.timestamp_regressions,
        }
    }

    /// Advance timer supervision to monotonic instant `now`.
    ///
    /// - When `Idle` and `now >= next_probe_at`: allocates a 24-bit
    ///   `sequence_number`, enters `Probing`, and emits initial
    ///   `HeartbeatRequest` (`retry = 0`).
    /// - When `Probing` and `now >= deadline`:
    ///   - if `retries_sent < N1`, retransmits `HeartbeatRequest` with the
    ///     **same** `sequence_number` (`retry = retries_sent + 1`);
    ///   - if `retries_sent == N1`, transitions cleanly to terminal
    ///     [`PfcpAssociationState::TimedOut`].
    pub fn on_tick(&mut self, now: PfcpMonotonicMillis) -> PfcpHeartbeatTickOutcome {
        match self.state {
            PfcpAssociationState::Idle { next_probe_at } => {
                if now < next_probe_at {
                    return PfcpHeartbeatTickOutcome::NoAction {
                        next_deadline: Some(next_probe_at),
                    };
                }
                let sequence_number = self.allocate_sequence_number();
                let deadline = now.saturating_add(self.config.request_timeout_millis());
                self.state = PfcpAssociationState::Probing {
                    sequence_number,
                    retries_sent: 0,
                    deadline,
                };
                self.requests_sent = self.requests_sent.saturating_add(1);
                let message = build_heartbeat_message(
                    MessageType::HeartbeatRequest,
                    sequence_number,
                    self.local_recovery,
                );
                PfcpHeartbeatTickOutcome::SendRequest {
                    message,
                    sequence_number,
                    retry: 0,
                    deadline,
                }
            }
            PfcpAssociationState::Probing {
                sequence_number,
                retries_sent,
                deadline,
            } => {
                if now < deadline {
                    return PfcpHeartbeatTickOutcome::NoAction {
                        next_deadline: Some(deadline),
                    };
                }
                if retries_sent < self.config.max_retries() {
                    let next_retry = retries_sent.saturating_add(1);
                    let next_deadline = now.saturating_add(self.config.request_timeout_millis());
                    self.state = PfcpAssociationState::Probing {
                        sequence_number,
                        retries_sent: next_retry,
                        deadline: next_deadline,
                    };
                    self.retransmissions_sent = self.retransmissions_sent.saturating_add(1);
                    let message = build_heartbeat_message(
                        MessageType::HeartbeatRequest,
                        sequence_number,
                        self.local_recovery,
                    );
                    PfcpHeartbeatTickOutcome::SendRequest {
                        message,
                        sequence_number,
                        retry: next_retry,
                        deadline: next_deadline,
                    }
                } else {
                    self.state = PfcpAssociationState::TimedOut {
                        failed_sequence_number: sequence_number,
                        retries_exhausted: retries_sent,
                        timed_out_at: now,
                    };
                    PfcpHeartbeatTickOutcome::TimedOut {
                        sequence_number,
                        retries_sent,
                    }
                }
            }
            PfcpAssociationState::TimedOut { .. } => PfcpHeartbeatTickOutcome::NoAction {
                next_deadline: None,
            },
        }
    }

    /// Process a decoded owned `HeartbeatRequest` from the peer and build the
    /// corresponding `HeartbeatResponse` (TS 29.244 §6.2.2.2, §7.4.2).
    ///
    /// Per TS 29.244 §6.2.2.2, a PFCP entity responds to valid Heartbeat
    /// Requests at any time (even while an outbound probe is in flight or
    /// before an association is established), echoing the request's exact
    /// 24-bit `sequence_number` and carrying `self.local_recovery`.
    ///
    /// # Errors
    ///
    /// Returns [`PfcpHeartbeatError`] if `request` is not a valid
    /// `HeartbeatRequest` or carries a regressed `RecoveryTimeStamp`
    /// (`current < previous`, discarded per TS 23.007 §19A).
    pub fn on_heartbeat_request(
        &mut self,
        request: &OwnedMessage,
    ) -> Result<PfcpHeartbeatRequestOutcome, PfcpHeartbeatError> {
        self.on_heartbeat_request_parts(&request.header, &request.ies, DecodeContext::default())
    }

    /// Process a borrowed `HeartbeatRequest` from the peer.
    ///
    /// # Errors
    ///
    /// Same as [`Self::on_heartbeat_request`].
    pub fn on_heartbeat_request_borrowed(
        &mut self,
        request: &Message<'_>,
    ) -> Result<PfcpHeartbeatRequestOutcome, PfcpHeartbeatError> {
        if !request.tail.is_empty() {
            return Err(PfcpHeartbeatError::TrailingBytes {
                trailing_len: request.tail.len(),
            });
        }
        self.on_heartbeat_request_parts(&request.header, &request.ies, DecodeContext::default())
    }

    /// Decode a single `HeartbeatRequest` datagram from raw wire bytes and
    /// produce the `HeartbeatResponse`.
    ///
    /// # Errors
    ///
    /// Returns [`PfcpHeartbeatError`] on wire decode failure, trailing bytes,
    /// semantic validation failure, or regressed `RecoveryTimeStamp`.
    pub fn on_heartbeat_request_bytes(
        &mut self,
        input: &[u8],
        ctx: DecodeContext,
    ) -> Result<PfcpHeartbeatRequestOutcome, PfcpHeartbeatError> {
        let (tail, decoded) = Message::decode(input, ctx)
            .map_err(|source| PfcpHeartbeatError::WireDecode { source })?;
        if !tail.is_empty() {
            return Err(PfcpHeartbeatError::TrailingBytes {
                trailing_len: tail.len(),
            });
        }
        self.on_heartbeat_request_parts(&decoded.header, &decoded.ies, ctx)
    }

    fn on_heartbeat_request_parts(
        &mut self,
        header: &Header,
        ies: &[InformationElement],
        ctx: DecodeContext,
    ) -> Result<PfcpHeartbeatRequestOutcome, PfcpHeartbeatError> {
        let current = extract_heartbeat_recovery(header, ies, MessageType::HeartbeatRequest, ctx)?;
        let observation = self.evaluate_peer_recovery(current)?;
        self.requests_received = self.requests_received.saturating_add(1);
        let sequence_number = header.sequence_number & MAX_PFCP_SEQUENCE_NUMBER;
        let response = build_heartbeat_message(
            MessageType::HeartbeatResponse,
            sequence_number,
            self.local_recovery,
        );
        Ok(PfcpHeartbeatRequestOutcome {
            response,
            sequence_number,
            peer_recovery: observation,
        })
    }

    /// Process a decoded owned `HeartbeatResponse` at monotonic instant `now`
    /// (TS 29.244 §6.2.2, §7.4.2; TS 23.527 §4.2).
    ///
    /// - Stale or unmatched sequence numbers are safely ignored without
    ///   clearing an active in-flight probe or resetting retry counters.
    /// - A matching sequence number resets retry state, transitions to `Idle`
    ///   with `next_probe_at = now + heartbeat_interval_millis`, and checks
    ///   `RecoveryTimeStamp` for peer restart (`current > previous`).
    /// - A regressed `RecoveryTimeStamp` (`current < previous`) is discarded
    ///   and reported as [`PfcpHeartbeatError::RecoveryTimeStampRegression`]
    ///   without overwriting `previous` or clearing the active probe.
    ///
    /// # Errors
    ///
    /// Returns [`PfcpHeartbeatError`] if the message is malformed, the
    /// association has already timed out, or the peer timestamp regressed.
    pub fn on_heartbeat_response(
        &mut self,
        now: PfcpMonotonicMillis,
        response: &OwnedMessage,
    ) -> Result<PfcpHeartbeatResponseOutcome, PfcpHeartbeatError> {
        self.on_heartbeat_response_parts(
            now,
            &response.header,
            &response.ies,
            DecodeContext::default(),
        )
    }

    /// Process a borrowed `HeartbeatResponse` at monotonic instant `now`.
    ///
    /// # Errors
    ///
    /// Same as [`Self::on_heartbeat_response`].
    pub fn on_heartbeat_response_borrowed(
        &mut self,
        now: PfcpMonotonicMillis,
        response: &Message<'_>,
    ) -> Result<PfcpHeartbeatResponseOutcome, PfcpHeartbeatError> {
        if !response.tail.is_empty() {
            return Err(PfcpHeartbeatError::TrailingBytes {
                trailing_len: response.tail.len(),
            });
        }
        self.on_heartbeat_response_parts(
            now,
            &response.header,
            &response.ies,
            DecodeContext::default(),
        )
    }

    /// Decode a single `HeartbeatResponse` datagram from raw wire bytes and
    /// process it at monotonic instant `now`.
    ///
    /// # Errors
    ///
    /// Returns [`PfcpHeartbeatError`] on wire decode failure, trailing bytes,
    /// semantic validation failure, timed-out association, or timestamp
    /// regression.
    pub fn on_heartbeat_response_bytes(
        &mut self,
        now: PfcpMonotonicMillis,
        input: &[u8],
        ctx: DecodeContext,
    ) -> Result<PfcpHeartbeatResponseOutcome, PfcpHeartbeatError> {
        let (tail, decoded) = Message::decode(input, ctx)
            .map_err(|source| PfcpHeartbeatError::WireDecode { source })?;
        if !tail.is_empty() {
            return Err(PfcpHeartbeatError::TrailingBytes {
                trailing_len: tail.len(),
            });
        }
        self.on_heartbeat_response_parts(now, &decoded.header, &decoded.ies, ctx)
    }

    fn on_heartbeat_response_parts(
        &mut self,
        now: PfcpMonotonicMillis,
        header: &Header,
        ies: &[InformationElement],
        ctx: DecodeContext,
    ) -> Result<PfcpHeartbeatResponseOutcome, PfcpHeartbeatError> {
        let current = extract_heartbeat_recovery(header, ies, MessageType::HeartbeatResponse, ctx)?;

        let received_seq = header.sequence_number & MAX_PFCP_SEQUENCE_NUMBER;
        let active_seq = match self.state {
            PfcpAssociationState::TimedOut { .. } => {
                return Err(PfcpHeartbeatError::AssociationTimedOut);
            }
            PfcpAssociationState::Idle { .. } => None,
            PfcpAssociationState::Probing {
                sequence_number, ..
            } => Some(sequence_number),
        };

        let Some(expected_seq) = active_seq else {
            self.stale_responses_ignored = self.stale_responses_ignored.saturating_add(1);
            return Ok(PfcpHeartbeatResponseOutcome::StaleOrUnmatchedSequence {
                received_sequence_number: received_seq,
                expected_sequence_number: None,
            });
        };

        if received_seq != expected_seq {
            self.stale_responses_ignored = self.stale_responses_ignored.saturating_add(1);
            return Ok(PfcpHeartbeatResponseOutcome::StaleOrUnmatchedSequence {
                received_sequence_number: received_seq,
                expected_sequence_number: Some(expected_seq),
            });
        }

        let observation = self.evaluate_peer_recovery(current)?;
        self.responses_accepted = self.responses_accepted.saturating_add(1);
        self.state = PfcpAssociationState::Idle {
            next_probe_at: now.saturating_add(self.config.heartbeat_interval_millis()),
        };

        Ok(match observation {
            PfcpPeerRecoveryObservation::Initial { current } => {
                PfcpHeartbeatResponseOutcome::Healthy {
                    sequence_number: expected_seq,
                    peer_recovery: current,
                    initial_observation: true,
                }
            }
            PfcpPeerRecoveryObservation::Unchanged { current } => {
                PfcpHeartbeatResponseOutcome::Healthy {
                    sequence_number: expected_seq,
                    peer_recovery: current,
                    initial_observation: false,
                }
            }
            PfcpPeerRecoveryObservation::PeerRestartDetected { previous, current } => {
                PfcpHeartbeatResponseOutcome::PeerRestartDetected {
                    sequence_number: expected_seq,
                    previous,
                    current,
                }
            }
        })
    }

    /// Re-arm supervision after the caller re-establishes the PFCP association,
    /// keeping monotonic sequence allocation and updating stored peer recovery.
    pub fn reset_association(
        &mut self,
        peer_recovery: Option<RecoveryTimeStamp>,
        now: PfcpMonotonicMillis,
    ) {
        self.peer_recovery = peer_recovery;
        self.state = PfcpAssociationState::Idle {
            next_probe_at: now.saturating_add(self.config.heartbeat_interval_millis()),
        };
    }

    /// Record a local PFCP entity restart per TS 23.007 §19A: updates the local
    /// `RecoveryTimeStamp`, clears the volatile remote `RecoveryTimeStamp`, and
    /// schedules an immediate Heartbeat probe at `now` so peers learn the new
    /// local recovery timestamp before session signalling.
    pub fn on_local_restart(
        &mut self,
        new_local_recovery: RecoveryTimeStamp,
        now: PfcpMonotonicMillis,
    ) {
        self.local_recovery = new_local_recovery;
        self.peer_recovery = None;
        self.state = PfcpAssociationState::Idle { next_probe_at: now };
    }

    fn allocate_sequence_number(&mut self) -> u32 {
        let allocated = self.next_sequence_number & MAX_PFCP_SEQUENCE_NUMBER;
        self.next_sequence_number = allocated.wrapping_add(1) & MAX_PFCP_SEQUENCE_NUMBER;
        allocated
    }

    fn evaluate_peer_recovery(
        &mut self,
        current: RecoveryTimeStamp,
    ) -> Result<PfcpPeerRecoveryObservation, PfcpHeartbeatError> {
        match self.peer_recovery {
            None => {
                self.peer_recovery = Some(current);
                Ok(PfcpPeerRecoveryObservation::Initial { current })
            }
            Some(previous) if current.seconds == previous.seconds => {
                Ok(PfcpPeerRecoveryObservation::Unchanged { current })
            }
            Some(previous) if current.seconds > previous.seconds => {
                self.peer_recovery = Some(current);
                self.peer_restarts_detected = self.peer_restarts_detected.saturating_add(1);
                Ok(PfcpPeerRecoveryObservation::PeerRestartDetected { previous, current })
            }
            Some(previous) => {
                self.timestamp_regressions = self.timestamp_regressions.saturating_add(1);
                Err(PfcpHeartbeatError::RecoveryTimeStampRegression {
                    previous,
                    current,
                    previous_seconds: previous.seconds,
                    current_seconds: current.seconds,
                })
            }
        }
    }
}
