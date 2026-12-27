//! Safe SCTP transport foundation for OpenPacketCore.
//!
//! The crate keeps all unsafe Linux SCTP UAPI work in `opc-libsctp-sys` and
//! exposes a safe async API for one-to-one and one-to-many SCTP sockets.
//! Diameter helpers in this crate are explicitly unprotected SCTP framing:
//! PPID metadata does not establish DTLS, authenticate a peer, or prove that
//! an association is protected. Deployments must provide and attest a separate
//! protection mechanism such as IPsec, or use a real protected Diameter
//! transport outside this crate.
//!
//! Each Linux socket reuses one bounded 64 KiB receive scratch allocation.
//! One-to-many callers share its async ownership gate; one-to-one associations
//! retain their wider receive/event ordering gate. Returned payloads keep a
//! wiping owner until their final `Bytes` reference is dropped. Their received
//! prefix is also zeroized in the reusable scratch
//! before the receive operation completes. Partial DATA stays socket-owned
//! across receive cancellation and non-lifecycle notifications, with the same
//! cumulative byte bound. Close clears it without waiting for receive polling.
//!
//! [`DataChunk::decode`] inspects one exactly padded RFC 9260 DATA chunk from a
//! fixture or capture without allocating. It borrows user data and exposes
//! typed flags and metadata. Complete chunks can be copied to [`InboundMessage`]
//! for the existing [`n2::UnprotectedN2Profile`] admission checks; fragments
//! remain explicit and are not reassembled by the decoder.

#![forbid(unsafe_code)]

mod data_chunk;
mod lifecycle;
mod receive_payload;
use receive_payload::ReceivePayload;
pub mod n2;
pub use data_chunk::{DataChunk, DataChunkError, DataChunkFlags};
pub use lifecycle::{
    SctpAssociationState, SctpReconfigurationStatus, SctpResetStreams, MAX_RESET_STREAM_IDS,
};

#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
#[cfg(any(target_os = "linux", test))]
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::num::NonZeroU16;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(any(target_os = "linux", test))]
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use bytes::Bytes;
#[cfg(target_os = "linux")]
use bytes::BytesMut;
use thiserror::Error;
#[cfg(target_os = "linux")]
use zeroize::Zeroize;
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
use opc_tokio_fd_sys::AsyncOwnedFd;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, OwnedFd};

#[cfg(any(target_os = "linux", test))]
const SCTP_RECV_CHUNK_BYTES: usize = 64 * 1024;

#[cfg(any(target_os = "linux", test))]
const SCTP_PEER_ADDR_CHANGE_BYTES: usize = 148;

#[cfg(any(target_os = "linux", test))]
const SCTP_SENDER_DRY_EVENT_BYTES: usize = 12;

#[cfg(any(target_os = "linux", test))]
const SCTP_AUTHENTICATION_EVENT_BYTES: usize = 20;

#[cfg(any(target_os = "linux", test))]
const MIN_SCTP_NOTIFICATION_RECV_BYTES: usize = SCTP_PEER_ADDR_CHANGE_BYTES;

/// Maximum number of addresses accepted in one static SCTP multihoming set.
pub const MAX_STATIC_MULTIHOMING_ADDRESSES: usize = opc_libsctp_sys::MAX_SCTP_ADDRESSES;

/// NGAP SCTP payload protocol identifier, per 3GPP N2 usage.
pub const NGAP_PPID: PayloadProtocolIdentifier = PayloadProtocolIdentifier::new(60);

/// Diameter SCTP payload protocol identifier for clear-text SCTP DATA chunks.
///
/// RFC 6733 assigns PPID 46 to Diameter over SCTP without DTLS.
pub const DIAMETER_SCTP_PPID: PayloadProtocolIdentifier = PayloadProtocolIdentifier::new(46);

/// Default SCTP stream used by the Diameter SCTP helper.
pub const DIAMETER_DEFAULT_STREAM_ID: u16 = 0;

/// Maximum SCTP-AUTH shared-secret bytes accepted by the kernel UAPI.
pub const MAX_SCTP_AUTH_KEY_BYTES: usize = opc_libsctp_sys::MAX_SCTP_AUTH_KEY_BYTES;

/// The furthest redaction-safe stage reached by an SCTP connect attempt.
///
/// This is deliberately an attempt-level view, not a peer-path view. In
/// particular, `connectx` does not expose which configured address the kernel
/// has attempted, so this type never reports primary or secondary attempts.
///
/// A handle's reported stage never regresses. Branch-specific values such as
/// immediate success and in-progress are evidence alternatives, not a general
/// ordering for application policy.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SctpConnectStage {
    /// The returned connect future has not started socket setup.
    NotStarted = 0,
    /// Socket creation was invoked.
    SocketCreationAttempted = 1,
    /// Socket creation returned a descriptor.
    SocketCreationSucceeded = 2,
    /// All requested pre-connect socket options were applied.
    OptionsApplied = 3,
    /// No local address set was configured for this attempt.
    LocalBindNotConfigured = 4,
    /// The configured local address set was submitted to the kernel.
    LocalBindAttempted = 5,
    /// The configured local address set was accepted by the kernel.
    LocalBindSucceeded = 6,
    /// The configured remote address set was submitted to the kernel.
    RemoteSetSubmitted = 7,
    /// The kernel reported that connect or connectx completed immediately.
    ConnectImmediateSuccess = 8,
    /// The kernel reported that connect or connectx is in progress.
    ConnectInProgress = 9,
    /// Writable readiness was observed while waiting for an in-progress connect.
    WritableObserved = 10,
    /// A successful `SO_ERROR` read was observed after writable readiness.
    SocketErrorChecked = 11,
    /// The association was established by this connector.
    Established = 12,
}

impl SctpConnectStage {
    /// Stable machine-readable name for this stage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::SocketCreationAttempted => "socket_creation_attempted",
            Self::SocketCreationSucceeded => "socket_creation_succeeded",
            Self::OptionsApplied => "options_applied",
            Self::LocalBindNotConfigured => "local_bind_not_configured",
            Self::LocalBindAttempted => "local_bind_attempted",
            Self::LocalBindSucceeded => "local_bind_succeeded",
            Self::RemoteSetSubmitted => "remote_set_submitted",
            Self::ConnectImmediateSuccess => "connect_immediate_success",
            Self::ConnectInProgress => "connect_in_progress",
            Self::WritableObserved => "writable_observed",
            Self::SocketErrorChecked => "socket_error_checked",
            Self::Established => "established",
        }
    }

    const fn from_raw(value: u8) -> Self {
        match value {
            1 => Self::SocketCreationAttempted,
            2 => Self::SocketCreationSucceeded,
            3 => Self::OptionsApplied,
            4 => Self::LocalBindNotConfigured,
            5 => Self::LocalBindAttempted,
            6 => Self::LocalBindSucceeded,
            7 => Self::RemoteSetSubmitted,
            8 => Self::ConnectImmediateSuccess,
            9 => Self::ConnectInProgress,
            10 => Self::WritableObserved,
            11 => Self::SocketErrorChecked,
            12 => Self::Established,
            _ => Self::NotStarted,
        }
    }
}

/// A point-in-time redaction-safe SCTP connect progress snapshot.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SctpConnectProgressSnapshot {
    /// Furthest stage reached by this connect attempt.
    pub stage: SctpConnectStage,
}

/// Cloneable read-only progress handle for one SCTP connect attempt.
///
/// The handle retains no socket authority and contains no addresses, peer
/// identity, errno, or packet data. It remains readable after the connect
/// future completes, fails, or is cancelled.
#[derive(Clone)]
pub struct SctpConnectProgressHandle {
    stage: Arc<std::sync::atomic::AtomicU8>,
}

impl SctpConnectProgressHandle {
    fn new() -> Self {
        Self {
            stage: Arc::new(std::sync::atomic::AtomicU8::new(
                SctpConnectStage::NotStarted as u8,
            )),
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn advance(&self, stage: SctpConnectStage) {
        let mut observed = self.stage.load(Ordering::Acquire);
        while observed < stage as u8 {
            match self.stage.compare_exchange_weak(
                observed,
                stage as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(current) => observed = current,
            }
        }
    }

    /// Return the current immutable progress snapshot.
    #[must_use]
    pub fn snapshot(&self) -> SctpConnectProgressSnapshot {
        SctpConnectProgressSnapshot {
            stage: SctpConnectStage::from_raw(self.stage.load(Ordering::Acquire)),
        }
    }
}

impl fmt::Debug for SctpConnectProgressHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SctpConnectProgressHandle")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

#[cfg(any(target_os = "linux", test))]
const SCTP_DATA_CHUNK_TYPE: u8 = 0;
#[cfg(any(target_os = "linux", test))]
const SCTP_FORWARD_TSN_CHUNK_TYPE: u8 = 192;

/// Host-order SCTP payload protocol identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PayloadProtocolIdentifier(u32);

impl PayloadProtocolIdentifier {
    /// Create a host-order PPID.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Return the host-order value.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Convert to the network-order representation used by SCTP ancillary data.
    pub const fn to_network_order(self) -> u32 {
        self.0.to_be()
    }

    /// Convert from the network-order representation used by SCTP ancillary data.
    pub const fn from_network_order(value: u32) -> Self {
        Self(u32::from_be(value))
    }
}

impl fmt::Display for PayloadProtocolIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// SCTP socket mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SctpMode {
    /// One-to-one SCTP sockets.
    OneToOne,
    /// One-to-many SCTP sockets.
    OneToMany,
}

/// Delivery ordering for one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOrder {
    /// Ordered delivery within the SCTP stream.
    Ordered,
    /// Unordered delivery.
    Unordered,
}

/// Pre-association SCTP-AUTH chunk requirements.
///
/// This configuration requires DATA chunks to be authenticated. Optionally it
/// can also require FORWARD-TSN for a caller that uses partial reliability.
/// Configuring these kernel checks does not establish DTLS, authenticate an
/// application peer, or make an ordinary SCTP association protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SctpAuthenticationConfig {
    authenticate_forward_tsn: bool,
    prefer_sha256: bool,
}

impl SctpAuthenticationConfig {
    /// Require SCTP DATA chunks to carry valid SCTP-AUTH authentication.
    #[must_use]
    pub const fn data() -> Self {
        Self {
            authenticate_forward_tsn: false,
            prefer_sha256: false,
        }
    }

    /// Prefer HMAC-SHA-256 while retaining RFC 4895's required SHA-1 fallback.
    ///
    /// Applied and read back before association setup. The kernel must support
    /// SHA-256; failure is returned rather than silently retaining its defaults.
    #[must_use]
    pub const fn with_sha256_preference(mut self) -> Self {
        self.prefer_sha256 = true;
        self
    }

    /// Also require FORWARD-TSN authentication for partial-reliability use.
    #[must_use]
    pub const fn with_forward_tsn(mut self) -> Self {
        self.authenticate_forward_tsn = true;
        self
    }

    #[cfg(any(target_os = "linux", test))]
    fn chunk_types(self) -> impl Iterator<Item = u8> {
        [
            Some(SCTP_DATA_CHUNK_TYPE),
            self.authenticate_forward_tsn
                .then_some(SCTP_FORWARD_TSN_CHUNK_TYPE),
        ]
        .into_iter()
        .flatten()
    }
}

#[cfg(any(target_os = "linux", test))]
fn validate_peer_authenticated_chunks(
    authentication: SctpAuthenticationConfig,
    peer_chunks: &[u8],
) -> Result<(), SctpError> {
    for chunk_type in authentication.chunk_types() {
        if !peer_chunks.contains(&chunk_type) {
            return Err(SctpError::PeerAuthenticationChunkUnavailable { chunk_type });
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn validate_local_authentication(
    authentication: SctpAuthenticationConfig,
    chunks: &[u8],
    hmac_identifiers: &[u16],
) -> io::Result<()> {
    validate_local_authenticated_chunks(authentication, chunks)?;
    if authentication.prefer_sha256 && hmac_identifiers != [3, 1] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SCTP authentication readback mismatch",
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn validate_local_authenticated_chunks(
    authentication: SctpAuthenticationConfig,
    chunks: &[u8],
) -> io::Result<()> {
    if authentication
        .chunk_types()
        .any(|chunk| !chunks.contains(&chunk))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SCTP local authenticated chunk readback mismatch",
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn sctp_recv_chunk_capacity(remaining_payload_bytes: usize) -> usize {
    remaining_payload_bytes.clamp(MIN_SCTP_NOTIFICATION_RECV_BYTES, SCTP_RECV_CHUNK_BYTES)
}

#[cfg(target_os = "linux")]
struct ReceiveScratch {
    buffer: BytesMut,
}

#[cfg(all(test, target_os = "linux"))]
std::thread_local! {
    static RECEIVE_SCRATCH_ALLOCATIONS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(target_os = "linux")]
struct ReceivedScratchPrefix<'a> {
    bytes: &'a mut [u8],
}

#[cfg(target_os = "linux")]
impl ReceivedScratchPrefix<'_> {
    fn as_slice(&self) -> &[u8] {
        self.bytes
    }
}

#[cfg(target_os = "linux")]
impl Drop for ReceivedScratchPrefix<'_> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

#[cfg(target_os = "linux")]
impl ReceiveScratch {
    fn new() -> Self {
        #[cfg(test)]
        RECEIVE_SCRATCH_ALLOCATIONS.with(|allocations| {
            allocations.set(allocations.get().saturating_add(1));
        });
        Self {
            buffer: BytesMut::zeroed(SCTP_RECV_CHUNK_BYTES),
        }
    }

    fn chunk_mut(&mut self, len: usize) -> Option<&mut [u8]> {
        self.buffer.get_mut(..len)
    }

    fn written_prefix(
        &mut self,
        received_len: usize,
        offered_len: usize,
    ) -> Option<ReceivedScratchPrefix<'_>> {
        let safe_written_len = received_len.min(offered_len).min(self.buffer.len());
        if safe_written_len != received_len {
            self.buffer[..safe_written_len].zeroize();
            return None;
        }
        Some(ReceivedScratchPrefix {
            bytes: &mut self.buffer[..safe_written_len],
        })
    }

    #[cfg(test)]
    fn allocation_address(&self) -> usize {
        self.buffer.as_ptr() as usize
    }

    #[cfg(test)]
    fn allocation_count_for_current_test_thread() -> usize {
        RECEIVE_SCRATCH_ALLOCATIONS.with(std::cell::Cell::get)
    }

    #[cfg(test)]
    fn is_zeroed(&self) -> bool {
        self.buffer.iter().all(|byte| *byte == 0)
    }
}

#[cfg(target_os = "linux")]
impl fmt::Debug for ReceiveScratch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiveScratch").finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl Drop for ReceiveScratch {
    fn drop(&mut self) {
        self.buffer.as_mut().zeroize();
    }
}

#[cfg(target_os = "linux")]
trait ReceiveChunkSource: Sync {
    fn recv_chunk<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl std::future::Future<Output = Result<opc_libsctp_sys::Received, ReceiveFailure>> + Send + 'a;
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct ReceiveFailure {
    error: SctpError,
    close_socket: bool,
}

#[cfg(target_os = "linux")]
impl ReceiveFailure {
    fn preserve_socket(error: SctpError) -> Self {
        Self {
            error,
            close_socket: false,
        }
    }

    fn close_socket(error: SctpError) -> Self {
        Self {
            error,
            close_socket: true,
        }
    }
}

#[cfg(target_os = "linux")]
struct ReceiveOwner {
    // Only the scratch/receiver gate spans an await. Close can always reach the
    // socket-owned partial record, including when a caller is cancelled.
    scratch: tokio::sync::Mutex<ReceiveScratch>,
    state: Mutex<ReceiveState>,
}

#[cfg(target_os = "linux")]
struct ReceiveState {
    accumulator: Option<ReceiveAccumulator>,
    closed: bool,
}

#[cfg(target_os = "linux")]
impl ReceiveState {
    fn accumulator(
        &mut self,
        max_message_bytes: usize,
    ) -> Result<&mut ReceiveAccumulator, ReceiveFailure> {
        if self.closed {
            return Err(ReceiveFailure::close_socket(SctpError::Closed));
        }
        if self.accumulator.as_ref().is_some_and(|value| {
            value.first_received.is_some() && value.max_message_bytes != max_message_bytes
        }) {
            return Err(ReceiveFailure::close_socket(invalid_record_error()));
        }
        if self
            .accumulator
            .as_ref()
            .is_none_or(|value| value.first_received.is_none())
        {
            self.accumulator = Some(ReceiveAccumulator::new(max_message_bytes));
        }
        self.accumulator
            .as_mut()
            .ok_or_else(|| ReceiveFailure::close_socket(invalid_record_error()))
    }

    fn close(&mut self) {
        self.closed = true;
        self.accumulator = None;
    }
}

#[cfg(target_os = "linux")]
impl ReceiveOwner {
    fn new() -> Self {
        Self {
            scratch: tokio::sync::Mutex::new(ReceiveScratch::new()),
            state: Mutex::new(ReceiveState {
                accumulator: None,
                closed: false,
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, ReceiveState> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                state.close();
                state
            }
        }
    }

    fn close(&self) {
        // This lock is never held across an await. There is no cancellation
        // guard/try_lock gap in which an abandoned partial record can survive.
        self.lock_state().close();
    }

    async fn recv<S>(
        &self,
        source: &S,
        max_message_bytes: usize,
    ) -> Result<InboundMessage, ReceiveFailure>
    where
        S: ReceiveChunkSource,
    {
        let mut scratch = self.scratch.lock().await;
        let result = self
            .recv_locked(&mut scratch, source, max_message_bytes)
            .await;
        if result.as_ref().is_err_and(|failure| failure.close_socket) {
            self.close();
        }
        result
    }

    async fn recv_locked<S>(
        &self,
        scratch: &mut ReceiveScratch,
        source: &S,
        max_message_bytes: usize,
    ) -> Result<InboundMessage, ReceiveFailure>
    where
        S: ReceiveChunkSource,
    {
        loop {
            let chunk_len = {
                let mut state = self.lock_state();
                let accumulator = state.accumulator(max_message_bytes)?;
                let remaining = accumulator.remaining_payload_bytes().ok_or_else(|| {
                    ReceiveFailure::close_socket(SctpError::MessageTooLarge { max_message_bytes })
                })?;
                // Notifications share the queue but do not consume the DATA cap.
                sctp_recv_chunk_capacity(remaining)
            };
            let buffer = scratch
                .chunk_mut(chunk_len)
                .ok_or_else(|| ReceiveFailure::close_socket(invalid_receive_scratch_error()))?;
            let received = match source.recv_chunk(buffer).await {
                Ok(received) => received,
                Err(error) => {
                    buffer.zeroize();
                    return Err(error);
                }
            };
            let received_prefix = scratch
                .written_prefix(received.bytes, chunk_len)
                .ok_or_else(|| ReceiveFailure::close_socket(invalid_receive_scratch_error()))?;
            let assembled = {
                let mut state = self.lock_state();
                // Close may have completed while the syscall was pending.
                let accumulator = state.accumulator(max_message_bytes)?;
                let assembled = accumulator
                    .push(received, received_prefix.as_slice())
                    .map_err(ReceiveFailure::close_socket)?;
                if let Some(message) = &assembled {
                    if message.notification {
                        accumulator
                            .observe_notification(message)
                            .map_err(ReceiveFailure::close_socket)?;
                    } else {
                        state.accumulator = None;
                    }
                }
                assembled
            };
            drop(received_prefix);
            if let Some(message) = assembled {
                return Ok(message);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl fmt::Debug for ReceiveOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiveOwner").finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
fn invalid_receive_scratch_error() -> SctpError {
    io_err(
        "recv_scratch",
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel receive length exceeded bounded scratch storage",
        ),
    )
}

#[cfg(target_os = "linux")]
struct ReceiveAccumulator {
    max_message_bytes: usize,
    payload: ReceivePayload,
    first_received: Option<opc_libsctp_sys::Received>,
    payload_truncated: bool,
    control_truncated: bool,
}

#[cfg(target_os = "linux")]
impl ReceiveAccumulator {
    fn new(max_message_bytes: usize) -> Self {
        Self {
            max_message_bytes,
            payload: ReceivePayload::default(),
            first_received: None,
            payload_truncated: false,
            control_truncated: false,
        }
    }

    fn remaining_payload_bytes(&self) -> Option<usize> {
        self.max_message_bytes
            .checked_sub(self.payload.len())
            .filter(|remaining| *remaining > 0)
    }

    fn observe_notification(&mut self, message: &InboundMessage) -> Result<(), SctpError> {
        let Some(first) = self.first_received else {
            return Ok(());
        };
        match message.event {
            Some(
                SctpEvent::AssociationChange { assoc_id, .. } | SctpEvent::Shutdown { assoc_id },
            ) => {
                if first.info.is_none_or(|info| info.assoc_id == assoc_id) {
                    // A lifecycle transition invalidates this partial record.
                    // The event remains visible; a new record starts afresh.
                    *self = Self::new(self.max_message_bytes);
                }
            }
            Some(
                SctpEvent::PeerAddrChange { .. }
                | SctpEvent::SenderDry { .. }
                | SctpEvent::Authentication { .. }
                | SctpEvent::StreamChange { .. },
            ) => {}
            Some(SctpEvent::StreamReset {
                assoc_id,
                incoming,
                status,
                streams,
                ..
            }) => {
                if incoming
                    && status == SctpReconfigurationStatus::Completed
                    && first.info.is_none_or(|info| {
                        info.assoc_id == assoc_id && streams.includes(info.stream_id)
                    })
                {
                    *self = Self::new(self.max_message_bytes);
                }
            }
            Some(SctpEvent::AssociationReset {
                assoc_id, status, ..
            }) => {
                if status == SctpReconfigurationStatus::Completed
                    && first.info.is_none_or(|info| info.assoc_id == assoc_id)
                {
                    *self = Self::new(self.max_message_bytes);
                }
            }
            Some(SctpEvent::PartialDeliveryAborted {
                assoc_id,
                stream_id,
                ..
            }) => {
                if first.info.is_none_or(|info| {
                    info.assoc_id == assoc_id && u32::from(info.stream_id) == stream_id
                }) {
                    *self = Self::new(self.max_message_bytes);
                }
            }
            // An unparsed event may abort partial delivery or reset a stream.
            // Do not concatenate a later record across an unknown transition.
            Some(SctpEvent::Unknown { .. }) | None => return Err(invalid_record_error()),
        }
        Ok(())
    }

    fn push(
        &mut self,
        received: opc_libsctp_sys::Received,
        received_prefix: &[u8],
    ) -> Result<Option<InboundMessage>, SctpError> {
        if received_prefix.len() != received.bytes {
            return Err(io_err(
                "recv_scratch",
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kernel receive length exceeded bounded scratch storage",
                ),
            ));
        }
        if received.bytes == 0 && !received.flags.notification {
            return Err(SctpError::Closed);
        }
        if received.flags.notification {
            if self.first_received.is_some()
                && (!received.flags.end_of_record
                    || received.flags.payload_truncated
                    || received.flags.control_truncated
                    || read_u32_ne(received_prefix, 4).map(|len| len as usize)
                        != Some(received.bytes))
            {
                return Err(invalid_record_error());
            }
            let notification = ReceivePayload::copy_from_slice(received_prefix);
            return Ok(Some(map_recv(received, notification)));
        }

        let remaining = self.max_message_bytes.saturating_sub(self.payload.len());
        if received.bytes > remaining {
            return Err(SctpError::MessageTooLarge {
                max_message_bytes: self.max_message_bytes,
            });
        }

        // An incomplete ancillary record already marks the complete message
        // untrustworthy. With complete metadata, never splice different records.
        if let Some(first) = self.first_received {
            if !self.control_truncated
                && !received.flags.control_truncated
                && !same_record_metadata(first.info, received.info)
            {
                return Err(invalid_record_error());
            }
        }
        let first = self.first_received.get_or_insert(received);
        self.payload_truncated |= received.flags.payload_truncated;
        self.control_truncated |= received.flags.control_truncated;
        self.payload
            .extend_from_slice(received_prefix, self.max_message_bytes);

        if received.flags.end_of_record {
            let mut complete = *first;
            complete.bytes = self.payload.len();
            complete.flags.end_of_record = true;
            complete.flags.payload_truncated = self.payload_truncated;
            complete.flags.control_truncated = self.control_truncated;
            return Ok(Some(map_recv(complete, std::mem::take(&mut self.payload))));
        }
        if self.payload.len() >= self.max_message_bytes {
            return Err(SctpError::MessageTooLarge {
                max_message_bytes: self.max_message_bytes,
            });
        }
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
fn invalid_record_error() -> SctpError {
    io_err(
        "recv_record",
        io::Error::new(
            io::ErrorKind::InvalidData,
            "inconsistent SCTP record metadata or bounds",
        ),
    )
}

#[cfg(target_os = "linux")]
fn same_record_metadata(
    first: Option<opc_libsctp_sys::RecvInfo>,
    next: Option<opc_libsctp_sys::RecvInfo>,
) -> bool {
    match (first, next) {
        (Some(first), Some(next)) => {
            let unordered = first.flags & opc_libsctp_sys::SCTP_UNORDERED_FLAG;
            first.stream_id == next.stream_id
                && first.assoc_id == next.assoc_id
                && first.ppid_network_order == next.ppid_network_order
                && unordered == next.flags & opc_libsctp_sys::SCTP_UNORDERED_FLAG
                // RFC 4960 6.6: an unordered message's SSN is not significant.
                && (unordered != 0 || first.ssn == next.ssn)
        }
        (None, None) => true,
        _ => false,
    }
}

/// Nonzero SCTP-AUTH shared-key identifier.
///
/// Identifier zero is the protocol's initial null key and is deliberately not
/// accepted for installation or activation; a dedicated retirement method can
/// remove that initial key after the first switch. RFC 6083 rolls 65535 over
/// to identifier 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SctpAuthKeyId(NonZeroU16);

impl SctpAuthKeyId {
    /// Create a nonzero key identifier.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        match NonZeroU16::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// Return the numeric key identifier.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }

    /// Return the next RFC 6083 rotation identifier, wrapping 65535 to 1.
    #[must_use]
    pub const fn next_rfc6083(self) -> Self {
        let next = if self.get() == u16::MAX {
            1
        } else {
            self.get() + 1
        };
        match NonZeroU16::new(next) {
            Some(next) => Self(next),
            None => self,
        }
    }
}

/// Owned SCTP-AUTH shared key consumed by an installation operation.
///
/// Key material is zeroized when the value is dropped, including validation
/// and kernel-error paths. `Debug` never exposes the material.
pub struct SctpAuthKey {
    key_id: SctpAuthKeyId,
    material: Zeroizing<Vec<u8>>,
}

impl SctpAuthKey {
    /// Validate and own shared-key material for one nonzero identifier.
    pub fn new(key_id: SctpAuthKeyId, material: Vec<u8>) -> Result<Self, SctpError> {
        let material = Zeroizing::new(material);
        if material.is_empty() {
            return Err(SctpError::InvalidConfig {
                field: "auth_key.material",
                reason: "must not be empty",
            });
        }
        if material.len() > MAX_SCTP_AUTH_KEY_BYTES {
            return Err(SctpError::InvalidConfig {
                field: "auth_key.material",
                reason: "exceeds the SCTP-AUTH UAPI length limit",
            });
        }
        Ok(Self { key_id, material })
    }

    /// Own a 64-byte RFC 6083 exporter secret for SCTP-AUTH rotation.
    pub fn for_rfc6083(key_id: SctpAuthKeyId, material: Vec<u8>) -> Result<Self, SctpError> {
        if material.len() != 64 {
            let _material = Zeroizing::new(material);
            return Err(SctpError::InvalidConfig {
                field: "auth_key.material",
                reason: "RFC 6083 exporter material must be exactly 64 bytes",
            });
        }
        Self::new(key_id, material)
    }

    /// Return the key identifier without exposing key material.
    #[must_use]
    pub const fn key_id(&self) -> SctpAuthKeyId {
        self.key_id
    }

    /// Return the key length without exposing key material.
    #[must_use]
    pub fn len(&self) -> usize {
        self.material.len()
    }

    /// Return whether this key contains no material.
    ///
    /// Valid constructed keys are never empty; this accessor supports generic
    /// secret-container handling without exposing bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.material.is_empty()
    }
}

impl fmt::Debug for SctpAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SctpAuthKey")
            .field("key_id", &self.key_id)
            .field("material", &"<redacted>")
            .field("material_bytes", &self.material.len())
            .finish()
    }
}

/// Terminal evidence returned by a bounded sender-drain wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SctpSenderDrainOutcome {
    /// All submitted SCTP user data has been acknowledged and cannot be revoked.
    SenderDry,
}

/// SCTP-AUTH key event reported by the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SctpAuthenticationIndication {
    /// The peer first used a new active key.
    NewKey,
    /// The implementation no longer uses the indicated key.
    FreeKey,
    /// The peer did not negotiate SCTP-AUTH support.
    NoAuthentication,
    /// Kernel indication not known by this SDK version.
    Unknown(u32),
}

impl SctpAuthenticationIndication {
    #[cfg(any(target_os = "linux", test))]
    const fn from_kernel(value: u32) -> Self {
        match value {
            0 => Self::NewKey,
            1 => Self::FreeKey,
            2 => Self::NoAuthentication,
            other => Self::Unknown(other),
        }
    }
}

/// INIT parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitConfig {
    /// Number of outbound streams requested.
    pub outbound_streams: u16,
    /// Maximum inbound streams accepted.
    pub inbound_streams: u16,
    /// Maximum INIT retransmission attempts.
    pub max_attempts: u16,
    /// Maximum INIT timeout in milliseconds.
    pub max_init_timeout_ms: u16,
}

impl Default for InitConfig {
    fn default() -> Self {
        Self {
            outbound_streams: 16,
            inbound_streams: 16,
            max_attempts: 4,
            max_init_timeout_ms: 1000,
        }
    }
}

/// Optional SCTP retransmission-timeout policy.
///
/// Omitted values retain the kernel setting. Explicit values must be nonzero
/// and internally ordered as `min_ms <= initial_ms <= max_ms` for every pair
/// that is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RtoConfig {
    /// Initial RTO in milliseconds.
    pub initial_ms: Option<u32>,
    /// Minimum RTO in milliseconds.
    pub min_ms: Option<u32>,
    /// Maximum RTO in milliseconds.
    pub max_ms: Option<u32>,
}

/// Optional SCTP peer-path heartbeat policy.
///
/// Omitted values retain the kernel setting. An explicit zero heartbeat
/// interval requests RFC 6458 zero-delay mode; the path RTO and jitter still
/// apply. `path_max_retrans` must be nonzero when supplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeartbeatConfig {
    /// Heartbeat interval in milliseconds.
    pub interval_ms: Option<u32>,
    /// Path retransmission threshold.
    pub path_max_retrans: Option<u16>,
}

/// RFC 6525 section 6.3.1 `SCTP_ENABLE_STREAM_RESET` configuration for raw
/// (non-DTLS) SCTP endpoints and associations.
///
/// All capabilities default to `false`, matching the RFC 6525 default of
/// denying incoming `RE-CONFIG` requests unless explicitly opted in.
/// Associations protected by DTLS-over-SCTP (RFC 6083) must keep stream
/// reconfiguration disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SctpStreamReconfigPolicy {
    /// Process received incoming/outgoing SSN reset requests (`SCTP_ENABLE_RESET_STREAM_REQ`).
    pub reset_streams: bool,
    /// Process received SSN/TSN association reset requests (`SCTP_ENABLE_RESET_ASSOC_REQ`).
    pub reset_association: bool,
    /// Process received add-streams requests (`SCTP_ENABLE_CHANGE_ASSOC_REQ`).
    pub add_streams: bool,
}

impl SctpStreamReconfigPolicy {
    /// Return a policy with all RFC 6525 reconfiguration request types disabled.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            reset_streams: false,
            reset_association: false,
            add_streams: false,
        }
    }

    /// Return a policy enabling incoming/outgoing stream SSN resets (`0x01`).
    #[must_use]
    pub const fn stream_resets_only() -> Self {
        Self {
            reset_streams: true,
            reset_association: false,
            add_streams: false,
        }
    }

    /// Return a policy enabling all RFC 6525 reconfiguration request types (`0x07`).
    #[must_use]
    pub const fn all_enabled() -> Self {
        Self {
            reset_streams: true,
            reset_association: true,
            add_streams: true,
        }
    }

    /// Return whether any RFC 6525 reconfiguration request capability is enabled.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.reset_streams || self.reset_association || self.add_streams
    }
}

/// Direction selector for [`SctpAssociation::reset_streams`] (RFC 6525 section 6.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SctpStreamResetDirection {
    /// Reset incoming stream sequence numbers (`SCTP_STREAM_RESET_INCOMING`).
    Incoming,
    /// Reset outgoing stream sequence numbers (`SCTP_STREAM_RESET_OUTGOING`).
    Outgoing,
    /// Reset both incoming and outgoing stream sequence numbers.
    Both,
}

/// Select abortive close (`SO_LINGER` with zero timeout) on a borrowed Unix stream
/// socket descriptor before closing it, emitting a protocol reset (such as TCP `RST`
/// or SCTP `ABORT`) rather than graceful shutdown.
#[cfg(unix)]
pub fn set_socket_abort_on_close(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
    opc_libsctp_sys::set_abort_on_close(fd)
}

/// SCTP endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SctpEndpointConfig {
    /// Socket mode.
    pub mode: SctpMode,
    /// Local bind addresses. Multiple addresses form one static multihoming set.
    pub local_addrs: Vec<SocketAddr>,
    /// INIT parameters.
    pub init: InitConfig,
    /// Enable SCTP_NODELAY.
    pub nodelay: bool,
    /// Maximum payload bytes accepted by receive operations.
    pub max_message_bytes: usize,
    /// Optional RTO policy.
    pub rto: RtoConfig,
    /// Optional heartbeat policy.
    pub heartbeat: HeartbeatConfig,
    /// Optional RFC 6525 stream reconfiguration policy (disabled by default).
    pub stream_reconfig: SctpStreamReconfigPolicy,
}

impl SctpEndpointConfig {
    /// Build a one-to-one endpoint config bound to one address.
    pub fn one_to_one(local_addr: SocketAddr) -> Self {
        Self {
            mode: SctpMode::OneToOne,
            local_addrs: vec![local_addr],
            init: InitConfig::default(),
            nodelay: true,
            max_message_bytes: 1024 * 1024,
            rto: RtoConfig::default(),
            heartbeat: HeartbeatConfig::default(),
            stream_reconfig: SctpStreamReconfigPolicy::default(),
        }
    }

    /// Build a one-to-many endpoint config bound to one address.
    pub fn one_to_many(local_addr: SocketAddr) -> Self {
        let mut config = Self::one_to_one(local_addr);
        config.mode = SctpMode::OneToMany;
        config
    }

    /// Configure RFC 6525 `SCTP_ENABLE_STREAM_RESET` policy for non-DTLS endpoints.
    #[must_use]
    pub const fn with_stream_reconfiguration(mut self, policy: SctpStreamReconfigPolicy) -> Self {
        self.stream_reconfig = policy;
        self
    }

    /// Validate endpoint constraints before opening a socket.
    pub fn validate(&self) -> Result<(), SctpError> {
        validate_common(
            &self.local_addrs,
            self.init,
            self.max_message_bytes,
            self.rto,
            self.heartbeat,
            "local_addrs",
        )
    }
}

/// SCTP client association configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SctpConnectConfig {
    /// Optional local bind addresses for the association.
    pub local_addrs: Vec<SocketAddr>,
    /// Remote peer address set, passed to the kernel in the configured order.
    /// Path selection within the set is owned by the SCTP stack.
    pub remote_addrs: Vec<SocketAddr>,
    /// INIT parameters.
    pub init: InitConfig,
    /// Enable SCTP_NODELAY.
    pub nodelay: bool,
    /// Maximum payload bytes accepted by receive operations.
    pub max_message_bytes: usize,
    /// Optional RTO policy.
    pub rto: RtoConfig,
    /// Optional heartbeat policy.
    pub heartbeat: HeartbeatConfig,
    /// Optional RFC 6525 stream reconfiguration policy (disabled by default).
    pub stream_reconfig: SctpStreamReconfigPolicy,
}

impl SctpConnectConfig {
    /// Build a client association config to one remote address.
    pub fn new(remote_addr: SocketAddr) -> Self {
        Self {
            local_addrs: Vec::new(),
            remote_addrs: vec![remote_addr],
            init: InitConfig::default(),
            nodelay: true,
            max_message_bytes: 1024 * 1024,
            rto: RtoConfig::default(),
            heartbeat: HeartbeatConfig::default(),
            stream_reconfig: SctpStreamReconfigPolicy::default(),
        }
    }

    /// Configure RFC 6525 `SCTP_ENABLE_STREAM_RESET` policy for non-DTLS associations.
    #[must_use]
    pub const fn with_stream_reconfiguration(mut self, policy: SctpStreamReconfigPolicy) -> Self {
        self.stream_reconfig = policy;
        self
    }

    /// Validate association constraints before opening a socket.
    pub fn validate(&self) -> Result<(), SctpError> {
        validate_common(
            &self.remote_addrs,
            self.init,
            self.max_message_bytes,
            self.rto,
            self.heartbeat,
            "remote_addrs",
        )?;
        if !self.local_addrs.is_empty() {
            validate_address_set(&self.local_addrs, "local_addrs")?;
        }
        if !self.local_addrs.is_empty() {
            validate_same_family(&self.local_addrs, &self.remote_addrs)?;
        }
        Ok(())
    }
}

/// Outbound SCTP message metadata and payload.
#[derive(Clone)]
pub struct OutboundMessage {
    /// Payload bytes.
    pub payload: Bytes,
    /// SCTP stream identifier.
    pub stream_id: u16,
    /// Payload protocol identifier.
    pub ppid: PayloadProtocolIdentifier,
    /// Ordered or unordered delivery.
    pub order: DeliveryOrder,
    /// Target association for one-to-many sockets. Use zero for one-to-one.
    pub assoc_id: i32,
}

impl fmt::Debug for OutboundMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundMessage")
            .field("payload_len", &self.payload.len())
            .field("stream_id", &self.stream_id)
            .field("ppid", &self.ppid)
            .field("order", &self.order)
            .field("assoc_id", &self.assoc_id)
            .finish()
    }
}

impl OutboundMessage {
    /// Create an ordered message.
    pub fn ordered(payload: Bytes, stream_id: u16, ppid: PayloadProtocolIdentifier) -> Self {
        Self {
            payload,
            stream_id,
            ppid,
            order: DeliveryOrder::Ordered,
            assoc_id: 0,
        }
    }
}

/// Protection provided by an ordinary [`DiameterSctpPeer`] association.
///
/// The only supported value is [`Self::Unprotected`]. It does not attest an
/// external IPsec deployment. A future in-SDK protected Diameter transport
/// must use an association type that can prove its authenticated handshake,
/// rather than adding a PPID-only value here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiameterSctpProtection {
    /// Ordinary SCTP with no SDK-provided encryption or peer authentication.
    Unprotected,
}

/// Legacy Diameter SCTP selector retained for a fail-closed migration.
///
/// This selector never establishes transport security. New code must use the
/// explicitly unprotected `DiameterSctpPeer::new_unprotected` and
/// `DiameterSctpAssociation::connect_unprotected_with_config` entry points.
/// A legacy request for `Dtls` returns
/// [`DiameterSctpError::ProtectedTransportUnavailable`] before socket setup or
/// payload framing.
#[deprecated(
    since = "0.2.0",
    note = "PPID metadata is not transport security; use explicitly unprotected Diameter SCTP APIs or a real protected transport"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiameterSctpSecurity {
    /// Legacy name for the explicitly unprotected PPID-46 path.
    ClearText,
    /// Unsupported legacy request; every SDK compatibility entry point rejects it.
    Dtls,
}

#[allow(deprecated)]
impl DiameterSctpSecurity {
    const fn require_unprotected(self) -> Result<(), DiameterSctpError> {
        match self {
            Self::ClearText => Ok(()),
            Self::Dtls => Err(DiameterSctpError::ProtectedTransportUnavailable),
        }
    }
}

/// Inbound PPID compatibility policy for Diameter over SCTP.
///
/// Strict validation is the production default. The legacy-zero mode is an
/// explicit interoperability escape hatch for non-conforming peers on the
/// unprotected PPID-46 path; it never changes outbound PPIDs and cannot enable
/// PPID-47 framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiameterInboundPpidPolicy {
    /// Require the unprotected Diameter-over-SCTP PPID 46.
    #[default]
    Strict,
    /// Also accept inbound PPID 0 for clear-text Diameter.
    AcceptLegacyZero,
}

/// Outbound PPID compatibility policy for Diameter over SCTP.
///
/// RFC PPID 46 is the production default. The legacy-zero mode is an explicit
/// interoperability escape hatch for non-conforming clear-text peers that
/// require PPID 0 in both directions. It does not affect inbound validation
/// and cannot enable PPID 47 framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiameterOutboundPpidPolicy {
    /// Emit the registered unprotected Diameter-over-SCTP PPID 46.
    #[default]
    Standard,
    /// Emit legacy PPID 0 for a specifically configured clear-text peer.
    LegacyZero,
}

impl DiameterOutboundPpidPolicy {
    const fn ppid(self) -> PayloadProtocolIdentifier {
        match self {
            Self::Standard => DIAMETER_SCTP_PPID,
            Self::LegacyZero => PayloadProtocolIdentifier::new(0),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiameterInboundPpidKind {
    Standard,
    LegacyZero,
}

impl DiameterInboundPpidPolicy {
    const fn classify(self, actual: PayloadProtocolIdentifier) -> Option<DiameterInboundPpidKind> {
        if actual.get() == DIAMETER_SCTP_PPID.get() {
            Some(DiameterInboundPpidKind::Standard)
        } else if matches!(self, Self::AcceptLegacyZero) && actual.get() == 0 {
            Some(DiameterInboundPpidKind::LegacyZero)
        } else {
            None
        }
    }
}

#[derive(Debug, Default)]
struct DiameterLegacyZeroPpidObserver {
    accepted_messages: AtomicU64,
    warning_emitted: AtomicBool,
}

impl DiameterLegacyZeroPpidObserver {
    fn record_accept(&self) -> bool {
        self.accepted_messages.fetch_add(1, Ordering::Relaxed);
        !self.warning_emitted.swap(true, Ordering::Relaxed)
    }

    fn accepted_messages(&self) -> u64 {
        self.accepted_messages.load(Ordering::Relaxed)
    }
}

/// Diameter SCTP peer transport intent for one resolved remote address.
#[derive(Clone, PartialEq, Eq)]
pub struct DiameterSctpPeer {
    /// Resolved remote Diameter peer address.
    pub remote_addr: SocketAddr,
    /// Optional local bind address.
    pub local_addr: Option<SocketAddr>,
    /// Transport protection supplied by this SDK association.
    pub protection: DiameterSctpProtection,
    /// Inbound Diameter PPID compatibility policy.
    pub inbound_ppid_policy: DiameterInboundPpidPolicy,
    /// Outbound Diameter PPID compatibility policy.
    pub outbound_ppid_policy: DiameterOutboundPpidPolicy,
    /// Maximum SCTP user payload accepted for one Diameter message.
    pub max_message_bytes: usize,
}

impl fmt::Debug for DiameterSctpPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiameterSctpPeer")
            .field("remote_addr", &"<redacted>")
            .field("local_addr", &self.local_addr.map(|_| "<redacted>"))
            .field("protection", &self.protection)
            .field("inbound_ppid_policy", &self.inbound_ppid_policy)
            .field("outbound_ppid_policy", &self.outbound_ppid_policy)
            .field("max_message_bytes", &self.max_message_bytes)
            .finish()
    }
}

impl DiameterSctpPeer {
    /// Create an explicitly unprotected Diameter SCTP peer intent.
    ///
    /// Inbound validation is strict and outbound payloads use PPID 46. This
    /// constructor does not establish or attest DTLS, TLS, IPsec, peer
    /// authentication, or confidentiality.
    #[must_use]
    pub fn new_unprotected(remote_addr: SocketAddr) -> Self {
        let default_config = SctpConnectConfig::new(remote_addr);
        Self {
            remote_addr,
            local_addr: None,
            protection: DiameterSctpProtection::Unprotected,
            inbound_ppid_policy: DiameterInboundPpidPolicy::Strict,
            outbound_ppid_policy: DiameterOutboundPpidPolicy::Standard,
            max_message_bytes: default_config.max_message_bytes,
        }
    }

    /// Create a legacy clear-text peer intent.
    ///
    /// This compatibility constructor is unprotected and is retained only to
    /// provide a compiler-visible migration to [`Self::new_unprotected`].
    #[deprecated(
        since = "0.2.0",
        note = "use DiameterSctpPeer::new_unprotected to acknowledge that ordinary SCTP is not a protected transport"
    )]
    #[must_use]
    pub fn new(remote_addr: SocketAddr) -> Self {
        Self::new_unprotected(remote_addr)
    }

    /// Return a copy that binds the SCTP association from one local address.
    #[must_use]
    pub fn with_local_addr(mut self, local_addr: SocketAddr) -> Self {
        self.local_addr = Some(local_addr);
        self
    }

    /// Return a copy that uses the requested inbound Diameter PPID policy.
    ///
    /// [`DiameterInboundPpidPolicy::AcceptLegacyZero`] affects unprotected
    /// inbound messages only. It does not change the independently selected
    /// outbound policy, whose default remains [`DIAMETER_SCTP_PPID`], and PPID
    /// 47 is never enabled.
    #[must_use]
    pub fn with_inbound_ppid_policy(mut self, policy: DiameterInboundPpidPolicy) -> Self {
        self.inbound_ppid_policy = policy;
        self
    }

    /// Return a copy that uses the requested outbound Diameter PPID policy.
    ///
    /// [`DiameterOutboundPpidPolicy::LegacyZero`] is an explicit
    /// interoperability escape hatch for a non-conforming clear-text peer. It
    /// does not change [`Self::inbound_ppid_policy`], and PPID 47 is never
    /// enabled.
    #[must_use]
    pub fn with_outbound_ppid_policy(mut self, policy: DiameterOutboundPpidPolicy) -> Self {
        self.outbound_ppid_policy = policy;
        self
    }

    /// Apply a legacy Diameter SCTP selector during migration.
    ///
    /// `ClearText` retains this explicitly unprotected peer. `Dtls` fails
    /// closed because this crate has no DTLS record layer or authenticated
    /// protected-association type.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError::ProtectedTransportUnavailable`] for
    /// `DiameterSctpSecurity::Dtls`. No peer capable of framing or connecting
    /// is returned in that case.
    #[allow(deprecated)]
    #[deprecated(
        since = "0.2.0",
        note = "use DiameterSctpPeer::new_unprotected or a real protected Diameter transport"
    )]
    pub fn with_security(self, security: DiameterSctpSecurity) -> Result<Self, DiameterSctpError> {
        security.require_unprotected()?;
        Ok(self)
    }

    /// Return a copy that uses the requested maximum message size.
    #[must_use]
    pub fn with_max_message_bytes(mut self, max_message_bytes: usize) -> Self {
        self.max_message_bytes = max_message_bytes;
        self
    }

    /// Build and validate the SDK SCTP client association configuration.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError`] when the projected SCTP config violates
    /// the capability profile, including unsupported multihoming or invalid
    /// address-family combinations.
    pub fn sctp_connect_config(&self) -> Result<SctpConnectConfig, DiameterSctpError> {
        let mut config = SctpConnectConfig::new(self.remote_addr);
        if let Some(local_addr) = self.local_addr {
            config.local_addrs.push(local_addr);
        }
        config.max_message_bytes = self.max_message_bytes;
        config.validate().map_err(DiameterSctpError::from)?;
        Ok(config)
    }

    /// Wrap an encoded Diameter message with the configured unprotected PPID.
    #[must_use]
    pub fn outbound_message(&self, payload: Bytes) -> OutboundMessage {
        OutboundMessage::ordered(
            payload,
            DIAMETER_DEFAULT_STREAM_ID,
            self.outbound_ppid_policy.ppid(),
        )
    }

    /// Validate inbound SCTP metadata before Diameter payload decode.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError`] when SCTP delivered a notification, a
    /// truncated payload, or a message tagged with the wrong Diameter PPID.
    pub fn validate_inbound_message(
        &self,
        message: &InboundMessage,
    ) -> Result<(), DiameterSctpError> {
        self.classify_inbound_message(message).map(|_| ())
    }

    fn classify_inbound_message(
        &self,
        message: &InboundMessage,
    ) -> Result<DiameterInboundPpidKind, DiameterSctpError> {
        if message.notification {
            return Err(DiameterSctpError::Notification);
        }
        if message.truncated {
            return Err(DiameterSctpError::Truncated);
        }
        self.inbound_ppid_policy
            .classify(message.ppid)
            .ok_or(DiameterSctpError::WrongPpid {
                expected: DIAMETER_SCTP_PPID.get(),
                actual: message.ppid.get(),
            })
    }

    /// Return inbound payload bytes after SCTP metadata validation.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError`] for the same metadata failures as
    /// [`Self::validate_inbound_message`].
    pub fn inbound_payload<'a>(
        &self,
        message: &'a InboundMessage,
    ) -> Result<&'a Bytes, DiameterSctpError> {
        self.validate_inbound_message(message)?;
        Ok(&message.payload)
    }

    /// Open a live SDK SCTP association to this Diameter peer.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError`] when config validation fails or the
    /// association cannot be opened on the current platform/runtime.
    pub async fn connect_association(&self) -> Result<DiameterSctpAssociation, DiameterSctpError> {
        let config = self.sctp_connect_config()?;
        DiameterSctpAssociation::connect_unprotected_with_config_and_ppid_policies(
            config,
            self.inbound_ppid_policy,
            self.outbound_ppid_policy,
        )
        .await
    }

    /// Start an unprotected Diameter SCTP connect with a redaction-safe
    /// progress handle.
    ///
    /// This is the progress-reporting counterpart to [`Self::connect_association`].
    /// It preserves this peer's independent inbound and outbound PPID policies;
    /// the handle contains only generic SCTP connector stages and no peer data.
    pub fn connect_association_with_progress(
        &self,
    ) -> (
        SctpConnectProgressHandle,
        impl std::future::Future<Output = Result<DiameterSctpAssociation, DiameterSctpError>>,
    ) {
        let progress = SctpConnectProgressHandle::new();
        let peer = self.clone();
        let future_progress = progress.clone();
        let connect = async move {
            let config = peer.sctp_connect_config()?;
            DiameterSctpAssociation::connect_unprotected_with_config_and_ppid_policies_with_handle(
                config,
                peer.inbound_ppid_policy,
                peer.outbound_ppid_policy,
                future_progress,
            )
            .await
        };
        (progress, connect)
    }
}

/// One item received from a live Diameter SCTP association.
#[derive(Clone, PartialEq, Eq)]
pub enum DiameterSctpInbound {
    /// Diameter payload that passed notification, truncation, and PPID checks.
    Payload(Bytes),
    /// SCTP transport notification, decoded when its type is supported.
    Notification(Option<SctpEvent>),
}

impl fmt::Debug for DiameterSctpInbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Payload(payload) => f
                .debug_struct("Payload")
                .field("bytes", &payload.len())
                .finish(),
            Self::Notification(event) => f.debug_tuple("Notification").field(event).finish(),
        }
    }
}

/// Live Diameter SCTP association opened by SDK SCTP.
#[derive(Debug)]
pub struct DiameterSctpAssociation {
    peer: DiameterSctpPeer,
    association: SctpAssociation,
    legacy_zero_ppid_observer: DiameterLegacyZeroPpidObserver,
}

impl DiameterSctpAssociation {
    /// Open an explicitly unprotected Diameter-framed SCTP association.
    ///
    /// This is the Diameter counterpart to [`SctpAssociation::connect`] and
    /// preserves the complete local and remote address sets in `config`.
    /// Callers can therefore use static SCTP multihoming without duplicating
    /// the SDK's Diameter PPID and notification handling. The first configured
    /// remote and local addresses are exposed through [`Self::peer`] only as
    /// the primary transport intent; SCTP remains authoritative for path
    /// selection across the full validated sets.
    ///
    /// This entry point always uses [`DiameterInboundPpidPolicy::Strict`] and
    /// [`DiameterOutboundPpidPolicy::Standard`]. Use
    /// [`Self::connect_unprotected_with_config_and_ppid_policies`] for explicit
    /// per-association compatibility policies.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError::SctpConfig`] when `config` is invalid, or
    /// [`DiameterSctpError::SctpConnect`] when the platform, kernel, namespace,
    /// or peer cannot open the requested association. A host that lacks static
    /// multihoming reports [`SctpError::CapabilityUnavailable`]; this function
    /// never silently reduces the configured address sets.
    pub async fn connect_unprotected_with_config(
        config: SctpConnectConfig,
    ) -> Result<Self, DiameterSctpError> {
        let (_progress, connect) = Self::connect_unprotected_with_config_with_progress(config);
        connect.await
    }

    /// Start an explicitly unprotected Diameter SCTP association with a
    /// redaction-safe progress handle.
    ///
    /// This is the progress-reporting counterpart to
    /// [`Self::connect_unprotected_with_config`]. It retains the strict inbound
    /// PPID policy and standard outbound PPID 46 framing.
    pub fn connect_unprotected_with_config_with_progress(
        config: SctpConnectConfig,
    ) -> (
        SctpConnectProgressHandle,
        impl std::future::Future<Output = Result<Self, DiameterSctpError>>,
    ) {
        Self::connect_unprotected_with_config_and_inbound_ppid_policy_with_progress(
            config,
            DiameterInboundPpidPolicy::Strict,
        )
    }

    /// Open an explicitly unprotected association with an inbound PPID policy.
    ///
    /// This is the opt-in counterpart to
    /// [`Self::connect_unprotected_with_config`]. It
    /// preserves complete static-multihoming address sets and applies `policy`
    /// only to inbound Diameter metadata. Outbound messages always use PPID 46.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::connect_unprotected_with_config`].
    pub async fn connect_unprotected_with_config_and_inbound_ppid_policy(
        config: SctpConnectConfig,
        policy: DiameterInboundPpidPolicy,
    ) -> Result<Self, DiameterSctpError> {
        let (_progress, connect) =
            Self::connect_unprotected_with_config_and_inbound_ppid_policy_with_progress(
                config, policy,
            );
        connect.await
    }

    /// Start an explicitly unprotected Diameter SCTP association with an
    /// inbound PPID policy and a redaction-safe progress handle.
    ///
    /// Outbound framing remains standard PPID 46, exactly as in
    /// [`Self::connect_unprotected_with_config_and_inbound_ppid_policy`].
    pub fn connect_unprotected_with_config_and_inbound_ppid_policy_with_progress(
        config: SctpConnectConfig,
        policy: DiameterInboundPpidPolicy,
    ) -> (
        SctpConnectProgressHandle,
        impl std::future::Future<Output = Result<Self, DiameterSctpError>>,
    ) {
        Self::connect_unprotected_with_config_and_ppid_policies_with_progress(
            config,
            policy,
            DiameterOutboundPpidPolicy::Standard,
        )
    }

    /// Open an explicitly unprotected association with independent inbound
    /// and outbound PPID policies.
    ///
    /// This is the only static-multihoming entry point that can opt into
    /// outbound legacy PPID 0. The policies remain independent: selecting
    /// outbound legacy framing does not weaken strict inbound validation.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::connect_unprotected_with_config`].
    pub async fn connect_unprotected_with_config_and_ppid_policies(
        config: SctpConnectConfig,
        inbound_policy: DiameterInboundPpidPolicy,
        outbound_policy: DiameterOutboundPpidPolicy,
    ) -> Result<Self, DiameterSctpError> {
        let (_progress, connect) =
            Self::connect_unprotected_with_config_and_ppid_policies_with_progress(
                config,
                inbound_policy,
                outbound_policy,
            );
        connect.await
    }

    /// Start an explicitly unprotected Diameter SCTP association with
    /// independent PPID policies and a redaction-safe progress handle.
    ///
    /// This is the production static-multihoming entry point for callers that
    /// retain a handle across an outer timeout. The handle neither changes nor
    /// exposes the PPID, notification, peer, or address behavior of the
    /// resulting association.
    pub fn connect_unprotected_with_config_and_ppid_policies_with_progress(
        config: SctpConnectConfig,
        inbound_policy: DiameterInboundPpidPolicy,
        outbound_policy: DiameterOutboundPpidPolicy,
    ) -> (
        SctpConnectProgressHandle,
        impl std::future::Future<Output = Result<Self, DiameterSctpError>>,
    ) {
        let progress = SctpConnectProgressHandle::new();
        let connect = Self::connect_unprotected_with_config_and_ppid_policies_with_handle(
            config,
            inbound_policy,
            outbound_policy,
            progress.clone(),
        );
        (progress, connect)
    }

    async fn connect_unprotected_with_config_and_ppid_policies_with_handle(
        config: SctpConnectConfig,
        inbound_policy: DiameterInboundPpidPolicy,
        outbound_policy: DiameterOutboundPpidPolicy,
        progress: SctpConnectProgressHandle,
    ) -> Result<Self, DiameterSctpError> {
        config.validate().map_err(DiameterSctpError::from)?;
        let peer = Self::peer_from_connect_config(&config, inbound_policy, outbound_policy)?;
        let association = SctpAssociation::connect_attempt_with_handle(config, None, progress)
            .await
            .map_err(DiameterSctpError::connect)?;
        Ok(Self {
            peer,
            association,
            legacy_zero_ppid_observer: DiameterLegacyZeroPpidObserver::default(),
        })
    }

    /// Open a legacy Diameter-framed SCTP association.
    ///
    /// `ClearText` delegates to the explicitly unprotected PPID-46 path.
    /// `Dtls` fails before SCTP configuration validation or socket setup.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError::ProtectedTransportUnavailable`] when
    /// `security` requests DTLS, or the errors documented by
    /// [`Self::connect_unprotected_with_config`] for the legacy clear-text path.
    #[allow(deprecated)]
    #[deprecated(
        since = "0.2.0",
        note = "use connect_unprotected_with_config or a real protected Diameter transport"
    )]
    pub async fn connect_with_config(
        config: SctpConnectConfig,
        security: DiameterSctpSecurity,
    ) -> Result<Self, DiameterSctpError> {
        security.require_unprotected()?;
        Self::connect_unprotected_with_config(config).await
    }

    /// Open a legacy association with an explicit inbound PPID policy.
    ///
    /// `Dtls` always fails before SCTP configuration validation or socket
    /// setup. The inbound compatibility policy cannot weaken that result.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError::ProtectedTransportUnavailable`] when
    /// `security` requests DTLS, or the errors documented by
    /// [`Self::connect_unprotected_with_config_and_inbound_ppid_policy`] for
    /// the legacy clear-text path.
    #[allow(deprecated)]
    #[deprecated(
        since = "0.2.0",
        note = "use connect_unprotected_with_config_and_inbound_ppid_policy or a real protected Diameter transport"
    )]
    pub async fn connect_with_config_and_inbound_ppid_policy(
        config: SctpConnectConfig,
        security: DiameterSctpSecurity,
        policy: DiameterInboundPpidPolicy,
    ) -> Result<Self, DiameterSctpError> {
        security.require_unprotected()?;
        Self::connect_unprotected_with_config_and_inbound_ppid_policy(config, policy).await
    }

    fn peer_from_connect_config(
        config: &SctpConnectConfig,
        inbound_policy: DiameterInboundPpidPolicy,
        outbound_policy: DiameterOutboundPpidPolicy,
    ) -> Result<DiameterSctpPeer, DiameterSctpError> {
        let Some(&remote_addr) = config.remote_addrs.first() else {
            return Err(DiameterSctpError::from(SctpError::InvalidConfig {
                field: "remote_addrs",
                reason: "must contain at least one address",
            }));
        };
        Ok(DiameterSctpPeer {
            remote_addr,
            local_addr: config.local_addrs.first().copied(),
            protection: DiameterSctpProtection::Unprotected,
            inbound_ppid_policy: inbound_policy,
            outbound_ppid_policy: outbound_policy,
            max_message_bytes: config.max_message_bytes,
        })
    }

    /// Return the configured Diameter SCTP peer intent.
    #[must_use]
    pub const fn peer(&self) -> &DiameterSctpPeer {
        &self.peer
    }

    /// Retain synchronous close authority for this association.
    ///
    /// This facade validates SCTP metadata and returns opaque payload bytes.
    /// The caller that parses Diameter must call
    /// [`SctpAssociationAbortHandle::abort_on_wire`] when a frame cannot be
    /// parsed, as required by RFC 6733 section 2.1. The handle remains usable
    /// while a receive is pending and closes all references to the association.
    #[must_use]
    pub fn abort_handle(&self) -> SctpAssociationAbortHandle {
        self.association.abort_handle()
    }

    /// Send one encoded Diameter payload with the peer's configured
    /// unprotected PPID.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError`] when the SDK SCTP send fails.
    pub async fn send_diameter_payload(&self, payload: Bytes) -> Result<usize, DiameterSctpError> {
        self.association
            .send(self.peer.outbound_message(payload))
            .await
            .map_err(DiameterSctpError::send)
    }

    /// Receive one validated Diameter payload or SCTP transport notification.
    ///
    /// This event-capable boundary preserves wire ordering. Notifications are
    /// returned before any payload truncation or PPID checks, matching the
    /// existing [`Self::recv_diameter_payload`] filtering behavior. Payloads
    /// are returned only after the same validation and legacy-PPID accounting
    /// used by that convenience method.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError`] when receive fails or non-notification
    /// SCTP metadata is invalid for this unprotected Diameter framing profile.
    pub async fn recv(&self) -> Result<DiameterSctpInbound, DiameterSctpError> {
        let message = self
            .association
            .recv()
            .await
            .map_err(DiameterSctpError::recv)?;
        if message.notification {
            return Ok(DiameterSctpInbound::Notification(message.event));
        }
        let ppid_kind = self.peer.classify_inbound_message(&message)?;
        if matches!(ppid_kind, DiameterInboundPpidKind::LegacyZero)
            && self.legacy_zero_ppid_observer.record_accept()
        {
            tracing::warn!(
                event = "diameter_sctp_legacy_zero_ppid_accepted",
                "accepted legacy inbound Diameter SCTP PPID 0"
            );
        }
        Ok(DiameterSctpInbound::Payload(message.payload))
    }

    /// Receive one Diameter payload after SCTP metadata validation.
    ///
    /// SCTP event notifications (COMM_UP, peer address change, sender-dry,
    /// ...) interleave with data on the association and are skipped: they are
    /// transport events, not Diameter payloads. Callers bound the read with
    /// their own response timeout.
    ///
    /// # Errors
    ///
    /// Returns [`DiameterSctpError`] when receive fails or the SCTP metadata is
    /// not valid for this unprotected Diameter framing profile.
    pub async fn recv_diameter_payload(&self) -> Result<Bytes, DiameterSctpError> {
        loop {
            match self.recv().await? {
                DiameterSctpInbound::Payload(payload) => return Ok(payload),
                DiameterSctpInbound::Notification(_) => {
                    // A shutdown notification is followed by the association
                    // actually closing, so the next recv surfaces
                    // `SctpError::Closed` instead of spinning here.
                }
            }
        }
    }

    /// Return SDK SCTP association health.
    #[must_use]
    pub fn health(&self) -> SctpHealth {
        self.association.health()
    }

    /// Return bounded per-path health for this Diameter SCTP association.
    ///
    /// The snapshot is initialized from the distinct configured set, or the
    /// bounded kernel-reported set for an accepted association. Path state is
    /// updated before [`Self::recv`] returns each peer-address-change
    /// notification. A made-primary event is reconciled best-effort with the
    /// kernel's current primary; if that health-only query fails, the event is
    /// still returned and the last known designation is preserved.
    #[must_use]
    pub fn peer_path_health(&self) -> Vec<SctpPathHealth> {
        self.association.peer_path_health()
    }

    /// Select the peer address used as this Diameter association's primary path.
    ///
    /// The supplied address must match a current peer path. On success the
    /// local SCTP stack sends future traffic on that path when it is usable;
    /// SCTP remains responsible for failover.
    ///
    /// # Errors
    ///
    /// Returns [`SctpError`] when the address is not a current peer path or
    /// the kernel rejects primary-path selection.
    pub fn set_primary_peer_path(&self, peer_addr: SocketAddr) -> Result<(), SctpError> {
        self.association.set_primary_peer_path(peer_addr)
    }

    /// Return SDK SCTP association metrics.
    #[must_use]
    pub fn metrics(&self) -> SctpMetricsSnapshot {
        let mut snapshot = self.association.metrics();
        snapshot.accepted_legacy_diameter_zero_ppid_messages =
            self.legacy_zero_ppid_observer.accepted_messages();
        snapshot
    }
}

/// Redaction-safe outcome for one Diameter SCTP connect attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiameterSctpConnectOutcome {
    /// SDK opened a live SCTP association.
    Connected,
    /// SDK reports SCTP is unavailable on this platform.
    UnsupportedPlatform,
    /// SDK rejected or failed the connect attempt.
    Failed,
}

impl DiameterSctpConnectOutcome {
    /// Stable machine name for this outcome.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::Failed => "failed",
        }
    }
}

/// Redaction-safe projection for one Diameter SCTP connect attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiameterSctpConnectProjection {
    /// Connect attempt outcome.
    pub outcome: DiameterSctpConnectOutcome,
    /// Whether a live SCTP association was opened.
    pub connected: bool,
    /// Whether the attempt failed because SCTP is unsupported on this host.
    pub unsupported_platform: bool,
    /// Stable error code for failed attempts.
    pub error_code: Option<&'static str>,
}

impl DiameterSctpConnectProjection {
    /// Build a projection for a successful connect attempt.
    #[must_use]
    pub const fn connected() -> Self {
        Self {
            outcome: DiameterSctpConnectOutcome::Connected,
            connected: true,
            unsupported_platform: false,
            error_code: None,
        }
    }

    /// Build a projection for a failed precondition or runtime attempt.
    #[must_use]
    pub const fn failed(error_code: &'static str) -> Self {
        Self {
            outcome: DiameterSctpConnectOutcome::Failed,
            connected: false,
            unsupported_platform: false,
            error_code: Some(error_code),
        }
    }

    /// Build a projection from a failed connect attempt.
    #[must_use]
    pub fn from_error(error: &DiameterSctpError) -> Self {
        let unsupported_platform = error.is_unsupported_platform();
        Self {
            outcome: if unsupported_platform {
                DiameterSctpConnectOutcome::UnsupportedPlatform
            } else {
                DiameterSctpConnectOutcome::Failed
            },
            connected: false,
            unsupported_platform,
            error_code: Some(error.as_str()),
        }
    }
}

/// Error type for Diameter SCTP transport intent and metadata validation.
#[derive(Debug)]
pub enum DiameterSctpError {
    /// A legacy caller requested a protected transport that this crate cannot establish.
    ProtectedTransportUnavailable,
    /// SDK SCTP config validation failed.
    SctpConfig(SctpError),
    /// SDK SCTP connect failed.
    SctpConnect(SctpError),
    /// SDK SCTP send failed.
    SctpSend(SctpError),
    /// SDK SCTP receive failed.
    SctpRecv(SctpError),
    /// SCTP delivered a notification instead of a Diameter payload.
    Notification,
    /// SCTP reported payload truncation.
    Truncated,
    /// SCTP PPID did not match the unprotected Diameter framing profile.
    WrongPpid {
        /// Expected PPID.
        expected: u32,
        /// Observed PPID.
        actual: u32,
    },
}

impl DiameterSctpError {
    fn connect(error: SctpError) -> Self {
        Self::SctpConnect(error)
    }

    fn send(error: SctpError) -> Self {
        Self::SctpSend(error)
    }

    fn recv(error: SctpError) -> Self {
        Self::SctpRecv(error)
    }

    /// Stable machine-readable error code for evidence and status projection.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ProtectedTransportUnavailable => "diameter_sctp_protected_transport_unavailable",
            Self::SctpConfig(_) => "diameter_sctp_config_error",
            Self::SctpConnect(SctpError::UnsupportedPlatform) => {
                "diameter_sctp_unsupported_platform"
            }
            Self::SctpConnect(SctpError::CapabilityUnavailable { .. }) => {
                "diameter_sctp_capability_unavailable"
            }
            Self::SctpConnect(_) => "diameter_sctp_connect_error",
            Self::SctpSend(_) => "diameter_sctp_send_error",
            Self::SctpRecv(_) => "diameter_sctp_recv_error",
            Self::Notification => "diameter_sctp_notification",
            Self::Truncated => "diameter_sctp_truncated_payload",
            Self::WrongPpid { .. } => "diameter_sctp_wrong_ppid",
        }
    }

    /// Return whether the connect failed because SCTP is unsupported.
    #[must_use]
    pub const fn is_unsupported_platform(&self) -> bool {
        matches!(self, Self::SctpConnect(SctpError::UnsupportedPlatform))
    }
}

impl From<SctpError> for DiameterSctpError {
    fn from(error: SctpError) -> Self {
        Self::SctpConfig(error)
    }
}

impl fmt::Display for DiameterSctpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProtectedTransportUnavailable => {
                f.write_str("diameter_sctp_protected_transport_unavailable")
            }
            Self::SctpConfig(error) => write!(f, "diameter_sctp_config_error: {error}"),
            Self::SctpConnect(SctpError::UnsupportedPlatform) => {
                f.write_str("diameter_sctp_unsupported_platform")
            }
            Self::SctpConnect(error) => write!(f, "diameter_sctp_connect_error: {error}"),
            Self::SctpSend(error) => write!(f, "diameter_sctp_send_error: {error}"),
            Self::SctpRecv(error) => write!(f, "diameter_sctp_recv_error: {error}"),
            Self::Notification => f.write_str("diameter_sctp_notification"),
            Self::Truncated => f.write_str("diameter_sctp_truncated_payload"),
            Self::WrongPpid { expected, actual } => {
                write!(
                    f,
                    "diameter_sctp_wrong_ppid: expected {expected}, actual {actual}"
                )
            }
        }
    }
}

impl std::error::Error for DiameterSctpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SctpConfig(error)
            | Self::SctpConnect(error)
            | Self::SctpSend(error)
            | Self::SctpRecv(error) => Some(error),
            Self::ProtectedTransportUnavailable
            | Self::Notification
            | Self::Truncated
            | Self::WrongPpid { .. } => None,
        }
    }
}

/// Parsed SCTP notification event.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SctpEvent {
    /// Association state changed.
    AssociationChange {
        /// Kernel SCTP association state value.
        state: u16,
        /// Kernel SCTP association error value.
        error: u16,
        /// Outbound stream count reported by the kernel.
        outbound_streams: u16,
        /// Inbound stream count reported by the kernel.
        inbound_streams: u16,
        /// Association identifier.
        assoc_id: i32,
    },
    /// One peer path changed state.
    PeerAddrChange {
        /// Peer path address reported by the kernel.
        peer_addr: SocketAddr,
        /// Typed peer path transition.
        state: SctpPeerAddrState,
        /// Kernel error value associated with the transition.
        error: i32,
        /// Association identifier.
        assoc_id: i32,
    },
    /// Peer shutdown notification.
    Shutdown {
        /// Association identifier.
        assoc_id: i32,
    },
    /// The SCTP stack has no user data left to send or retransmit.
    SenderDry {
        /// Association identifier.
        assoc_id: i32,
    },
    /// SCTP-AUTH key lifecycle or capability event.
    Authentication {
        /// Key identifier affected by the event.
        key_id: u16,
        /// Alternate key identifier reported by Linux.
        alternate_key_id: u16,
        /// Typed authentication indication.
        indication: SctpAuthenticationIndication,
        /// Association identifier.
        assoc_id: i32,
    },
    /// A bounded RFC 6525 stream reset notification.
    StreamReset {
        /// Association identifier; not generation authority.
        assoc_id: i32,
        /// The list applies to incoming streams.
        incoming: bool,
        /// The list applies to outgoing streams.
        outgoing: bool,
        /// Whether the reset completed, was denied, or failed.
        status: SctpReconfigurationStatus,
        /// Exact stream identifiers; empty identifies all streams.
        streams: SctpResetStreams,
    },
    /// An RFC 6525 association sequence-number reset notification.
    AssociationReset {
        /// Association identifier; not generation authority.
        assoc_id: i32,
        /// Whether the reset completed, was denied, or failed.
        status: SctpReconfigurationStatus,
        /// Next local transmission sequence number.
        local_tsn: u32,
        /// Next remote transmission sequence number.
        remote_tsn: u32,
    },
    /// An RFC 6525 stream-count change notification.
    StreamChange {
        /// Association identifier; not generation authority.
        assoc_id: i32,
        /// Whether the change completed, was denied, or failed.
        status: SctpReconfigurationStatus,
        /// Number of inbound streams reported by the kernel.
        inbound_streams: u16,
        /// Number of outbound streams reported by the kernel.
        outbound_streams: u16,
    },
    /// Linux reports that a partially delivered incoming record was aborted.
    PartialDeliveryAborted {
        /// Association identifier; not generation authority.
        assoc_id: i32,
        /// Stream identifier in the Linux UAPI's 32-bit representation.
        stream_id: u32,
        /// Message sequence value reported by the kernel.
        sequence: u32,
    },
    /// Notification type not decoded by this crate yet.
    Unknown {
        /// Kernel SCTP notification type.
        notification_type: u16,
    },
}

impl fmt::Debug for SctpEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StreamReset { .. } => f.write_str("StreamReset { .. }"),
            Self::AssociationReset { .. } => f.write_str("AssociationReset { .. }"),
            Self::StreamChange { .. } => f.write_str("StreamChange { .. }"),
            Self::PartialDeliveryAborted { .. } => f.write_str("PartialDeliveryAborted { .. }"),
            Self::AssociationChange {
                state,
                error,
                outbound_streams,
                inbound_streams,
                assoc_id,
            } => f
                .debug_struct("AssociationChange")
                .field("state", state)
                .field("error", error)
                .field("outbound_streams", outbound_streams)
                .field("inbound_streams", inbound_streams)
                .field("assoc_id", assoc_id)
                .finish(),
            Self::PeerAddrChange {
                state,
                error,
                assoc_id,
                ..
            } => f
                .debug_struct("PeerAddrChange")
                .field("peer_addr", &"<redacted>")
                .field("state", state)
                .field("error", error)
                .field("assoc_id", assoc_id)
                .finish(),
            Self::Shutdown { assoc_id } => f
                .debug_struct("Shutdown")
                .field("assoc_id", assoc_id)
                .finish(),
            Self::SenderDry { assoc_id } => f
                .debug_struct("SenderDry")
                .field("assoc_id", assoc_id)
                .finish(),
            Self::Authentication {
                key_id,
                alternate_key_id,
                indication,
                assoc_id,
            } => f
                .debug_struct("Authentication")
                .field("key_id", key_id)
                .field("alternate_key_id", alternate_key_id)
                .field("indication", indication)
                .field("assoc_id", assoc_id)
                .finish(),
            Self::Unknown { notification_type } => f
                .debug_struct("Unknown")
                .field("notification_type", notification_type)
                .finish(),
        }
    }
}

/// State carried by a Linux `SCTP_PEER_ADDR_CHANGE` notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SctpPeerAddrState {
    /// The peer address became available.
    Available,
    /// The peer address became unreachable.
    Unreachable,
    /// The peer address was removed from the association.
    Removed,
    /// The peer address was added to the association.
    Added,
    /// The peer address became the primary path.
    MadePrimary,
    /// The peer address was confirmed by the SCTP stack.
    Confirmed,
    /// The peer address entered potentially-failed state.
    PotentiallyFailed,
    /// State value not recognized by this SDK version.
    Unknown(i32),
}

impl SctpPeerAddrState {
    #[cfg(any(target_os = "linux", test))]
    const fn from_kernel(value: i32) -> Self {
        match value {
            0 => Self::Available,
            1 => Self::Unreachable,
            2 => Self::Removed,
            3 => Self::Added,
            4 => Self::MadePrimary,
            5 => Self::Confirmed,
            6 => Self::PotentiallyFailed,
            other => Self::Unknown(other),
        }
    }

    /// Stable machine name for the transition.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Unreachable => "unreachable",
            Self::Removed => "removed",
            Self::Added => "added",
            Self::MadePrimary => "made_primary",
            Self::Confirmed => "confirmed",
            Self::PotentiallyFailed => "potentially_failed",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Current health classification for one peer SCTP path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SctpPathStatus {
    /// No reachability event has been observed yet.
    Unknown,
    /// The SCTP stack reports the path as available or confirmed.
    Reachable,
    /// The SCTP stack reports the path as potentially failed.
    PotentiallyFailed,
    /// The SCTP stack reports the path as unreachable.
    Unreachable,
    /// The path was removed from the association.
    Removed,
}

impl SctpPathStatus {
    /// Stable machine name for the path status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Reachable => "reachable",
            Self::PotentiallyFailed => "potentially_failed",
            Self::Unreachable => "unreachable",
            Self::Removed => "removed",
        }
    }
}

/// Redaction-safe health for one peer SCTP path.
#[derive(Clone, PartialEq, Eq)]
pub struct SctpPathHealth {
    /// Peer address represented by this path.
    pub peer_addr: SocketAddr,
    /// Current reachability classification derived from kernel events.
    pub status: SctpPathStatus,
    /// Whether this is the initial or most recently selected primary path.
    ///
    /// The first configured or kernel-reported peer address initializes the
    /// estimate. `SCTP_ADDR_MADE_PRIM` changes the designation; removal clears
    /// it. Reachability transitions do not change which path is designated
    /// primary.
    pub primary: bool,
}

impl fmt::Debug for SctpPathHealth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SctpPathHealth")
            .field("peer_addr", &"<redacted>")
            .field("status", &self.status)
            .field("primary", &self.primary)
            .finish()
    }
}

/// Inbound SCTP message metadata and payload.
///
/// Diagnostics report only payload length. Live payload storage is cleared when
/// its final Bytes reference is dropped, including references held across N2 admission.
///
/// ```compile_fail
/// fn requires_clone<T: Clone>(_: &T) {}
/// fn probe(message: &opc_sctp::InboundMessage) {
///     requires_clone(message);
/// }
/// ```
pub struct InboundMessage {
    /// Payload bytes. Live receives retain a wiping owner until the last Bytes
    /// reference is dropped. A caller-supplied Bytes retains its original owner.
    pub payload: Bytes,
    /// SCTP stream identifier.
    pub stream_id: u16,
    /// Payload protocol identifier.
    pub ppid: PayloadProtocolIdentifier,
    /// Ordered or unordered delivery flag observed from SCTP metadata.
    pub order: DeliveryOrder,
    /// Source association identifier.
    pub assoc_id: i32,
    /// True when the message is an SCTP notification, not user payload.
    pub notification: bool,
    /// Parsed SCTP event when this message is a known notification.
    pub event: Option<SctpEvent>,
    /// True when the caller buffer truncated payload.
    pub truncated: bool,
    /// True when the kernel truncated ancillary control data. The payload is
    /// intact, but SCTP metadata (stream/PPID/association) may be incomplete.
    pub control_truncated: bool,
}

impl fmt::Debug for InboundMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundMessage")
            .field("payload_bytes", &self.payload.len())
            .field("stream_id", &self.stream_id)
            .field("ppid", &self.ppid)
            .field("order", &self.order)
            .field("assoc_id", &self.assoc_id)
            .field("notification", &self.notification)
            .field("event", &self.event)
            .field("truncated", &self.truncated)
            .field("control_truncated", &self.control_truncated)
            .finish()
    }
}

/// Error type for safe SCTP operations. Display text is payload-free.
#[derive(Debug, Error)]
pub enum SctpError {
    /// SCTP is available only on Linux in this crate.
    #[error("SCTP transport is supported only on Linux")]
    UnsupportedPlatform,
    /// A requested SCTP feature is outside this capability profile.
    #[error("SCTP feature is unsupported: {feature}")]
    UnsupportedFeature {
        /// Stable feature label.
        feature: &'static str,
    },
    /// The API supports a feature, but this kernel or namespace does not.
    #[error("SCTP capability is unavailable: {capability}")]
    CapabilityUnavailable {
        /// Stable capability label suitable for fallback policy.
        capability: &'static str,
        /// Kernel error that established unavailability.
        #[source]
        source: io::Error,
    },
    /// Configuration failed validation.
    #[error("invalid SCTP config field '{field}': {reason}")]
    InvalidConfig {
        /// Stable field label.
        field: &'static str,
        /// Payload-free reason.
        reason: &'static str,
    },
    /// Kernel or socket I/O failed.
    #[error("SCTP {operation} failed")]
    Io {
        /// Stable operation label.
        operation: &'static str,
        /// Source I/O error.
        #[source]
        source: io::Error,
    },
    /// The peer closed the association or socket.
    #[error("SCTP association is closed")]
    Closed,
    /// The kernel accepted only part of a message send.
    #[error("SCTP short send: expected {expected} bytes, sent {actual}")]
    ShortSend {
        /// Expected payload byte count.
        expected: usize,
        /// Actual byte count accepted by the kernel.
        actual: usize,
    },
    /// A received SCTP message exceeded the configured receive cap.
    #[error("SCTP message exceeded max_message_bytes ({max_message_bytes})")]
    MessageTooLarge {
        /// Configured receive cap.
        max_message_bytes: usize,
    },
    /// The bounded sender-drain wait expired without dry or shutdown evidence.
    #[error("SCTP sender-drain deadline expired")]
    SenderDrainTimeout,
    /// The peer began SCTP shutdown while a sender drain was in progress.
    #[error("SCTP peer shutdown interrupted sender drain")]
    PeerShutdownDuringDrain,
    /// The peer did not negotiate required SCTP-AUTH support.
    #[error("SCTP peer does not support required authentication")]
    PeerAuthenticationUnavailable,
    /// The peer did not require authentication for a configured chunk type.
    #[error("SCTP peer did not require authentication for chunk type {chunk_type}")]
    PeerAuthenticationChunkUnavailable {
        /// Required SCTP chunk type absent from the peer's AUTH parameter.
        chunk_type: u8,
    },
    /// The bounded wait for kernel confirmation that an old key is free expired.
    #[error("SCTP-AUTH key-retirement deadline expired")]
    AuthKeyRetirementTimeout,
    /// Authentication lifecycle evidence overflowed its bounded internal queue.
    #[error("SCTP-AUTH lifecycle event queue overflowed")]
    AuthEventQueueOverflow,
}

/// SCTP metric snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SctpMetricsSnapshot {
    /// Transmitted messages.
    pub tx_messages: u64,
    /// Transmitted payload bytes.
    pub tx_bytes: u64,
    /// Received messages.
    pub rx_messages: u64,
    /// Received payload bytes.
    pub rx_bytes: u64,
    /// Accepted associations.
    pub accepted_associations: u64,
    /// I/O errors observed.
    pub io_errors: u64,
    /// Legacy inbound Diameter PPID 0 messages accepted by this association.
    ///
    /// This remains zero for generic SCTP endpoints and associations.
    pub accepted_legacy_diameter_zero_ppid_messages: u64,
}

/// Low-cardinality SCTP metrics handle.
#[derive(Debug, Clone, Default)]
pub struct SctpMetrics {
    inner: Arc<SctpMetricsInner>,
}

#[derive(Debug, Default)]
struct SctpMetricsInner {
    tx_messages: AtomicU64,
    tx_bytes: AtomicU64,
    rx_messages: AtomicU64,
    rx_bytes: AtomicU64,
    accepted_associations: AtomicU64,
    io_errors: AtomicU64,
}

impl SctpMetrics {
    /// Return a point-in-time snapshot.
    pub fn snapshot(&self) -> SctpMetricsSnapshot {
        SctpMetricsSnapshot {
            tx_messages: self.inner.tx_messages.load(Ordering::Relaxed),
            tx_bytes: self.inner.tx_bytes.load(Ordering::Relaxed),
            rx_messages: self.inner.rx_messages.load(Ordering::Relaxed),
            rx_bytes: self.inner.rx_bytes.load(Ordering::Relaxed),
            accepted_associations: self.inner.accepted_associations.load(Ordering::Relaxed),
            io_errors: self.inner.io_errors.load(Ordering::Relaxed),
            accepted_legacy_diameter_zero_ppid_messages: 0,
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn record_tx(&self, bytes: usize) {
        self.inner.tx_messages.fetch_add(1, Ordering::Relaxed);
        self.inner
            .tx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    #[cfg(any(target_os = "linux", test))]
    fn record_rx(&self, bytes: usize) {
        self.inner.rx_messages.fetch_add(1, Ordering::Relaxed);
        self.inner
            .rx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    #[cfg(any(target_os = "linux", test))]
    fn record_accept(&self) {
        self.inner
            .accepted_associations
            .fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(any(target_os = "linux", test))]
    fn record_io_error(&self) {
        self.inner.io_errors.fetch_add(1, Ordering::Relaxed);
    }
}

/// Health summary for an SCTP endpoint or association.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SctpHealth {
    /// Platform SCTP support is available.
    pub platform_supported: bool,
    /// Socket is open from the wrapper perspective.
    pub socket_open: bool,
    /// Configured socket mode.
    pub mode: SctpMode,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
struct SctpPathTracker {
    paths: RwLock<Vec<SctpPathHealth>>,
}

#[cfg(any(target_os = "linux", test))]
impl SctpPathTracker {
    fn new(peer_addrs: &[SocketAddr]) -> Self {
        let mut paths = Vec::with_capacity(peer_addrs.len().min(MAX_STATIC_MULTIHOMING_ADDRESSES));
        for peer_addr in peer_addrs
            .iter()
            .copied()
            .take(MAX_STATIC_MULTIHOMING_ADDRESSES)
        {
            if paths
                .iter()
                .any(|path: &SctpPathHealth| same_sctp_path(path.peer_addr, peer_addr))
            {
                continue;
            }
            paths.push(SctpPathHealth {
                peer_addr,
                status: SctpPathStatus::Unknown,
                primary: paths.is_empty(),
            });
        }
        Self {
            paths: RwLock::new(paths),
        }
    }

    fn snapshot(&self) -> Vec<SctpPathHealth> {
        match self.paths.read() {
            Ok(paths) => paths.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn record(&self, event: SctpEvent) {
        let SctpEvent::PeerAddrChange {
            peer_addr, state, ..
        } = event
        else {
            return;
        };
        self.record_path_change(peer_addr, state);
    }

    fn initialize_primary_reachable(&self, peer_addr: SocketAddr) {
        self.mark_primary_with_status(peer_addr, Some(SctpPathStatus::Reachable));
    }

    fn mark_primary(&self, peer_addr: SocketAddr) {
        self.mark_primary_with_status(peer_addr, None);
    }

    fn mark_primary_with_status(&self, peer_addr: SocketAddr, status: Option<SctpPathStatus>) {
        let mut paths = match self.paths.write() {
            Ok(paths) => paths,
            Err(poisoned) => poisoned.into_inner(),
        };
        let primary_index = if let Some(primary_index) = paths
            .iter()
            .position(|path| same_sctp_path(path.peer_addr, peer_addr))
        {
            primary_index
        } else if paths.len() < MAX_STATIC_MULTIHOMING_ADDRESSES {
            let primary_index = paths.len();
            paths.push(SctpPathHealth {
                peer_addr,
                status: SctpPathStatus::Unknown,
                primary: false,
            });
            primary_index
        } else if let Some(primary_index) = paths
            .iter()
            .position(|path| path.status == SctpPathStatus::Removed)
        {
            paths[primary_index] = SctpPathHealth {
                peer_addr,
                status: SctpPathStatus::Unknown,
                primary: false,
            };
            primary_index
        } else {
            let Some(primary_index) = paths.iter().rposition(|path| !path.primary) else {
                return;
            };
            paths[primary_index] = SctpPathHealth {
                peer_addr,
                status: SctpPathStatus::Unknown,
                primary: false,
            };
            primary_index
        };
        for path in paths.iter_mut() {
            path.primary = false;
        }
        paths[primary_index].primary = true;
        if let Some(status) = status {
            paths[primary_index].status = status;
        }
    }

    fn record_path_change(&self, peer_addr: SocketAddr, state: SctpPeerAddrState) {
        let mut paths = match self.paths.write() {
            Ok(paths) => paths,
            Err(poisoned) => poisoned.into_inner(),
        };
        let path_index = if let Some(path_index) = paths
            .iter()
            .position(|path| same_sctp_path(path.peer_addr, peer_addr))
        {
            path_index
        } else if paths.len() < MAX_STATIC_MULTIHOMING_ADDRESSES {
            let path_index = paths.len();
            paths.push(SctpPathHealth {
                peer_addr,
                status: SctpPathStatus::Unknown,
                primary: false,
            });
            path_index
        } else if let Some(path_index) = paths
            .iter()
            .position(|path| path.status == SctpPathStatus::Removed)
        {
            paths[path_index] = SctpPathHealth {
                peer_addr,
                status: SctpPathStatus::Unknown,
                primary: false,
            };
            path_index
        } else if state == SctpPeerAddrState::MadePrimary {
            let Some(path_index) = paths.iter().rposition(|path| !path.primary) else {
                return;
            };
            paths[path_index] = SctpPathHealth {
                peer_addr,
                status: SctpPathStatus::Unknown,
                primary: false,
            };
            path_index
        } else {
            return;
        };
        if state == SctpPeerAddrState::MadePrimary {
            for path in paths.iter_mut() {
                path.primary = false;
            }
        }
        let path = &mut paths[path_index];
        match state {
            SctpPeerAddrState::Available | SctpPeerAddrState::Confirmed => {
                path.status = SctpPathStatus::Reachable;
            }
            SctpPeerAddrState::Unreachable => {
                path.status = SctpPathStatus::Unreachable;
            }
            SctpPeerAddrState::Removed => {
                path.status = SctpPathStatus::Removed;
                path.primary = false;
            }
            SctpPeerAddrState::PotentiallyFailed => {
                path.status = SctpPathStatus::PotentiallyFailed;
            }
            SctpPeerAddrState::Added | SctpPeerAddrState::Unknown(_) => {
                path.status = SctpPathStatus::Unknown;
            }
            SctpPeerAddrState::MadePrimary => {}
        }
        if state == SctpPeerAddrState::MadePrimary {
            path.primary = true;
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn same_sctp_path(left: SocketAddr, right: SocketAddr) -> bool {
    match (left, right) {
        (SocketAddr::V4(left), SocketAddr::V4(right)) => left == right,
        (SocketAddr::V6(left), SocketAddr::V6(right)) => {
            left.ip() == right.ip()
                && left.port() == right.port()
                && left.scope_id() == right.scope_id()
        }
        (SocketAddr::V4(v4), SocketAddr::V6(v6)) | (SocketAddr::V6(v6), SocketAddr::V4(v4)) => {
            v6.scope_id() == 0
                && v6.ip().to_ipv4_mapped() == Some(*v4.ip())
                && v6.port() == v4.port()
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn lock_path_control(gate: &Mutex<()>) -> std::sync::MutexGuard<'_, ()> {
    match gate.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(any(target_os = "linux", test))]
fn set_primary_path_serialized<CurrentPeers, SelectPrimary>(
    gate: &Mutex<()>,
    tracker: &SctpPathTracker,
    requested_peer: SocketAddr,
    current_peers: CurrentPeers,
    select_primary: SelectPrimary,
) -> Result<(), SctpError>
where
    CurrentPeers: FnOnce() -> Result<Vec<SocketAddr>, SctpError>,
    SelectPrimary: FnOnce(SocketAddr) -> Result<(), SctpError>,
{
    let _control_guard = lock_path_control(gate);
    let canonical_peer = current_peers()?
        .into_iter()
        .find(|candidate| same_sctp_path(*candidate, requested_peer))
        .ok_or(SctpError::InvalidConfig {
            field: "peer_addr",
            reason: "must be a current peer address",
        })?;
    select_primary(canonical_peer)?;
    tracker.mark_primary(canonical_peer);
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn record_path_event_serialized<CurrentPrimary>(
    gate: &Mutex<()>,
    tracker: &SctpPathTracker,
    event: SctpEvent,
    current_primary: CurrentPrimary,
) where
    CurrentPrimary: FnOnce() -> Option<SocketAddr>,
{
    let _control_guard = lock_path_control(gate);
    if matches!(
        event,
        SctpEvent::PeerAddrChange {
            state: SctpPeerAddrState::MadePrimary,
            ..
        }
    ) {
        // A notification may have been dequeued before a concurrent explicit
        // selection acquired the gate. Reconcile with the kernel rather than
        // allowing that stale event to roll the tracker back.
        if let Some(primary_peer) = current_primary() {
            tracker.mark_primary(primary_peer);
        }
    } else {
        tracker.record(event);
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
struct SctpSenderDrainTracker {
    state: tokio::sync::watch::Sender<SctpSenderDrainState>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SctpSenderDrainState {
    Idle,
    Waiting,
    SenderDry,
    PeerShutdown,
    Closed,
}

#[cfg(any(target_os = "linux", test))]
impl Default for SctpSenderDrainTracker {
    fn default() -> Self {
        let (state, _receiver) = tokio::sync::watch::channel(SctpSenderDrainState::Idle);
        Self { state }
    }
}

#[cfg(any(target_os = "linux", test))]
impl SctpSenderDrainTracker {
    fn prepare_wait(
        &self,
    ) -> Result<tokio::sync::watch::Receiver<SctpSenderDrainState>, SctpError> {
        let mut terminal = None;
        self.state.send_if_modified(|state| match state {
            SctpSenderDrainState::PeerShutdown => {
                terminal = Some(SctpError::PeerShutdownDuringDrain);
                false
            }
            SctpSenderDrainState::Closed => {
                terminal = Some(SctpError::Closed);
                false
            }
            SctpSenderDrainState::Idle
            | SctpSenderDrainState::Waiting
            | SctpSenderDrainState::SenderDry => {
                *state = SctpSenderDrainState::Waiting;
                true
            }
        });
        match terminal {
            Some(error) => Err(error),
            None => Ok(self.state.subscribe()),
        }
    }

    fn record_event(&self, event: SctpEvent) {
        match event {
            SctpEvent::SenderDry { .. } => {
                self.state.send_if_modified(|state| {
                    if *state == SctpSenderDrainState::Waiting {
                        *state = SctpSenderDrainState::SenderDry;
                        true
                    } else {
                        false
                    }
                });
            }
            SctpEvent::Shutdown { .. } => {
                self.state.send_replace(SctpSenderDrainState::PeerShutdown);
            }
            SctpEvent::AssociationChange { .. }
            | SctpEvent::PeerAddrChange { .. }
            | SctpEvent::Authentication { .. }
            | SctpEvent::StreamReset { .. }
            | SctpEvent::AssociationReset { .. }
            | SctpEvent::StreamChange { .. }
            | SctpEvent::PartialDeliveryAborted { .. }
            | SctpEvent::Unknown { .. } => {}
        }
    }

    fn mark_closed(&self) {
        self.state.send_if_modified(|state| {
            if *state == SctpSenderDrainState::PeerShutdown {
                false
            } else {
                *state = SctpSenderDrainState::Closed;
                true
            }
        });
    }

    fn reset_idle(&self) {
        self.state.send_if_modified(|state| {
            if matches!(
                state,
                SctpSenderDrainState::Waiting | SctpSenderDrainState::SenderDry
            ) {
                *state = SctpSenderDrainState::Idle;
                true
            } else {
                false
            }
        });
    }

    #[cfg(test)]
    async fn wait_for_dry_or_shutdown(
        state: tokio::sync::watch::Receiver<SctpSenderDrainState>,
        timeout: Duration,
    ) -> Result<SctpSenderDrainOutcome, SctpError> {
        let deadline = checked_operation_deadline(timeout, "sender_drain_timeout")?;
        Self::wait_for_dry_or_shutdown_until(state, deadline).await
    }

    async fn wait_for_dry_or_shutdown_until(
        mut state: tokio::sync::watch::Receiver<SctpSenderDrainState>,
        deadline: tokio::time::Instant,
    ) -> Result<SctpSenderDrainOutcome, SctpError> {
        loop {
            match *state.borrow_and_update() {
                SctpSenderDrainState::SenderDry => return Ok(SctpSenderDrainOutcome::SenderDry),
                SctpSenderDrainState::PeerShutdown => {
                    return Err(SctpError::PeerShutdownDuringDrain)
                }
                SctpSenderDrainState::Closed => return Err(SctpError::Closed),
                SctpSenderDrainState::Idle | SctpSenderDrainState::Waiting => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SctpError::SenderDrainTimeout);
            }
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(SctpError::SenderDrainTimeout);
                }
                changed = state.changed() => {
                    if changed.is_err() {
                        return Err(SctpError::Closed);
                    }
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn checked_operation_deadline(
    timeout: Duration,
    field: &'static str,
) -> Result<tokio::time::Instant, SctpError> {
    if timeout.is_zero() {
        return Err(SctpError::InvalidConfig {
            field,
            reason: "must be greater than zero",
        });
    }
    tokio::time::Instant::now()
        .checked_add(timeout)
        .ok_or(SctpError::InvalidConfig {
            field,
            reason: "deadline is outside the runtime clock range",
        })
}

/// Capabilities available from this build of the SCTP transport.
///
/// A Linux kernel or container policy can still reject multihoming for a
/// particular socket. That case is returned as
/// [`SctpError::CapabilityUnavailable`] so consumers can explicitly retry a
/// single-address configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SctpCapabilities {
    /// This build has a supported SCTP platform implementation.
    pub platform_supported: bool,
    /// This build exposes bounded static bindx/connectx support.
    pub static_multihoming: bool,
}

impl SctpCapabilities {
    /// Return whether this build exposes Linux SCTP-AUTH controls.
    #[must_use]
    pub const fn authentication_api(self) -> bool {
        cfg!(target_os = "linux")
    }

    /// Return whether this build exposes typed bounded sender-drain controls.
    #[must_use]
    pub const fn sender_dry_api(self) -> bool {
        cfg!(target_os = "linux")
    }
}

/// Return SCTP capabilities for the current build target.
#[must_use]
pub const fn capabilities() -> SctpCapabilities {
    SctpCapabilities {
        platform_supported: cfg!(target_os = "linux"),
        static_multihoming: cfg!(target_os = "linux"),
    }
}

/// Bound SCTP endpoint.
#[derive(Debug)]
pub struct SctpEndpoint {
    imp: platform::Endpoint,
}

/// Connected one-to-one SCTP association.
#[derive(Debug)]
pub struct SctpAssociation {
    imp: Arc<platform::Association>,
}

/// Exclusive sending and SCTP-AUTH control half of a split association.
///
/// This type is intentionally not `Clone`: a protected transport engine can
/// give one task authority over message ordering and key transitions while a
/// receive task continuously drains notifications.
#[derive(Debug)]
pub struct SctpAssociationSendHalf {
    imp: Arc<platform::Association>,
}

/// Exclusive receive half of a split association.
///
/// Polling this half drives sender-dry and peer-shutdown evidence observed by
/// [`SctpAssociationSendHalf::wait_for_sender_dry_or_shutdown`].
#[derive(Debug)]
pub struct SctpAssociationReceiveHalf {
    imp: Arc<platform::Association>,
}

/// Synchronous terminal-close authority for one SCTP association.
///
/// Clones carry no send or receive authority. `abort` is idempotent and is
/// intended for cancellation guards and protocol fail-closed paths.
#[derive(Clone)]
pub struct SctpAssociationAbortHandle {
    imp: Arc<platform::Association>,
}

impl SctpAssociationAbortHandle {
    /// Close both local directions immediately and initiate SCTP shutdown.
    /// This legacy terminal-close operation does not promise a wire ABORT.
    pub fn abort(&self) {
        self.imp.abort();
    }

    /// Abort the association on the wire and synchronously close its socket.
    ///
    /// Pending I/O is interrupted even while other handles remain alive. Queued
    /// DATA is discarded. Linux uses RFC 6458 section 8.1.4 abortive close with
    /// its User-Initiated Abort cause; custom cause bytes are not supported.
    /// Repeated calls succeed. A socket-option error still closes the socket
    /// but cannot guarantee ABORT emission. Non-Linux targets are unsupported.
    pub fn abort_on_wire(&self) -> Result<(), SctpError> {
        self.imp.abort_on_wire()
    }
}

impl fmt::Debug for SctpAssociationAbortHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SctpAssociationAbortHandle([redacted])")
    }
}

impl SctpEndpoint {
    /// Bind an SCTP endpoint.
    pub fn bind(config: SctpEndpointConfig) -> Result<Self, SctpError> {
        config.validate()?;
        platform::bind_endpoint(config, None).map(|imp| Self { imp })
    }

    /// Bind an endpoint that requires SCTP-AUTH on selected chunk types.
    ///
    /// The requirement is installed before listen and therefore applies to
    /// future accepted associations. This configures SCTP authentication only;
    /// it does not establish DTLS or authenticate an application identity.
    pub fn bind_with_authentication(
        config: SctpEndpointConfig,
        authentication: SctpAuthenticationConfig,
    ) -> Result<Self, SctpError> {
        config.validate()?;
        if config.mode != SctpMode::OneToOne {
            return Err(SctpError::InvalidConfig {
                field: "mode",
                reason: "SCTP-AUTH key rotation requires one-to-one associations",
            });
        }
        platform::bind_endpoint(config, Some(authentication)).map(|imp| Self { imp })
    }

    /// Accept a one-to-one SCTP association.
    pub async fn accept(&self) -> Result<SctpAssociation, SctpError> {
        self.imp
            .accept()
            .await
            .map(|imp| SctpAssociation { imp: Arc::new(imp) })
    }

    /// Send one message on a one-to-many endpoint.
    pub async fn send(&self, message: OutboundMessage) -> Result<usize, SctpError> {
        self.imp.send(message).await
    }

    /// Receive one message on a one-to-many endpoint.
    ///
    /// Concurrent active calls share one socket-owned receive gate and are
    /// serialized in kernel receive order. Returned payloads own exactly the
    /// received bytes; the reusable scratch prefix is cleared before this
    /// method returns. Cancelling a receive preserves its partial record and
    /// cumulative byte bound for the next caller. See the crate README for
    /// lifecycle notifications that invalidate a partial record.
    pub async fn recv(&self) -> Result<InboundMessage, SctpError> {
        self.imp.recv().await
    }

    /// Return endpoint health.
    pub fn health(&self) -> SctpHealth {
        self.imp.health()
    }

    /// Return endpoint metrics.
    pub fn metrics(&self) -> SctpMetricsSnapshot {
        self.imp.metrics()
    }

    /// Return the addresses the kernel bound to this endpoint.
    pub fn local_addresses(&self) -> Result<Vec<SocketAddr>, SctpError> {
        self.imp.local_addresses()
    }
}

impl SctpAssociation {
    // The N2 owner subscribes before publication. This does not enable peer
    // reconfiguration requests or change the generic event subscription.
    pub(crate) fn enable_lifecycle_notifications(&self) -> Result<(), SctpError> {
        self.imp.enable_lifecycle_notifications()
    }

    /// Connect one SCTP association.
    pub async fn connect(config: SctpConnectConfig) -> Result<Self, SctpError> {
        let (_progress, connect) = Self::connect_with_progress(config);
        connect.await
    }

    /// Start an SCTP connect attempt with a redaction-safe progress handle.
    ///
    /// The returned future performs the same connect operation as
    /// [`Self::connect`]. Its paired handle can be retained by an outer timeout
    /// or cancellation guard to report only the furthest connector stage that
    /// was actually reached. It contains no peer addresses, errno, packet
    /// values, topology, or subscriber data, and it does not invoke callbacks.
    ///
    /// The progress stage is monotonic. For a multi-address remote set,
    /// `RemoteSetSubmitted`, `ConnectImmediateSuccess`, and
    /// `ConnectInProgress` describe the single `connectx` submission only;
    /// Linux does not expose individual configured-path attempts.
    pub fn connect_with_progress(
        config: SctpConnectConfig,
    ) -> (
        SctpConnectProgressHandle,
        impl std::future::Future<Output = Result<Self, SctpError>>,
    ) {
        Self::connect_attempt(config, None)
    }

    /// Connect an association that requires SCTP-AUTH on selected chunks.
    ///
    /// The requirement is installed before association setup. The initial
    /// SCTP-AUTH key remains identifier 0's null key; callers install and
    /// activate exported key material only at their protocol-defined epoch.
    /// This method does not run or attest DTLS.
    pub async fn connect_with_authentication(
        config: SctpConnectConfig,
        authentication: SctpAuthenticationConfig,
    ) -> Result<Self, SctpError> {
        let (_progress, connect) =
            Self::connect_with_authentication_and_progress(config, authentication);
        connect.await
    }

    /// Start an authenticated SCTP connect attempt with a progress handle.
    ///
    /// This is the authenticated counterpart to [`Self::connect_with_progress`]
    /// and has the same cancellation and socket-close behavior as
    /// [`Self::connect_with_authentication`].
    pub fn connect_with_authentication_and_progress(
        config: SctpConnectConfig,
        authentication: SctpAuthenticationConfig,
    ) -> (
        SctpConnectProgressHandle,
        impl std::future::Future<Output = Result<Self, SctpError>>,
    ) {
        Self::connect_attempt(config, Some(authentication))
    }

    fn connect_attempt(
        config: SctpConnectConfig,
        authentication: Option<SctpAuthenticationConfig>,
    ) -> (
        SctpConnectProgressHandle,
        impl std::future::Future<Output = Result<Self, SctpError>>,
    ) {
        let progress = SctpConnectProgressHandle::new();
        let connect = Self::connect_attempt_with_handle(config, authentication, progress.clone());
        (progress, connect)
    }

    async fn connect_attempt_with_handle(
        config: SctpConnectConfig,
        authentication: Option<SctpAuthenticationConfig>,
        progress: SctpConnectProgressHandle,
    ) -> Result<Self, SctpError> {
        config.validate()?;
        platform::connect_association(config, authentication, progress)
            .await
            .map(|imp| Self { imp: Arc::new(imp) })
    }

    /// Send one message.
    pub async fn send(&self, message: OutboundMessage) -> Result<usize, SctpError> {
        self.imp.send(message).await
    }

    /// Receive one message.
    ///
    /// Concurrent active calls are serialized so path events are processed in
    /// kernel receive order before this returns. A made-primary event is
    /// reconciled best-effort with the kernel's current primary; if that
    /// health-only query fails, the event is returned while the last known
    /// designation is preserved. Returned payloads own exactly the received
    /// bytes and do not borrow the socket scratch. Cancelling a receive keeps
    /// its partial record and cumulative byte bound for the next caller.
    /// Association lifecycle notifications invalidate their partial record;
    /// ambiguous notifications during partial delivery fail closed.
    pub async fn recv(&self) -> Result<InboundMessage, SctpError> {
        self.imp.recv().await
    }

    /// Consume this association into exclusive full-duplex ownership halves.
    ///
    /// The receive half must be polled while the send half waits for sender-dry
    /// evidence because SCTP notifications share the ordinary receive queue.
    #[must_use]
    pub fn into_split(self) -> (SctpAssociationSendHalf, SctpAssociationReceiveHalf) {
        let receive = Arc::clone(&self.imp);
        (
            SctpAssociationSendHalf { imp: self.imp },
            SctpAssociationReceiveHalf { imp: receive },
        )
    }

    /// Return terminal-close authority without granting I/O access.
    pub fn abort_handle(&self) -> SctpAssociationAbortHandle {
        SctpAssociationAbortHandle {
            imp: Arc::clone(&self.imp),
        }
    }

    /// Return whether this association was created with mandatory
    /// authenticated DATA chunks.
    #[must_use]
    pub fn authenticates_data_chunks(&self) -> bool {
        self.imp.authenticates_data_chunks()
    }

    /// Read the kernel's local authenticated-chunk requirements for this association.
    pub fn local_authenticated_chunks(&self) -> Result<Vec<u8>, SctpError> {
        self.imp.local_authenticated_chunks()
    }

    /// Maximum reassembled user-message bytes accepted by this association.
    #[must_use]
    pub fn max_message_bytes(&self) -> usize {
        self.imp.max_message_bytes()
    }

    /// Return whether this association is still at RFC 6083's initial
    /// SCTP-AUTH boundary with stream reconfiguration disabled.
    ///
    /// A true result proves that authenticated DATA was configured, RFC 6525
    /// stream reconfiguration was never enabled on this endpoint/association,
    /// the association remains open, no user DATA has been sent or received
    /// through this handle, and key identifier 0 is the only installed and
    /// active key. A DTLS-over-SCTP adapter should check this immediately
    /// before consuming the association so an earlier caller cannot silently
    /// bypass the exporter-driven key transition or permit mid-association
    /// stream resets.
    #[must_use]
    pub fn is_pristine_rfc6083_auth_state(&self) -> bool {
        self.imp.is_pristine_rfc6083_auth_state()
    }

    /// Return whether RFC 6525 stream reconfiguration was enabled on this association.
    #[must_use]
    pub fn has_stream_reconfiguration_enabled(&self) -> bool {
        self.imp.has_stream_reconfiguration_enabled()
    }

    /// Read back the kernel's `SCTP_ENABLE_STREAM_RESET` flags (RFC 6525 section 6.3.1).
    pub fn stream_reconfiguration(&self) -> Result<SctpStreamReconfigPolicy, SctpError> {
        self.imp.stream_reconfiguration()
    }

    /// Update `SCTP_ENABLE_STREAM_RESET` (RFC 6525 section 6.3.1) on a non-DTLS association.
    ///
    /// When any capability is enabled, this also subscribes to the RFC 6525
    /// reconfiguration notifications (`SCTP_STREAM_RESET_EVENT`,
    /// `SCTP_ASSOC_RESET_EVENT`, and `SCTP_STREAM_CHANGE_EVENT`) so completed
    /// or denied peer `RE-CONFIG` outcomes are surfaced through [`Self::recv`].
    pub fn set_stream_reconfiguration(
        &self,
        policy: SctpStreamReconfigPolicy,
    ) -> Result<(), SctpError> {
        self.imp.set_stream_reconfiguration(policy)
    }

    /// Request incoming and/or outgoing stream SSN reset via `SCTP_RESET_STREAMS`
    /// (RFC 6525 section 6.3.2).
    ///
    /// An empty `streams` slice resets all streams in the selected direction(s).
    /// Lists exceeding [`MAX_RESET_STREAM_IDS`] fail with [`SctpError::InvalidConfig`].
    pub fn reset_streams(
        &self,
        direction: SctpStreamResetDirection,
        streams: &[u16],
    ) -> Result<(), SctpError> {
        validate_reset_streams_request(streams)?;
        self.imp.reset_streams(direction, streams)
    }

    /// Request an association SSN/TSN reset via `SCTP_RESET_ASSOC` (RFC 6525 section 6.3.3).
    pub fn reset_association_streams(&self) -> Result<(), SctpError> {
        self.imp.reset_association_streams()
    }

    /// Request additional incoming and/or outgoing streams via `SCTP_ADD_STREAMS`
    /// (RFC 6525 section 6.3.4).
    ///
    /// Both counts being zero fails with [`SctpError::InvalidConfig`].
    pub fn add_streams(
        &self,
        inbound_streams: u16,
        outbound_streams: u16,
    ) -> Result<(), SctpError> {
        validate_add_streams_request(inbound_streams, outbound_streams)?;
        self.imp.add_streams(inbound_streams, outbound_streams)
    }

    /// Install one association-scoped SCTP-AUTH key.
    ///
    /// `key` is consumed and zeroized after the kernel call on both success and
    /// failure. Installation does not make the key active.
    pub async fn install_auth_key(&self, key: SctpAuthKey) -> Result<(), SctpError> {
        self.imp.install_auth_key(key).await
    }

    /// Select an installed SCTP-AUTH key for subsequently submitted messages.
    pub async fn activate_auth_key(&self, key_id: SctpAuthKeyId) -> Result<(), SctpError> {
        self.imp.activate_auth_key(key_id).await
    }

    /// Deactivate and then delete an old SCTP-AUTH key.
    ///
    /// The caller must first satisfy its protocol's peer-confirmation rule.
    /// This method serializes against sends, proves sender-dry, deactivates the
    /// inactive key, waits for its matching `SCTP_AUTH_FREE_KEY`, and only then
    /// deletes it. The receive side must continuously drain notifications.
    /// `timeout` bounds lock acquisition, drain, and kernel confirmation as one
    /// operation. If deletion fails after confirmed deactivation, retry with
    /// [`Self::delete_deactivated_auth_key`].
    pub async fn retire_auth_key(
        &self,
        key_id: SctpAuthKeyId,
        timeout: Duration,
    ) -> Result<(), SctpError> {
        self.imp.retire_auth_key(key_id, timeout).await
    }

    /// Drain and retire SCTP-AUTH's initial empty key after the first switch.
    ///
    /// Key identifier 0 cannot be installed or activated through the ordinary
    /// key APIs. This narrow operation exists so an RFC 6083 consumer can
    /// remove the protocol-defined initial null key after activating key 1.
    pub async fn retire_initial_auth_key(&self, timeout: Duration) -> Result<(), SctpError> {
        self.imp.retire_initial_auth_key(timeout).await
    }

    /// Retry deletion of a key already successfully deactivated.
    pub async fn delete_deactivated_auth_key(
        &self,
        key_id: SctpAuthKeyId,
    ) -> Result<(), SctpError> {
        self.imp.delete_deactivated_auth_key(key_id).await
    }

    /// Retry deletion of the confirmed-deactivated initial empty key.
    pub async fn delete_deactivated_initial_auth_key(&self) -> Result<(), SctpError> {
        self.imp.delete_deactivated_initial_auth_key().await
    }

    /// Wait up to `timeout` for sender-dry or peer-shutdown evidence.
    ///
    /// This operation is available only on an association created with an
    /// authentication config, where sender-dry was not permanently subscribed.
    /// A receive operation on this association (or its split receive half)
    /// must continuously drain notifications. Every successful nonempty send
    /// invalidates older sender-dry evidence before this method can succeed.
    /// The returned proof describes that instant and is invalidated by a later
    /// send. Consumers that must sequence a protocol transition immediately
    /// after the proof should use the mutable split send half as their sole
    /// writer. Timeout or cancellation, including while waiting for writer
    /// admission, makes the association terminal.
    pub async fn wait_for_sender_dry_or_shutdown(
        &self,
        timeout: Duration,
    ) -> Result<SctpSenderDrainOutcome, SctpError> {
        self.imp.wait_for_sender_dry_or_shutdown(timeout).await
    }

    /// Return association health.
    pub fn health(&self) -> SctpHealth {
        self.imp.health()
    }

    /// Return bounded peer-path health for this association.
    ///
    /// Non-primary paths begin as [`SctpPathStatus::Unknown`]; the connected
    /// or accepted primary begins reachable when the kernel reports it.
    /// Peer-address-change notifications update the snapshot before
    /// [`Self::recv`] returns them, except that a made-primary reconciliation
    /// query failure preserves the last known designation while still
    /// returning the event. IPv6 flow information is deliberately not part of
    /// path identity, following RFC 3493 guidance for system-produced socket
    /// addresses.
    #[must_use]
    pub fn peer_path_health(&self) -> Vec<SctpPathHealth> {
        self.imp.peer_path_health()
    }

    /// Select the peer address used as this association's primary path.
    ///
    /// The supplied address must match a current peer path. A successful
    /// selection updates [`Self::peer_path_health`] immediately; SCTP can
    /// still fail over when the selected path is unavailable. Concurrent
    /// selections and received path notifications are serialized with the
    /// kernel mutation and health update.
    ///
    /// # Errors
    ///
    /// Returns [`SctpError::InvalidConfig`] when `peer_addr` is not a current
    /// path, [`SctpError::CapabilityUnavailable`] when the kernel lacks the
    /// option, or [`SctpError::Io`] for another socket failure.
    pub fn set_primary_peer_path(&self, peer_addr: SocketAddr) -> Result<(), SctpError> {
        self.imp.set_primary_peer_path(peer_addr)
    }

    /// Return association metrics.
    pub fn metrics(&self) -> SctpMetricsSnapshot {
        self.imp.metrics()
    }

    /// Return the local addresses active on this association.
    pub fn local_addresses(&self) -> Result<Vec<SocketAddr>, SctpError> {
        self.imp.local_addresses()
    }

    /// Return the peer addresses active on this association.
    pub fn peer_addresses(&self) -> Result<Vec<SocketAddr>, SctpError> {
        self.imp.peer_addresses()
    }
}

impl SctpAssociationSendHalf {
    /// Return terminal-close authority without granting additional send
    /// access.
    pub fn abort_handle(&self) -> SctpAssociationAbortHandle {
        SctpAssociationAbortHandle {
            imp: Arc::clone(&self.imp),
        }
    }

    /// Send one message.
    pub async fn send(&mut self, message: OutboundMessage) -> Result<usize, SctpError> {
        self.imp.send(message).await
    }

    /// Install one association-scoped SCTP-AUTH key and consume its material.
    pub async fn install_auth_key(&mut self, key: SctpAuthKey) -> Result<(), SctpError> {
        self.imp.install_auth_key(key).await
    }

    /// Select an installed SCTP-AUTH key for subsequent sends.
    pub async fn activate_auth_key(&mut self, key_id: SctpAuthKeyId) -> Result<(), SctpError> {
        self.imp.activate_auth_key(key_id).await
    }

    /// Drain sends, then deactivate and delete an old SCTP-AUTH key.
    ///
    /// The paired receive half must continuously drain notifications. The
    /// timeout bounds the complete serialized drain and retirement operation.
    pub async fn retire_auth_key(
        &mut self,
        key_id: SctpAuthKeyId,
        timeout: Duration,
    ) -> Result<(), SctpError> {
        self.imp.retire_auth_key(key_id, timeout).await
    }

    /// Drain and retire SCTP-AUTH's initial empty key after the first switch.
    pub async fn retire_initial_auth_key(&mut self, timeout: Duration) -> Result<(), SctpError> {
        self.imp.retire_initial_auth_key(timeout).await
    }

    /// Retry deletion of a key that is already deactivated.
    pub async fn delete_deactivated_auth_key(
        &mut self,
        key_id: SctpAuthKeyId,
    ) -> Result<(), SctpError> {
        self.imp.delete_deactivated_auth_key(key_id).await
    }

    /// Retry deletion of the confirmed-deactivated initial empty key.
    pub async fn delete_deactivated_initial_auth_key(&mut self) -> Result<(), SctpError> {
        self.imp.delete_deactivated_initial_auth_key().await
    }

    /// Wait up to `timeout` for sender-dry or peer-shutdown evidence.
    ///
    /// The paired receive half must be actively draining SCTP notifications.
    /// The proof remains valid only until this sole mutable writer next sends.
    /// Timeout or cancellation makes the association terminal.
    pub async fn wait_for_sender_dry_or_shutdown(
        &mut self,
        timeout: Duration,
    ) -> Result<SctpSenderDrainOutcome, SctpError> {
        self.imp.wait_for_sender_dry_or_shutdown(timeout).await
    }

    /// Return association health.
    pub fn health(&self) -> SctpHealth {
        self.imp.health()
    }
}

impl SctpAssociationReceiveHalf {
    /// Receive one message or notification and update association evidence.
    pub async fn recv(&mut self) -> Result<InboundMessage, SctpError> {
        self.imp.recv().await
    }

    /// Read a currently buffered message or notification.
    ///
    /// `None` means a nonblocking kernel receive reached `WouldBlock` with no
    /// partially assembled user message. An already-started partial message
    /// is completed before returning, so callers must apply their operation
    /// deadline. Cancelling preserves that partial record just as [`Self::recv`]
    /// does. This supports RFC 6083 receive drains before an epoch transition;
    /// it does not assert that no later network message can arrive.
    pub async fn recv_buffered(&mut self) -> Result<Option<InboundMessage>, SctpError> {
        self.imp.recv_buffered().await
    }

    /// Return association health.
    pub fn health(&self) -> SctpHealth {
        self.imp.health()
    }

    /// Return bounded peer-path health for this association.
    #[must_use]
    pub fn peer_path_health(&self) -> Vec<SctpPathHealth> {
        self.imp.peer_path_health()
    }
}

fn validate_common(
    addresses: &[SocketAddr],
    init: InitConfig,
    max_message_bytes: usize,
    rto: RtoConfig,
    heartbeat: HeartbeatConfig,
    address_field: &'static str,
) -> Result<(), SctpError> {
    validate_address_set(addresses, address_field)?;
    if init.outbound_streams == 0 {
        return Err(SctpError::InvalidConfig {
            field: "init.outbound_streams",
            reason: "must be greater than zero",
        });
    }
    if init.inbound_streams == 0 {
        return Err(SctpError::InvalidConfig {
            field: "init.inbound_streams",
            reason: "must be greater than zero",
        });
    }
    if max_message_bytes == 0 {
        return Err(SctpError::InvalidConfig {
            field: "max_message_bytes",
            reason: "must be greater than zero",
        });
    }
    validate_rto_config(rto)?;
    validate_heartbeat_config(heartbeat)?;
    Ok(())
}

fn validate_rto_config(rto: RtoConfig) -> Result<(), SctpError> {
    if [rto.initial_ms, rto.min_ms, rto.max_ms]
        .into_iter()
        .flatten()
        .any(|value| value == 0)
    {
        return Err(SctpError::InvalidConfig {
            field: "rto",
            reason: "explicit timeout values must be greater than zero",
        });
    }
    if matches!((rto.min_ms, rto.max_ms), (Some(min), Some(max)) if min > max) {
        return Err(SctpError::InvalidConfig {
            field: "rto",
            reason: "min_ms must not exceed max_ms",
        });
    }
    if matches!((rto.initial_ms, rto.min_ms), (Some(initial), Some(min)) if initial < min) {
        return Err(SctpError::InvalidConfig {
            field: "rto",
            reason: "initial_ms must not be below min_ms",
        });
    }
    if matches!((rto.initial_ms, rto.max_ms), (Some(initial), Some(max)) if initial > max) {
        return Err(SctpError::InvalidConfig {
            field: "rto",
            reason: "initial_ms must not exceed max_ms",
        });
    }
    Ok(())
}

fn validate_heartbeat_config(heartbeat: HeartbeatConfig) -> Result<(), SctpError> {
    if heartbeat.path_max_retrans == Some(0) {
        return Err(SctpError::InvalidConfig {
            field: "heartbeat.path_max_retrans",
            reason: "must be greater than zero when supplied",
        });
    }
    Ok(())
}

fn validate_address_set(
    addresses: &[SocketAddr],
    address_field: &'static str,
) -> Result<(), SctpError> {
    let Some(first) = addresses.first() else {
        return Err(SctpError::InvalidConfig {
            field: address_field,
            reason: "at least one address is required",
        });
    };
    if addresses.len() > MAX_STATIC_MULTIHOMING_ADDRESSES {
        return Err(SctpError::InvalidConfig {
            field: address_field,
            reason: "address count exceeds the bounded maximum",
        });
    }
    if addresses
        .iter()
        .any(|address| address.port() != first.port())
    {
        return Err(SctpError::InvalidConfig {
            field: address_field,
            reason: "all addresses must use the same port",
        });
    }
    if addresses.len() > 1
        && addresses
            .iter()
            .any(|address| address.ip().is_unspecified())
    {
        return Err(SctpError::InvalidConfig {
            field: address_field,
            reason: "wildcard addresses cannot be combined with an address set",
        });
    }
    Ok(())
}

fn validate_same_family(left: &[SocketAddr], right: &[SocketAddr]) -> Result<(), SctpError> {
    if left.iter().any(|local| {
        right.iter().any(|remote| {
            local.ip().to_canonical().is_ipv4() == remote.ip().to_canonical().is_ipv4()
        })
    }) {
        Ok(())
    } else {
        Err(SctpError::InvalidConfig {
            field: "address_family",
            reason: "local and remote address sets must share an IP family",
        })
    }
}

#[cfg(target_os = "linux")]
fn sys_init(init: InitConfig) -> opc_libsctp_sys::InitMsg {
    opc_libsctp_sys::InitMsg {
        outbound_streams: init.outbound_streams,
        inbound_streams: init.inbound_streams,
        max_attempts: init.max_attempts,
        max_init_timeout_ms: init.max_init_timeout_ms,
    }
}

#[cfg(target_os = "linux")]
fn sys_family(local: &[SocketAddr], remote: &[SocketAddr]) -> opc_libsctp_sys::AddressFamily {
    if local.iter().chain(remote).any(SocketAddr::is_ipv6) {
        if local
            .iter()
            .chain(remote)
            .any(|address| address.ip().to_canonical().is_ipv4())
        {
            opc_libsctp_sys::AddressFamily::Ipv6DualStack
        } else {
            opc_libsctp_sys::AddressFamily::Ipv6
        }
    } else {
        opc_libsctp_sys::AddressFamily::Ipv4
    }
}

#[cfg(target_os = "linux")]
fn sys_style(mode: SctpMode) -> opc_libsctp_sys::SocketStyle {
    match mode {
        SctpMode::OneToOne => opc_libsctp_sys::SocketStyle::OneToOne,
        SctpMode::OneToMany => opc_libsctp_sys::SocketStyle::OneToMany,
    }
}

#[cfg(any(target_os = "linux", test))]
fn sys_send_info(message: &OutboundMessage) -> opc_libsctp_sys::SendInfo {
    let mut flags = 0_u16;
    if message.order == DeliveryOrder::Unordered {
        flags |= opc_libsctp_sys::SCTP_UNORDERED_FLAG;
    }
    opc_libsctp_sys::SendInfo {
        stream_id: message.stream_id,
        flags,
        ppid_network_order: message.ppid.to_network_order(),
        context: 0,
        assoc_id: message.assoc_id,
    }
}

#[cfg(target_os = "linux")]
fn map_recv(received: opc_libsctp_sys::Received, buffer: ReceivePayload) -> InboundMessage {
    let info = received.info.unwrap_or(opc_libsctp_sys::RecvInfo {
        stream_id: 0,
        ssn: 0,
        flags: 0,
        ppid_network_order: 0,
        tsn: 0,
        cumulative_tsn: 0,
        context: 0,
        assoc_id: 0,
    });
    let order = if (info.flags & opc_libsctp_sys::SCTP_UNORDERED_FLAG) != 0 {
        DeliveryOrder::Unordered
    } else {
        DeliveryOrder::Ordered
    };
    let event = if received.flags.notification {
        parse_sctp_event(buffer.as_ref())
    } else {
        None
    };
    InboundMessage {
        payload: buffer.into_bytes(),
        stream_id: info.stream_id,
        ppid: PayloadProtocolIdentifier::from_network_order(info.ppid_network_order),
        order,
        assoc_id: info.assoc_id,
        notification: received.flags.notification,
        event,
        truncated: received.flags.payload_truncated,
        control_truncated: received.flags.control_truncated,
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_sctp_event(payload: &[u8]) -> Option<SctpEvent> {
    let available_len = payload.len();
    let notification_type = read_u16_ne(payload, 0)?;
    if lifecycle::is_lifecycle_event(notification_type) {
        return lifecycle::parse(payload);
    }
    let declared_len = read_u32_ne(payload, 4)? as usize;
    if declared_len < 8 || declared_len > payload.len() {
        return None;
    }
    if notification_type == opc_libsctp_sys::SCTP_ASSOC_CHANGE_NOTIFICATION
        && (declared_len < 20 || declared_len != available_len || read_u16_ne(payload, 2)? != 0)
    {
        return None;
    }
    if notification_type == opc_libsctp_sys::SCTP_SHUTDOWN_EVENT_NOTIFICATION
        && (declared_len != 12 || available_len != 12 || read_u16_ne(payload, 2)? != 0)
    {
        return None;
    }
    if notification_type == opc_libsctp_sys::SCTP_PEER_ADDR_CHANGE_NOTIFICATION
        && (declared_len != SCTP_PEER_ADDR_CHANGE_BYTES
            || available_len != SCTP_PEER_ADDR_CHANGE_BYTES)
    {
        return None;
    }
    if notification_type == opc_libsctp_sys::SCTP_SENDER_DRY_EVENT_NOTIFICATION
        && (declared_len != SCTP_SENDER_DRY_EVENT_BYTES
            || available_len != SCTP_SENDER_DRY_EVENT_BYTES)
    {
        return None;
    }
    if notification_type == opc_libsctp_sys::SCTP_AUTHENTICATION_EVENT_NOTIFICATION
        && (declared_len != SCTP_AUTHENTICATION_EVENT_BYTES
            || available_len != SCTP_AUTHENTICATION_EVENT_BYTES)
    {
        return None;
    }
    let payload = &payload[..declared_len];

    match notification_type {
        opc_libsctp_sys::SCTP_ASSOC_CHANGE_NOTIFICATION => Some(SctpEvent::AssociationChange {
            state: read_u16_ne(payload, 8)?,
            error: read_u16_ne(payload, 10)?,
            outbound_streams: read_u16_ne(payload, 12)?,
            inbound_streams: read_u16_ne(payload, 14)?,
            assoc_id: read_i32_ne(payload, 16)?,
        }),
        opc_libsctp_sys::SCTP_PEER_ADDR_CHANGE_NOTIFICATION => Some(SctpEvent::PeerAddrChange {
            peer_addr: parse_peer_addr_change_socket_addr(payload)?,
            state: SctpPeerAddrState::from_kernel(read_i32_ne(payload, 136)?),
            error: read_i32_ne(payload, 140)?,
            assoc_id: read_i32_ne(payload, 144)?,
        }),
        opc_libsctp_sys::SCTP_SHUTDOWN_EVENT_NOTIFICATION => Some(SctpEvent::Shutdown {
            assoc_id: read_i32_ne(payload, 8)?,
        }),
        opc_libsctp_sys::SCTP_SENDER_DRY_EVENT_NOTIFICATION => Some(SctpEvent::SenderDry {
            assoc_id: read_i32_ne(payload, 8)?,
        }),
        opc_libsctp_sys::SCTP_AUTHENTICATION_EVENT_NOTIFICATION => {
            Some(SctpEvent::Authentication {
                key_id: read_u16_ne(payload, 8)?,
                alternate_key_id: read_u16_ne(payload, 10)?,
                indication: SctpAuthenticationIndication::from_kernel(read_u32_ne(payload, 12)?),
                assoc_id: read_i32_ne(payload, 16)?,
            })
        }
        other => Some(SctpEvent::Unknown {
            notification_type: other,
        }),
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_peer_addr_change_socket_addr(payload: &[u8]) -> Option<SocketAddr> {
    const SOCKADDR_STORAGE_OFFSET: usize = 8;
    const SOCKADDR_STORAGE_BYTES: usize = 128;
    const LINUX_AF_INET: u16 = 2;
    const LINUX_AF_INET6: u16 = 10;

    if payload.len() != SCTP_PEER_ADDR_CHANGE_BYTES {
        return None;
    }
    let storage = payload.get(
        SOCKADDR_STORAGE_OFFSET..SOCKADDR_STORAGE_OFFSET.checked_add(SOCKADDR_STORAGE_BYTES)?,
    )?;
    match read_u16_ne(storage, 0)? {
        LINUX_AF_INET => {
            let port = read_u16_be(storage, 2)?;
            let octets: [u8; 4] = storage.get(4..8)?.try_into().ok()?;
            let address = Ipv4Addr::from(octets);
            Some(SocketAddr::V4(SocketAddrV4::new(address, port)))
        }
        LINUX_AF_INET6 => {
            let port = read_u16_be(storage, 2)?;
            // Linux embeds `sockaddr_in6` in this notification. Its port and
            // flowinfo fields are network-order, while scope_id is native.
            // Existing getpeername/getpaddrs conversion intentionally mirrors
            // std/libc's raw flowinfo representation; path identity therefore
            // ignores flowinfo rather than conflating the two APIs.
            let flowinfo = read_u32_be(storage, 4)?;
            let octets: [u8; 16] = storage.get(8..24)?.try_into().ok()?;
            let address = Ipv6Addr::from(octets);
            let scope_id = read_u32_ne(storage, 24)?;
            Some(SocketAddr::V6(SocketAddrV6::new(
                address, port, flowinfo, scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn read_u16_ne(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_ne_bytes([slice[0], slice[1]]))
}

#[cfg(any(target_os = "linux", test))]
fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

#[cfg(any(target_os = "linux", test))]
fn read_u32_ne(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(any(target_os = "linux", test))]
fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(any(target_os = "linux", test))]
fn read_i32_ne(bytes: &[u8], offset: usize) -> Option<i32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(i32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(target_os = "linux")]
fn io_err(operation: &'static str, source: io::Error) -> SctpError {
    SctpError::Io { operation, source }
}

#[cfg(target_os = "linux")]
fn multihoming_io_err(operation: &'static str, source: io::Error) -> SctpError {
    if opc_libsctp_sys::is_sctp_capability_unavailable(&source) {
        SctpError::CapabilityUnavailable {
            capability: "static_multihoming",
            source,
        }
    } else {
        io_err(operation, source)
    }
}

#[cfg(target_os = "linux")]
fn path_control_io_err(
    operation: &'static str,
    capability: &'static str,
    source: io::Error,
) -> SctpError {
    if opc_libsctp_sys::is_sctp_capability_unavailable(&source) {
        SctpError::CapabilityUnavailable { capability, source }
    } else {
        io_err(operation, source)
    }
}

#[cfg(target_os = "linux")]
fn auth_io_err(operation: &'static str, source: io::Error) -> SctpError {
    if opc_libsctp_sys::is_sctp_capability_unavailable(&source)
        || source.kind() == io::ErrorKind::PermissionDenied
    {
        SctpError::CapabilityUnavailable {
            capability: "sctp_authentication",
            source,
        }
    } else {
        io_err(operation, source)
    }
}

#[cfg(target_os = "linux")]
fn sender_dry_io_err(operation: &'static str, source: io::Error) -> SctpError {
    if opc_libsctp_sys::is_sctp_capability_unavailable(&source) {
        SctpError::CapabilityUnavailable {
            capability: "sender_dry_notifications",
            source,
        }
    } else {
        io_err(operation, source)
    }
}

fn validate_reset_streams_request(streams: &[u16]) -> Result<(), SctpError> {
    if streams.len() > MAX_RESET_STREAM_IDS {
        return Err(SctpError::InvalidConfig {
            field: "streams",
            reason: "stream reset list exceeds MAX_RESET_STREAM_IDS",
        });
    }
    Ok(())
}

fn validate_add_streams_request(
    inbound_streams: u16,
    outbound_streams: u16,
) -> Result<(), SctpError> {
    if inbound_streams == 0 && outbound_streams == 0 {
        return Err(SctpError::InvalidConfig {
            field: "add_streams",
            reason: "must request at least one inbound or outbound stream",
        });
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
const fn sys_stream_reset_config(
    policy: SctpStreamReconfigPolicy,
) -> opc_libsctp_sys::StreamResetConfig {
    opc_libsctp_sys::StreamResetConfig {
        reset_stream_req: policy.reset_streams,
        reset_assoc_req: policy.reset_association,
        change_assoc_req: policy.add_streams,
    }
}

#[cfg(any(target_os = "linux", test))]
const fn policy_from_sys_stream_reset(
    config: opc_libsctp_sys::StreamResetConfig,
) -> SctpStreamReconfigPolicy {
    SctpStreamReconfigPolicy {
        reset_streams: config.reset_stream_req,
        reset_association: config.reset_assoc_req,
        add_streams: config.change_assoc_req,
    }
}

#[cfg(any(target_os = "linux", test))]
const fn sys_stream_reset_direction(
    direction: SctpStreamResetDirection,
) -> opc_libsctp_sys::StreamResetDirection {
    match direction {
        SctpStreamResetDirection::Incoming => opc_libsctp_sys::StreamResetDirection::Incoming,
        SctpStreamResetDirection::Outgoing => opc_libsctp_sys::StreamResetDirection::Outgoing,
        SctpStreamResetDirection::Both => opc_libsctp_sys::StreamResetDirection::Both,
    }
}

#[cfg(test)]
mod lifecycle_tests;

#[cfg(target_os = "linux")]
mod socket_descriptor;

#[cfg(target_os = "linux")]
mod platform {
    use super::socket_descriptor::SocketDescriptor;
    use super::*;
    use tokio::io::Interest;

    #[derive(Debug)]
    pub struct Endpoint {
        socket: Arc<SctpSocket>,
        mode: SctpMode,
        authentication: Option<SctpAuthenticationConfig>,
        stream_reconfig_enabled: bool,
    }

    #[derive(Debug)]
    pub struct Association {
        socket: Arc<SctpSocket>,
        mode: SctpMode,
        peer_paths: SctpPathTracker,
        recv_gate: tokio::sync::Mutex<()>,
        path_control_gate: Mutex<()>,
        writer_control_gate: tokio::sync::Mutex<()>,
        sender_drain: SctpSenderDrainTracker,
        auth_keys: Mutex<BTreeMap<u16, AuthKeyLifecycle>>,
        auth_events: tokio::sync::broadcast::Sender<AuthLifecycleSignal>,
        authentication: Option<SctpAuthenticationConfig>,
        user_data_observed: AtomicBool,
        stream_reconfig_enabled: AtomicBool,
    }

    #[derive(Debug)]
    struct SctpSocket {
        fd: SocketDescriptor,
        max_message_bytes: usize,
        recv_owner: ReceiveOwner,
        metrics: SctpMetrics,
        closed: AtomicBool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum AuthKeyLifecycle {
        Inactive,
        Active,
        DeactivationPending,
        Deactivated,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum AuthLifecycleSignal {
        FreeKey(u16),
        NoAuthentication,
        Closed,
    }

    fn auth_key_ledger(
        authentication: Option<SctpAuthenticationConfig>,
    ) -> Mutex<BTreeMap<u16, AuthKeyLifecycle>> {
        let mut keys = BTreeMap::new();
        if authentication.is_some() {
            keys.insert(0, AuthKeyLifecycle::Active);
        }
        Mutex::new(keys)
    }

    pub fn bind_endpoint(
        config: SctpEndpointConfig,
        authentication: Option<SctpAuthenticationConfig>,
    ) -> Result<Endpoint, SctpError> {
        let local = config.local_addrs[0];
        let fd = opc_libsctp_sys::open_socket(
            sys_family(&config.local_addrs, &[]),
            sys_style(config.mode),
        )
        .map_err(|source| io_err("socket", source))?;
        configure_fd(
            fd.as_fd(),
            config.init,
            config.nodelay,
            config.rto,
            config.heartbeat,
            config.stream_reconfig,
            authentication,
        )?;
        if config.local_addrs.len() == 1 {
            opc_libsctp_sys::bind(fd.as_fd(), &local).map_err(|source| io_err("bind", source))?;
        } else {
            opc_libsctp_sys::bind_addresses(fd.as_fd(), &config.local_addrs)
                .map_err(|source| multihoming_io_err("bind_addresses", source))?;
        }
        opc_libsctp_sys::listen(fd.as_fd(), 128).map_err(|source| io_err("listen", source))?;
        let async_fd = AsyncOwnedFd::new(fd).map_err(|source| io_err("async_fd", source))?;
        Ok(Endpoint {
            socket: Arc::new(SctpSocket {
                fd: SocketDescriptor::new(async_fd),
                max_message_bytes: config.max_message_bytes,
                recv_owner: ReceiveOwner::new(),
                metrics: SctpMetrics::default(),
                closed: AtomicBool::new(false),
            }),
            mode: config.mode,
            authentication,
            stream_reconfig_enabled: config.stream_reconfig.is_enabled(),
        })
    }

    pub async fn connect_association(
        config: SctpConnectConfig,
        authentication: Option<SctpAuthenticationConfig>,
        progress: SctpConnectProgressHandle,
    ) -> Result<Association, SctpError> {
        let remote = config.remote_addrs[0];
        let peer_paths = SctpPathTracker::new(&config.remote_addrs);
        let fd_result = opc_libsctp_sys::open_socket(
            sys_family(&config.local_addrs, &config.remote_addrs),
            sys_style(SctpMode::OneToOne),
        );
        progress.advance(SctpConnectStage::SocketCreationAttempted);
        let fd = fd_result.map_err(|source| io_err("socket", source))?;
        progress.advance(SctpConnectStage::SocketCreationSucceeded);
        let configure_result = configure_fd(
            fd.as_fd(),
            config.init,
            config.nodelay,
            config.rto,
            config.heartbeat,
            config.stream_reconfig,
            authentication,
        );
        configure_result?;
        progress.advance(SctpConnectStage::OptionsApplied);
        if config.local_addrs.len() == 1 {
            let bind_result = opc_libsctp_sys::bind(fd.as_fd(), &config.local_addrs[0]);
            progress.advance(SctpConnectStage::LocalBindAttempted);
            bind_result.map_err(|source| io_err("bind", source))?;
            progress.advance(SctpConnectStage::LocalBindSucceeded);
        } else if !config.local_addrs.is_empty() {
            let bind_result = opc_libsctp_sys::bind_addresses(fd.as_fd(), &config.local_addrs);
            progress.advance(SctpConnectStage::LocalBindAttempted);
            bind_result.map_err(|source| multihoming_io_err("bind_addresses", source))?;
            progress.advance(SctpConnectStage::LocalBindSucceeded);
        } else {
            progress.advance(SctpConnectStage::LocalBindNotConfigured);
        }
        let status_result = if config.remote_addrs.len() == 1 {
            opc_libsctp_sys::connect(fd.as_fd(), &remote)
                .map_err(|source| io_err("connect", source))
        } else {
            opc_libsctp_sys::connect_addresses(fd.as_fd(), &config.remote_addrs)
                .map_err(|source| multihoming_io_err("connect_addresses", source))
        };
        let status = record_remote_submission_result(&progress, status_result)?;
        record_connect_status(&progress, status);
        let async_fd = register_async_fd(fd)?;
        if status == opc_libsctp_sys::ConnectStatus::InProgress {
            wait_connected(&async_fd, &progress).await?;
        }
        if let Some(authentication) = authentication {
            require_peer_authentication(async_fd.get_ref().as_fd(), authentication)?;
        }
        if let Ok(primary_peer) = opc_libsctp_sys::peer_primary_address(async_fd.get_ref().as_fd())
        {
            peer_paths.initialize_primary_reachable(primary_peer);
        }
        let socket = Arc::new(SctpSocket {
            fd: SocketDescriptor::new(async_fd),
            max_message_bytes: config.max_message_bytes,
            recv_owner: ReceiveOwner::new(),
            metrics: SctpMetrics::default(),
            closed: AtomicBool::new(false),
        });
        progress.advance(SctpConnectStage::Established);
        let (auth_events, _auth_events_receiver) = tokio::sync::broadcast::channel(16);
        Ok(Association {
            socket,
            mode: SctpMode::OneToOne,
            peer_paths,
            recv_gate: tokio::sync::Mutex::new(()),
            path_control_gate: Mutex::new(()),
            writer_control_gate: tokio::sync::Mutex::new(()),
            sender_drain: SctpSenderDrainTracker::default(),
            auth_keys: auth_key_ledger(authentication),
            auth_events,
            authentication,
            user_data_observed: AtomicBool::new(false),
            stream_reconfig_enabled: AtomicBool::new(config.stream_reconfig.is_enabled()),
        })
    }

    impl Endpoint {
        pub async fn accept(&self) -> Result<Association, SctpError> {
            if self.mode != SctpMode::OneToOne {
                return Err(SctpError::InvalidConfig {
                    field: "mode",
                    reason: "accept is valid only for one-to-one sockets",
                });
            }
            let accepted = self
                .socket
                .fd
                .io(Interest::READABLE, opc_libsctp_sys::accept)
                .await
                .map_err(|source| io_err("accept_ready", source))?;
            match accepted {
                Ok((fd, peer)) => {
                    if let Some(authentication) = self.authentication {
                        require_peer_authentication(fd.as_fd(), authentication)?;
                    }
                    let mut peer_addrs = match opc_libsctp_sys::peer_addresses(fd.as_fd(), 0) {
                        Ok(peer_addrs) if !peer_addrs.is_empty() => peer_addrs,
                        Ok(_) | Err(_) => vec![peer],
                    };
                    if let Some(peer_index) = peer_addrs
                        .iter()
                        .position(|peer_addr| same_sctp_path(*peer_addr, peer))
                    {
                        peer_addrs.swap(0, peer_index);
                    } else {
                        peer_addrs.insert(0, peer);
                        peer_addrs.truncate(MAX_STATIC_MULTIHOMING_ADDRESSES);
                    }
                    let peer_paths = SctpPathTracker::new(&peer_addrs);
                    peer_paths.initialize_primary_reachable(peer);
                    let async_fd =
                        AsyncOwnedFd::new(fd).map_err(|source| io_err("async_fd", source))?;
                    self.socket.metrics.record_accept();
                    let (auth_events, _auth_events_receiver) = tokio::sync::broadcast::channel(16);
                    Ok(Association {
                        socket: Arc::new(SctpSocket {
                            fd: SocketDescriptor::new(async_fd),
                            max_message_bytes: self.socket.max_message_bytes,
                            recv_owner: ReceiveOwner::new(),
                            metrics: self.socket.metrics.clone(),
                            closed: AtomicBool::new(false),
                        }),
                        mode: SctpMode::OneToOne,
                        peer_paths,
                        recv_gate: tokio::sync::Mutex::new(()),
                        path_control_gate: Mutex::new(()),
                        writer_control_gate: tokio::sync::Mutex::new(()),
                        sender_drain: SctpSenderDrainTracker::default(),
                        auth_keys: auth_key_ledger(self.authentication),
                        auth_events,
                        authentication: self.authentication,
                        user_data_observed: AtomicBool::new(false),
                        stream_reconfig_enabled: AtomicBool::new(self.stream_reconfig_enabled),
                    })
                }
                Err(source) => {
                    self.socket.mark_closed();
                    self.socket.metrics.record_io_error();
                    Err(io_err("accept", source))
                }
            }
        }

        pub async fn send(&self, message: OutboundMessage) -> Result<usize, SctpError> {
            if self.mode != SctpMode::OneToMany {
                return Err(SctpError::InvalidConfig {
                    field: "mode",
                    reason: "endpoint send is valid only for one-to-many sockets",
                });
            }
            self.socket.send(message).await
        }

        pub async fn recv(&self) -> Result<InboundMessage, SctpError> {
            if self.mode != SctpMode::OneToMany {
                return Err(SctpError::InvalidConfig {
                    field: "mode",
                    reason: "endpoint recv is valid only for one-to-many sockets",
                });
            }
            self.socket.recv().await
        }

        pub fn health(&self) -> SctpHealth {
            SctpHealth {
                platform_supported: true,
                socket_open: self.socket.is_open(),
                mode: self.mode,
            }
        }

        pub fn metrics(&self) -> SctpMetricsSnapshot {
            self.socket.metrics.snapshot()
        }

        pub fn local_addresses(&self) -> Result<Vec<SocketAddr>, SctpError> {
            self.socket
                .fd
                .with_fd(|fd| opc_libsctp_sys::local_addresses(fd, 0))
                .map_err(|source| io_err("local_addresses", source))
        }
    }

    impl Association {
        pub fn abort(&self) {
            self.terminal_close();
        }

        pub fn abort_on_wire(&self) -> Result<(), SctpError> {
            let result = self.socket.fd.abort_on_wire();
            self.mark_terminal();
            result.map_err(|source| io_err("abort_on_wire", source))
        }

        pub fn authenticates_data_chunks(&self) -> bool {
            self.authentication.is_some()
        }

        pub fn local_authenticated_chunks(&self) -> Result<Vec<u8>, SctpError> {
            self.socket
                .fd
                .with_fd(|fd| opc_libsctp_sys::local_authenticated_chunks(fd, 0))
                .map_err(|source| auth_io_err("local_authenticated_chunks", source))
        }

        pub fn max_message_bytes(&self) -> usize {
            self.socket.max_message_bytes
        }

        pub fn enable_lifecycle_notifications(&self) -> Result<(), SctpError> {
            if !self.socket.is_open() {
                return Err(SctpError::Closed);
            }
            for kind in [
                opc_libsctp_sys::SCTP_PARTIAL_DELIVERY_EVENT_NOTIFICATION,
                opc_libsctp_sys::SCTP_STREAM_RESET_EVENT_NOTIFICATION,
                opc_libsctp_sys::SCTP_ASSOC_RESET_EVENT_NOTIFICATION,
                opc_libsctp_sys::SCTP_STREAM_CHANGE_EVENT_NOTIFICATION,
            ] {
                self.socket
                    .fd
                    .with_fd(|fd| opc_libsctp_sys::set_event(fd, 0, kind, true))
                    .map_err(|source| {
                        path_control_io_err(
                            "enable_lifecycle_notifications",
                            "lifecycle_notifications",
                            source,
                        )
                    })?;
            }
            Ok(())
        }

        pub fn has_stream_reconfiguration_enabled(&self) -> bool {
            self.stream_reconfig_enabled.load(Ordering::Acquire)
        }

        pub fn stream_reconfiguration(&self) -> Result<SctpStreamReconfigPolicy, SctpError> {
            self.ensure_open()?;
            let config = self
                .socket
                .fd
                .with_fd(|fd| opc_libsctp_sys::stream_reset_config(fd, 0))
                .map_err(|source| {
                    path_control_io_err("stream_reset_config", "stream_reconfiguration", source)
                })?;
            Ok(policy_from_sys_stream_reset(config))
        }

        pub fn set_stream_reconfiguration(
            &self,
            policy: SctpStreamReconfigPolicy,
        ) -> Result<(), SctpError> {
            self.ensure_open()?;
            if policy.is_enabled() {
                self.stream_reconfig_enabled.store(true, Ordering::Release);
            }
            self.socket
                .fd
                .with_fd(|fd| Ok(apply_stream_reconfiguration_on_fd(fd, policy)))
                .map_err(|source| io_err("set_stream_reconfiguration", source))?
        }

        pub fn reset_streams(
            &self,
            direction: SctpStreamResetDirection,
            streams: &[u16],
        ) -> Result<(), SctpError> {
            self.ensure_open()?;
            self.socket
                .fd
                .with_fd(|fd| {
                    opc_libsctp_sys::reset_streams(
                        fd,
                        0,
                        sys_stream_reset_direction(direction),
                        streams,
                    )
                })
                .map_err(|source| {
                    path_control_io_err("reset_streams", "stream_reconfiguration", source)
                })
        }

        pub fn reset_association_streams(&self) -> Result<(), SctpError> {
            self.ensure_open()?;
            self.socket
                .fd
                .with_fd(|fd| opc_libsctp_sys::reset_association(fd, 0))
                .map_err(|source| {
                    path_control_io_err("reset_association", "stream_reconfiguration", source)
                })
        }

        pub fn add_streams(
            &self,
            inbound_streams: u16,
            outbound_streams: u16,
        ) -> Result<(), SctpError> {
            self.ensure_open()?;
            self.socket
                .fd
                .with_fd(|fd| {
                    opc_libsctp_sys::add_streams(fd, 0, inbound_streams, outbound_streams)
                })
                .map_err(|source| {
                    path_control_io_err("add_streams", "stream_reconfiguration", source)
                })
        }

        pub fn is_pristine_rfc6083_auth_state(&self) -> bool {
            if self.authentication.is_none()
                || !self.socket.is_open()
                || self.user_data_observed.load(Ordering::Acquire)
                || self.stream_reconfig_enabled.load(Ordering::Acquire)
            {
                return false;
            }
            let keys = self.lock_auth_keys();
            keys.len() == 1 && keys.get(&0) == Some(&AuthKeyLifecycle::Active)
        }

        pub async fn send(&self, message: OutboundMessage) -> Result<usize, SctpError> {
            let _writer_guard = self.writer_control_gate.lock().await;
            if !self.socket.is_open() {
                return Err(SctpError::Closed);
            }
            let result = self.socket.send(message).await;
            if result.as_ref().is_ok_and(|bytes| *bytes > 0) {
                self.user_data_observed.store(true, Ordering::Release);
            }
            if result.is_err() {
                self.terminal_close();
            }
            result
        }

        pub async fn recv(&self) -> Result<InboundMessage, SctpError> {
            let _recv_guard = self.recv_gate.lock().await;
            self.ensure_open()?;
            let message = match self.socket.recv().await {
                Ok(message) => message,
                Err(error) => {
                    self.terminal_close();
                    return Err(error);
                }
            };
            self.observe_received(&message);
            Ok(message)
        }

        pub async fn recv_buffered(&self) -> Result<Option<InboundMessage>, SctpError> {
            let _recv_guard = self.recv_gate.lock().await;
            self.ensure_open()?;
            match self.socket.recv_buffered().await {
                Ok(message) => {
                    if let Some(message) = &message {
                        self.observe_received(message);
                    }
                    Ok(message)
                }
                Err(error) => {
                    self.terminal_close();
                    Err(error)
                }
            }
        }

        fn observe_received(&self, message: &InboundMessage) {
            if !message.notification {
                self.user_data_observed.store(true, Ordering::Release);
            }
            if let Some(event) = message.event {
                self.sender_drain.record_event(event);
                self.record_auth_event(event);
                if matches!(event, SctpEvent::Shutdown { .. }) {
                    self.terminal_close();
                }
                record_path_event_serialized(
                    &self.path_control_gate,
                    &self.peer_paths,
                    event,
                    || {
                        self.socket
                            .fd
                            .with_fd(opc_libsctp_sys::peer_primary_address)
                            .ok()
                    },
                );
            }
        }

        pub async fn install_auth_key(&self, key: SctpAuthKey) -> Result<(), SctpError> {
            let _writer_guard = self.writer_control_gate.lock().await;
            self.ensure_open()?;
            self.ensure_authentication_configured()?;
            let mut keys = self.lock_auth_keys();
            if keys.contains_key(&key.key_id.get()) {
                return Err(SctpError::InvalidConfig {
                    field: "auth_key.key_id",
                    reason: "key identifier is already installed",
                });
            }
            self.socket
                .fd
                .with_fd(|fd| {
                    opc_libsctp_sys::install_auth_key(fd, 0, key.key_id.get(), &key.material)
                })
                .map_err(|source| auth_io_err("install_auth_key", source))?;
            keys.insert(key.key_id.get(), AuthKeyLifecycle::Inactive);
            Ok(())
        }

        pub async fn activate_auth_key(&self, key_id: SctpAuthKeyId) -> Result<(), SctpError> {
            let _writer_guard = self.writer_control_gate.lock().await;
            self.ensure_open()?;
            self.ensure_authentication_configured()?;
            let mut keys = self.lock_auth_keys();
            match keys.get(&key_id.get()) {
                Some(AuthKeyLifecycle::Inactive | AuthKeyLifecycle::Active) => {}
                Some(AuthKeyLifecycle::DeactivationPending | AuthKeyLifecycle::Deactivated) => {
                    return Err(SctpError::InvalidConfig {
                        field: "auth_key.key_id",
                        reason: "key is being retired",
                    })
                }
                None => {
                    return Err(SctpError::InvalidConfig {
                        field: "auth_key.key_id",
                        reason: "key identifier is not installed",
                    })
                }
            }
            self.socket
                .fd
                .with_fd(|fd| opc_libsctp_sys::set_active_auth_key(fd, 0, key_id.get()))
                .map_err(|source| auth_io_err("activate_auth_key", source))?;
            for lifecycle in keys.values_mut() {
                if *lifecycle == AuthKeyLifecycle::Active {
                    *lifecycle = AuthKeyLifecycle::Inactive;
                }
            }
            keys.insert(key_id.get(), AuthKeyLifecycle::Active);
            Ok(())
        }

        pub async fn retire_auth_key(
            &self,
            key_id: SctpAuthKeyId,
            timeout: Duration,
        ) -> Result<(), SctpError> {
            self.retire_auth_key_number(key_id.get(), timeout).await
        }

        pub async fn retire_initial_auth_key(&self, timeout: Duration) -> Result<(), SctpError> {
            self.retire_auth_key_number(0, timeout).await
        }

        async fn retire_auth_key_number(
            &self,
            key_id: u16,
            timeout: Duration,
        ) -> Result<(), SctpError> {
            let deadline = checked_operation_deadline(timeout, "auth_key_retirement_timeout")?;
            let _writer_guard = tokio::time::timeout_at(deadline, self.writer_control_gate.lock())
                .await
                .map_err(|_| SctpError::AuthKeyRetirementTimeout)?;
            self.ensure_open()?;
            self.ensure_authentication_configured()?;
            {
                let keys = self.lock_auth_keys();
                match keys.get(&key_id) {
                    Some(AuthKeyLifecycle::Inactive) => {}
                    Some(AuthKeyLifecycle::Active) => {
                        return Err(SctpError::InvalidConfig {
                            field: "auth_key.key_id",
                            reason: "active key cannot be retired",
                        })
                    }
                    Some(AuthKeyLifecycle::DeactivationPending) => {
                        return Err(SctpError::InvalidConfig {
                            field: "auth_key.key_id",
                            reason: "key retirement is already pending",
                        })
                    }
                    Some(AuthKeyLifecycle::Deactivated) => {
                        return Err(SctpError::InvalidConfig {
                            field: "auth_key.key_id",
                            reason: "key is already deactivated",
                        })
                    }
                    None => {
                        return Err(SctpError::InvalidConfig {
                            field: "auth_key.key_id",
                            reason: "key identifier is not installed",
                        })
                    }
                }
            }

            // Linux does not emit a later FREE_KEY notification when an
            // outstanding packet finally releases a key that was deactivated
            // while still referenced. With the writer gate held, first prove
            // all submitted data is dry; only then can deactivation produce
            // unambiguous synchronous retirement evidence.
            self.wait_for_sender_dry_locked(deadline)
                .await
                .map_err(|error| match error {
                    SctpError::SenderDrainTimeout => SctpError::AuthKeyRetirementTimeout,
                    other => other,
                })?;
            if tokio::time::Instant::now() >= deadline {
                return Err(SctpError::AuthKeyRetirementTimeout);
            }

            let mut auth_events = self.auth_events.subscribe();
            {
                let mut keys = self.lock_auth_keys();
                keys.insert(key_id, AuthKeyLifecycle::DeactivationPending);
                if let Err(source) = self
                    .socket
                    .fd
                    .with_fd(|fd| opc_libsctp_sys::deactivate_auth_key(fd, 0, key_id))
                {
                    drop(keys);
                    self.terminal_close();
                    return Err(auth_io_err("deactivate_auth_key", source));
                }
            }
            let mut retirement = AuthRetirementGuard {
                association: self,
                pending: true,
            };
            self.wait_for_auth_key_free_until(key_id, deadline, &mut auth_events)
                .await?;
            retirement.pending = false;
            self.socket
                .fd
                .with_fd(|fd| opc_libsctp_sys::delete_auth_key(fd, 0, key_id))
                .map_err(|source| auth_io_err("delete_auth_key", source))?;
            self.lock_auth_keys().remove(&key_id);
            Ok(())
        }

        pub async fn delete_deactivated_auth_key(
            &self,
            key_id: SctpAuthKeyId,
        ) -> Result<(), SctpError> {
            self.delete_deactivated_auth_key_number(key_id.get()).await
        }

        pub async fn delete_deactivated_initial_auth_key(&self) -> Result<(), SctpError> {
            self.delete_deactivated_auth_key_number(0).await
        }

        async fn delete_deactivated_auth_key_number(&self, key_id: u16) -> Result<(), SctpError> {
            let _writer_guard = self.writer_control_gate.lock().await;
            self.ensure_open()?;
            self.ensure_authentication_configured()?;
            let mut keys = self.lock_auth_keys();
            if keys.get(&key_id) != Some(&AuthKeyLifecycle::Deactivated) {
                return Err(SctpError::InvalidConfig {
                    field: "auth_key.key_id",
                    reason: "key is not confirmed deactivated",
                });
            }
            self.socket
                .fd
                .with_fd(|fd| opc_libsctp_sys::delete_auth_key(fd, 0, key_id))
                .map_err(|source| auth_io_err("delete_auth_key", source))?;
            keys.remove(&key_id);
            Ok(())
        }

        pub async fn wait_for_sender_dry_or_shutdown(
            &self,
            timeout: Duration,
        ) -> Result<SctpSenderDrainOutcome, SctpError> {
            let deadline = checked_operation_deadline(timeout, "sender_drain_timeout")?;
            self.ensure_open()?;
            self.ensure_authentication_configured()?;
            let mut operation = TerminalOperationGuard {
                association: self,
                pending: true,
            };
            let _writer_guard = tokio::time::timeout_at(deadline, self.writer_control_gate.lock())
                .await
                .map_err(|_| SctpError::SenderDrainTimeout)?;
            self.ensure_open()?;
            let result = self.wait_for_sender_dry_locked(deadline).await;
            if result.is_ok() {
                operation.pending = false;
            }
            result
        }

        async fn wait_for_sender_dry_locked(
            &self,
            deadline: tokio::time::Instant,
        ) -> Result<SctpSenderDrainOutcome, SctpError> {
            if tokio::time::Instant::now() >= deadline {
                return Err(SctpError::SenderDrainTimeout);
            }
            let receiver = self.sender_drain.prepare_wait()?;
            // Arm the guard before the syscall. Linux can install the event
            // subscription and then fail while allocating the immediate dry
            // notification, so every reported error is an indeterminate state
            // that must disable best-effort and physically close on drop.
            let mut subscription = SenderDrySubscription {
                association: self,
                armed: true,
            };
            self.socket
                .fd
                .with_fd(|fd| {
                    opc_libsctp_sys::set_event(
                        fd,
                        0,
                        opc_libsctp_sys::SCTP_SENDER_DRY_EVENT_NOTIFICATION,
                        true,
                    )
                })
                .map_err(|source| sender_dry_io_err("enable_sender_dry_event", source))?;
            let result =
                SctpSenderDrainTracker::wait_for_dry_or_shutdown_until(receiver, deadline).await;
            match result {
                Ok(outcome) => {
                    subscription.disarm()?;
                    Ok(outcome)
                }
                Err(SctpError::PeerShutdownDuringDrain) => {
                    subscription.disarm()?;
                    self.terminal_close();
                    Err(SctpError::PeerShutdownDuringDrain)
                }
                Err(error) => Err(error),
            }
        }

        fn ensure_open(&self) -> Result<(), SctpError> {
            if self.socket.is_open() {
                Ok(())
            } else {
                Err(SctpError::Closed)
            }
        }

        fn ensure_authentication_configured(&self) -> Result<(), SctpError> {
            if self.authentication.is_some() {
                Ok(())
            } else {
                Err(SctpError::UnsupportedFeature {
                    feature: "association_authentication_not_configured",
                })
            }
        }

        fn terminal_close(&self) {
            let _ = self.socket.fd.with_fd(opc_libsctp_sys::shutdown_both);
            self.mark_terminal();
        }

        fn mark_terminal(&self) {
            self.socket.mark_closed();
            self.sender_drain.mark_closed();
            let _ = self.auth_events.send(AuthLifecycleSignal::Closed);
        }

        fn record_auth_event(&self, event: SctpEvent) {
            let SctpEvent::Authentication {
                key_id, indication, ..
            } = event
            else {
                return;
            };
            match indication {
                SctpAuthenticationIndication::FreeKey => {
                    let mut keys = self.lock_auth_keys();
                    if keys.get(&key_id) == Some(&AuthKeyLifecycle::DeactivationPending) {
                        keys.insert(key_id, AuthKeyLifecycle::Deactivated);
                    }
                    drop(keys);
                    let _ = self.auth_events.send(AuthLifecycleSignal::FreeKey(key_id));
                }
                SctpAuthenticationIndication::NoAuthentication => {
                    let _ = self.auth_events.send(AuthLifecycleSignal::NoAuthentication);
                    self.terminal_close();
                }
                SctpAuthenticationIndication::NewKey | SctpAuthenticationIndication::Unknown(_) => {
                }
            }
        }

        fn lock_auth_keys(&self) -> std::sync::MutexGuard<'_, BTreeMap<u16, AuthKeyLifecycle>> {
            match self.auth_keys.lock() {
                Ok(keys) => keys,
                Err(poisoned) => poisoned.into_inner(),
            }
        }

        async fn wait_for_auth_key_free_until(
            &self,
            key_id: u16,
            deadline: tokio::time::Instant,
            events: &mut tokio::sync::broadcast::Receiver<AuthLifecycleSignal>,
        ) -> Result<(), SctpError> {
            loop {
                if tokio::time::Instant::now() >= deadline {
                    return Err(SctpError::AuthKeyRetirementTimeout);
                }
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(deadline) => {
                        return Err(SctpError::AuthKeyRetirementTimeout);
                    }
                    event = events.recv() => {
                        match event {
                            Ok(AuthLifecycleSignal::FreeKey(free_key_id))
                                if free_key_id == key_id => return Ok(()),
                            Ok(AuthLifecycleSignal::FreeKey(_)) => {}
                            Ok(AuthLifecycleSignal::NoAuthentication) => {
                                return Err(SctpError::PeerAuthenticationUnavailable)
                            }
                            Ok(AuthLifecycleSignal::Closed) => return Err(SctpError::Closed),
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                return Err(SctpError::AuthEventQueueOverflow)
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                return Err(SctpError::Closed)
                            }
                        }
                    }
                }
            }
        }

        pub fn health(&self) -> SctpHealth {
            SctpHealth {
                platform_supported: true,
                socket_open: self.socket.is_open(),
                mode: self.mode,
            }
        }

        pub fn peer_path_health(&self) -> Vec<SctpPathHealth> {
            self.peer_paths.snapshot()
        }

        pub fn set_primary_peer_path(&self, peer_addr: SocketAddr) -> Result<(), SctpError> {
            set_primary_path_serialized(
                &self.path_control_gate,
                &self.peer_paths,
                peer_addr,
                || {
                    self.socket
                        .fd
                        .with_fd(|fd| opc_libsctp_sys::peer_addresses(fd, 0))
                        .map_err(|source| io_err("peer_addresses", source))
                },
                |canonical_peer_addr| {
                    self.socket
                        .fd
                        .with_fd(|fd| {
                            opc_libsctp_sys::set_primary_peer_address(fd, 0, &canonical_peer_addr)
                        })
                        .map_err(|source| {
                            path_control_io_err(
                                "set_primary_peer_address",
                                "primary_path_selection",
                                source,
                            )
                        })
                },
            )
        }

        pub fn metrics(&self) -> SctpMetricsSnapshot {
            self.socket.metrics.snapshot()
        }

        pub fn local_addresses(&self) -> Result<Vec<SocketAddr>, SctpError> {
            self.socket
                .fd
                .with_fd(|fd| opc_libsctp_sys::local_addresses(fd, 0))
                .map_err(|source| io_err("local_addresses", source))
        }

        pub fn peer_addresses(&self) -> Result<Vec<SocketAddr>, SctpError> {
            self.socket
                .fd
                .with_fd(|fd| opc_libsctp_sys::peer_addresses(fd, 0))
                .map_err(|source| io_err("peer_addresses", source))
        }
    }

    struct SenderDrySubscription<'a> {
        association: &'a Association,
        armed: bool,
    }

    impl SenderDrySubscription<'_> {
        fn disarm(&mut self) -> Result<(), SctpError> {
            self.association
                .socket
                .fd
                .with_fd(|fd| {
                    opc_libsctp_sys::set_event(
                        fd,
                        0,
                        opc_libsctp_sys::SCTP_SENDER_DRY_EVENT_NOTIFICATION,
                        false,
                    )
                })
                .map_err(|source| sender_dry_io_err("disable_sender_dry_event", source))?;
            self.association.sender_drain.reset_idle();
            self.armed = false;
            Ok(())
        }
    }

    impl Drop for SenderDrySubscription<'_> {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let _ = self.association.socket.fd.with_fd(|fd| {
                opc_libsctp_sys::set_event(
                    fd,
                    0,
                    opc_libsctp_sys::SCTP_SENDER_DRY_EVENT_NOTIFICATION,
                    false,
                )
            });
            self.association.terminal_close();
        }
    }

    struct AuthRetirementGuard<'a> {
        association: &'a Association,
        pending: bool,
    }

    impl Drop for AuthRetirementGuard<'_> {
        fn drop(&mut self) {
            if self.pending {
                self.association.terminal_close();
            }
        }
    }

    struct TerminalOperationGuard<'a> {
        association: &'a Association,
        pending: bool,
    }

    impl Drop for TerminalOperationGuard<'_> {
        fn drop(&mut self) {
            if self.pending {
                self.association.terminal_close();
            }
        }
    }

    impl SctpSocket {
        async fn send(&self, message: OutboundMessage) -> Result<usize, SctpError> {
            let info = sys_send_info(&message);
            let sent = self
                .fd
                .io(Interest::WRITABLE, |fd| {
                    opc_libsctp_sys::send_msg(fd, &message.payload, info)
                })
                .await
                .map_err(|source| io_err("send_ready", source))?;
            match sent {
                Ok(bytes) => {
                    if bytes != message.payload.len() {
                        self.mark_closed();
                        self.metrics.record_io_error();
                        return Err(SctpError::ShortSend {
                            expected: message.payload.len(),
                            actual: bytes,
                        });
                    }
                    self.metrics.record_tx(bytes);
                    tracing::trace!(bytes, stream_id = message.stream_id, ppid = %message.ppid, "sctp message sent");
                    Ok(bytes)
                }
                Err(source) => {
                    self.mark_closed();
                    self.metrics.record_io_error();
                    Err(io_err("send", source))
                }
            }
        }

        async fn recv(&self) -> Result<InboundMessage, SctpError> {
            let message = match self.recv_owner.recv(self, self.max_message_bytes).await {
                Ok(message) => message,
                Err(failure) => {
                    if failure.close_socket {
                        self.mark_closed();
                        self.metrics.record_io_error();
                    }
                    return Err(failure.error);
                }
            };
            self.metrics.record_rx(message.payload.len());
            if message.notification {
                tracing::trace!(
                    bytes = message.payload.len(),
                    stream_id = message.stream_id,
                    ppid = %message.ppid,
                    notification = message.notification,
                    "sctp notification received"
                );
            } else {
                tracing::trace!(
                    bytes = message.payload.len(),
                    stream_id = message.stream_id,
                    ppid = %message.ppid,
                    notification = message.notification,
                    "sctp message received"
                );
            }
            Ok(message)
        }

        async fn recv_buffered(&self) -> Result<Option<InboundMessage>, SctpError> {
            match self
                .recv_owner
                .recv(&BufferedChunks(self), self.max_message_bytes)
                .await
            {
                Ok(message) => {
                    self.metrics.record_rx(message.payload.len());
                    Ok(Some(message))
                }
                Err(ReceiveFailure {
                    error: SctpError::Io { source, .. },
                    close_socket: false,
                }) if source.kind() == io::ErrorKind::WouldBlock => {
                    let partial = self
                        .recv_owner
                        .lock_state()
                        .accumulator
                        .as_ref()
                        .is_some_and(|v| v.first_received.is_some());
                    if partial {
                        self.recv().await.map(Some)
                    } else {
                        Ok(None)
                    }
                }
                Err(failure) => {
                    if failure.close_socket {
                        self.mark_closed();
                        self.metrics.record_io_error();
                    }
                    Err(failure.error)
                }
            }
        }

        fn is_open(&self) -> bool {
            !self.closed.load(Ordering::Relaxed)
        }

        fn mark_closed(&self) {
            self.closed.store(true, Ordering::Relaxed);
            self.recv_owner.close();
        }
    }

    impl ReceiveChunkSource for SctpSocket {
        #[allow(
            clippy::manual_async_fn,
            reason = "the private source contract must preserve a Send receive future"
        )]
        fn recv_chunk<'a>(
            &'a self,
            buffer: &'a mut [u8],
        ) -> impl std::future::Future<Output = Result<opc_libsctp_sys::Received, ReceiveFailure>>
               + Send
               + 'a {
            async move {
                self.fd
                    .io(Interest::READABLE, |fd| {
                        opc_libsctp_sys::recv_msg(fd, buffer)
                    })
                    .await
                    .map_err(|source| {
                        ReceiveFailure::preserve_socket(io_err("recv_ready", source))
                    })?
                    .map_err(|source| ReceiveFailure::close_socket(io_err("recv", source)))
            }
        }
    }

    struct BufferedChunks<'a>(&'a SctpSocket);

    impl ReceiveChunkSource for BufferedChunks<'_> {
        fn recv_chunk<'a>(
            &'a self,
            buffer: &'a mut [u8],
        ) -> impl std::future::Future<Output = Result<opc_libsctp_sys::Received, ReceiveFailure>>
               + Send
               + 'a {
            std::future::ready(loop {
                match self
                    .0
                    .fd
                    .with_fd(|fd| opc_libsctp_sys::recv_msg(fd, buffer))
                {
                    Ok(received) => break Ok(received),
                    Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
                    Err(source) if source.kind() == io::ErrorKind::WouldBlock => {
                        break Err(ReceiveFailure::preserve_socket(io_err(
                            "recv_buffered",
                            source,
                        )));
                    }
                    Err(source) => {
                        break Err(ReceiveFailure::close_socket(io_err(
                            "recv_buffered",
                            source,
                        )))
                    }
                }
            })
        }
    }

    fn apply_stream_reconfiguration_on_fd(
        fd: std::os::fd::BorrowedFd<'_>,
        stream_reconfig: SctpStreamReconfigPolicy,
    ) -> Result<(), SctpError> {
        opc_libsctp_sys::set_stream_reset_config(fd, 0, sys_stream_reset_config(stream_reconfig))
            .map_err(|source| {
            path_control_io_err("set_stream_reset_config", "stream_reconfiguration", source)
        })?;
        if stream_reconfig.is_enabled() {
            for kind in [
                opc_libsctp_sys::SCTP_STREAM_RESET_EVENT_NOTIFICATION,
                opc_libsctp_sys::SCTP_ASSOC_RESET_EVENT_NOTIFICATION,
                opc_libsctp_sys::SCTP_STREAM_CHANGE_EVENT_NOTIFICATION,
            ] {
                opc_libsctp_sys::set_event(fd, 0, kind, true).map_err(|source| {
                    path_control_io_err(
                        "enable_stream_reconfiguration_events",
                        "stream_reconfiguration",
                        source,
                    )
                })?;
            }
        }
        Ok(())
    }

    fn configure_fd(
        fd: std::os::fd::BorrowedFd<'_>,
        init: InitConfig,
        nodelay: bool,
        rto: RtoConfig,
        heartbeat: HeartbeatConfig,
        stream_reconfig: SctpStreamReconfigPolicy,
        authentication: Option<SctpAuthenticationConfig>,
    ) -> Result<(), SctpError> {
        if let Some(authentication) = authentication {
            opc_libsctp_sys::set_authentication_enabled(fd, true)
                .map_err(|source| auth_io_err("enable_authentication", source))?;
            if authentication.prefer_sha256 {
                opc_libsctp_sys::set_hmac_identifiers(fd, &[3, 1])
                    .map_err(|source| auth_io_err("set_hmac_identifiers", source))?;
            }
            for chunk_type in authentication.chunk_types() {
                opc_libsctp_sys::require_authenticated_chunk(fd, chunk_type)
                    .map_err(|source| auth_io_err("require_authenticated_chunk", source))?;
            }
            require_local_authentication(fd, authentication)?;
        }
        opc_libsctp_sys::set_initmsg(fd, sys_init(init))
            .map_err(|source| io_err("set_initmsg", source))?;
        opc_libsctp_sys::set_nodelay(fd, nodelay)
            .map_err(|source| io_err("set_nodelay", source))?;
        opc_libsctp_sys::set_recv_rcvinfo(fd, true)
            .map_err(|source| io_err("set_recv_rcvinfo", source))?;
        let events = opc_libsctp_sys::EventSubscriptions {
            authentication: authentication.is_some(),
            // Existing ordinary associations retain their historical event
            // subscription. Authenticated associations arm sender-dry only
            // around an exclusive bounded operation so queued stale evidence
            // cannot authorize a key transition.
            sender_dry: authentication.is_none(),
            ..opc_libsctp_sys::EventSubscriptions::default()
        };
        opc_libsctp_sys::set_events(fd, events).map_err(|source| io_err("set_events", source))?;
        if stream_reconfig.is_enabled() {
            opc_libsctp_sys::set_reconfig_supported(fd, true).map_err(|source| {
                path_control_io_err("set_reconfig_supported", "stream_reconfiguration", source)
            })?;
            apply_stream_reconfiguration_on_fd(fd, stream_reconfig)?;
        }
        if rto != RtoConfig::default() {
            opc_libsctp_sys::set_rto_parameters(
                fd,
                opc_libsctp_sys::RtoParameters {
                    assoc_id: 0,
                    initial_ms: rto.initial_ms.and_then(std::num::NonZeroU32::new),
                    max_ms: rto.max_ms.and_then(std::num::NonZeroU32::new),
                    min_ms: rto.min_ms.and_then(std::num::NonZeroU32::new),
                },
            )
            .map_err(|source| path_control_io_err("set_rto_parameters", "path_tuning", source))?;
        }
        if heartbeat != HeartbeatConfig::default() {
            opc_libsctp_sys::set_peer_address_parameters(
                fd,
                opc_libsctp_sys::PeerAddressParameters {
                    assoc_id: 0,
                    peer_addr: None,
                    heartbeat_interval_ms: heartbeat.interval_ms,
                    path_max_retransmissions: heartbeat
                        .path_max_retrans
                        .and_then(std::num::NonZeroU16::new),
                },
            )
            .map_err(|source| {
                path_control_io_err("set_peer_address_parameters", "path_tuning", source)
            })?;
        }
        Ok(())
    }

    fn require_peer_authentication(
        fd: std::os::fd::BorrowedFd<'_>,
        authentication: SctpAuthenticationConfig,
    ) -> Result<(), SctpError> {
        match opc_libsctp_sys::peer_authentication_supported(fd, 0) {
            Ok(true) => Ok(()),
            Ok(false) => Err(SctpError::PeerAuthenticationUnavailable),
            Err(source) => Err(auth_io_err("peer_authentication_supported", source)),
        }?;
        let peer_chunks = opc_libsctp_sys::peer_authenticated_chunks(fd, 0)
            .map_err(|source| auth_io_err("peer_authenticated_chunks", source))?;
        validate_peer_authenticated_chunks(authentication, &peer_chunks)?;
        let local_chunks = opc_libsctp_sys::local_authenticated_chunks(fd, 0)
            .map_err(|source| auth_io_err("local_authenticated_chunks", source))?;
        // Linux accept creates a fresh endpoint; HMAC_IDENT there is not the
        // association's inherited HMAC list. That list was verified before listen.
        validate_local_authenticated_chunks(authentication, &local_chunks)
            .map_err(|source| auth_io_err("local_authenticated_chunks", source))
    }

    fn require_local_authentication(
        fd: std::os::fd::BorrowedFd<'_>,
        authentication: SctpAuthenticationConfig,
    ) -> Result<(), SctpError> {
        let chunks = opc_libsctp_sys::local_authenticated_chunks(fd, 0)
            .map_err(|source| auth_io_err("local_authenticated_chunks", source))?;
        let identifiers = opc_libsctp_sys::hmac_identifiers(fd)
            .map_err(|source| auth_io_err("hmac_identifiers", source))?;
        validate_local_authentication(authentication, &chunks, &identifiers)
            .map_err(|source| auth_io_err("authentication_readback", source))
    }

    pub(super) fn record_remote_submission_result(
        progress: &SctpConnectProgressHandle,
        result: Result<opc_libsctp_sys::ConnectStatus, SctpError>,
    ) -> Result<opc_libsctp_sys::ConnectStatus, SctpError> {
        progress.advance(SctpConnectStage::RemoteSetSubmitted);
        result
    }

    pub(super) fn record_connect_status(
        progress: &SctpConnectProgressHandle,
        status: opc_libsctp_sys::ConnectStatus,
    ) {
        progress.advance(match status {
            opc_libsctp_sys::ConnectStatus::Connected => SctpConnectStage::ConnectImmediateSuccess,
            opc_libsctp_sys::ConnectStatus::InProgress => SctpConnectStage::ConnectInProgress,
        });
    }

    pub(super) fn register_async_fd(fd: OwnedFd) -> Result<AsyncOwnedFd, SctpError> {
        AsyncOwnedFd::new(fd).map_err(|source| io_err("async_fd", source))
    }

    async fn wait_connected(
        fd: &AsyncOwnedFd,
        progress: &SctpConnectProgressHandle,
    ) -> Result<(), SctpError> {
        loop {
            let mut guard = fd
                .writable()
                .await
                .map_err(|source| io_err("connect_ready", source))?;
            progress.advance(SctpConnectStage::WritableObserved);
            match guard.try_io(|inner| opc_libsctp_sys::socket_error(inner.get_ref().as_fd())) {
                Ok(Ok(None)) => {
                    progress.advance(SctpConnectStage::SocketErrorChecked);
                    return Ok(());
                }
                Ok(Ok(Some(source))) => {
                    progress.advance(SctpConnectStage::SocketErrorChecked);
                    return Err(io_err("connect", source));
                }
                Ok(Err(source)) if source.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(source)) => {
                    return Err(io_err("connect", source));
                }
                Err(_would_block) => continue,
            }
        }
    }

    #[cfg(test)]
    pub(super) fn synthetic_authenticated_association_for_test(
        stream_reconfig: SctpStreamReconfigPolicy,
    ) -> (SctpAssociation, std::os::unix::net::UnixStream) {
        let (local, peer) = std::os::unix::net::UnixStream::pair().expect("socket pair");
        local.set_nonblocking(true).expect("nonblocking local");
        peer.set_nonblocking(true).expect("nonblocking peer");
        let async_fd = AsyncOwnedFd::new(local.into()).expect("async registration");
        let authentication = Some(SctpAuthenticationConfig::data());
        let (auth_events, _rx) = tokio::sync::broadcast::channel(16);
        let imp = Association {
            socket: Arc::new(SctpSocket {
                fd: SocketDescriptor::new(async_fd),
                max_message_bytes: 65_536,
                recv_owner: ReceiveOwner::new(),
                metrics: SctpMetrics::default(),
                closed: AtomicBool::new(false),
            }),
            mode: SctpMode::OneToOne,
            peer_paths: SctpPathTracker::new(&[]),
            recv_gate: tokio::sync::Mutex::new(()),
            path_control_gate: Mutex::new(()),
            writer_control_gate: tokio::sync::Mutex::new(()),
            sender_drain: SctpSenderDrainTracker::default(),
            auth_keys: auth_key_ledger(authentication),
            auth_events,
            authentication,
            user_data_observed: AtomicBool::new(false),
            stream_reconfig_enabled: AtomicBool::new(stream_reconfig.is_enabled()),
        };
        (SctpAssociation { imp: Arc::new(imp) }, peer)
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;

    #[derive(Debug)]
    pub struct Endpoint;

    #[derive(Debug)]
    pub struct Association;

    pub fn bind_endpoint(
        _config: SctpEndpointConfig,
        _authentication: Option<SctpAuthenticationConfig>,
    ) -> Result<Endpoint, SctpError> {
        Err(SctpError::UnsupportedPlatform)
    }

    pub async fn connect_association(
        _config: SctpConnectConfig,
        _authentication: Option<SctpAuthenticationConfig>,
        _progress: SctpConnectProgressHandle,
    ) -> Result<Association, SctpError> {
        Err(SctpError::UnsupportedPlatform)
    }

    impl Endpoint {
        pub async fn accept(&self) -> Result<Association, SctpError> {
            let _ = self;
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn send(&self, message: OutboundMessage) -> Result<usize, SctpError> {
            let _ = (self, message);
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn recv(&self) -> Result<InboundMessage, SctpError> {
            let _ = self;
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn health(&self) -> SctpHealth {
            let _ = self;
            SctpHealth {
                platform_supported: false,
                socket_open: false,
                mode: SctpMode::OneToOne,
            }
        }

        pub fn metrics(&self) -> SctpMetricsSnapshot {
            let _ = self;
            SctpMetricsSnapshot::default()
        }

        pub fn local_addresses(&self) -> Result<Vec<SocketAddr>, SctpError> {
            let _ = self;
            Err(SctpError::UnsupportedPlatform)
        }
    }

    impl Association {
        pub fn abort(&self) {
            let _ = self;
        }

        pub fn abort_on_wire(&self) -> Result<(), SctpError> {
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn recv_buffered(&self) -> Result<Option<InboundMessage>, SctpError> {
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn authenticates_data_chunks(&self) -> bool {
            let _ = self;
            false
        }

        pub fn local_authenticated_chunks(&self) -> Result<Vec<u8>, SctpError> {
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn max_message_bytes(&self) -> usize {
            let _ = self;
            0
        }

        pub fn enable_lifecycle_notifications(&self) -> Result<(), SctpError> {
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn has_stream_reconfiguration_enabled(&self) -> bool {
            let _ = self;
            false
        }

        pub fn stream_reconfiguration(&self) -> Result<SctpStreamReconfigPolicy, SctpError> {
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn set_stream_reconfiguration(
            &self,
            _policy: SctpStreamReconfigPolicy,
        ) -> Result<(), SctpError> {
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn reset_streams(
            &self,
            _direction: SctpStreamResetDirection,
            _streams: &[u16],
        ) -> Result<(), SctpError> {
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn reset_association_streams(&self) -> Result<(), SctpError> {
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn add_streams(
            &self,
            _inbound_streams: u16,
            _outbound_streams: u16,
        ) -> Result<(), SctpError> {
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn is_pristine_rfc6083_auth_state(&self) -> bool {
            let _ = self;
            false
        }

        pub async fn send(&self, message: OutboundMessage) -> Result<usize, SctpError> {
            let _ = (self, message);
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn recv(&self) -> Result<InboundMessage, SctpError> {
            let _ = self;
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn install_auth_key(&self, key: SctpAuthKey) -> Result<(), SctpError> {
            let _ = (self, key);
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn activate_auth_key(&self, key_id: SctpAuthKeyId) -> Result<(), SctpError> {
            let _ = (self, key_id);
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn retire_auth_key(
            &self,
            key_id: SctpAuthKeyId,
            timeout: Duration,
        ) -> Result<(), SctpError> {
            let _ = (self, key_id, timeout);
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn retire_initial_auth_key(&self, timeout: Duration) -> Result<(), SctpError> {
            let _ = (self, timeout);
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn delete_deactivated_auth_key(
            &self,
            key_id: SctpAuthKeyId,
        ) -> Result<(), SctpError> {
            let _ = (self, key_id);
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn delete_deactivated_initial_auth_key(&self) -> Result<(), SctpError> {
            let _ = self;
            Err(SctpError::UnsupportedPlatform)
        }

        pub async fn wait_for_sender_dry_or_shutdown(
            &self,
            timeout: Duration,
        ) -> Result<SctpSenderDrainOutcome, SctpError> {
            let _ = (self, timeout);
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn health(&self) -> SctpHealth {
            let _ = self;
            SctpHealth {
                platform_supported: false,
                socket_open: false,
                mode: SctpMode::OneToOne,
            }
        }

        pub fn peer_path_health(&self) -> Vec<SctpPathHealth> {
            let _ = self;
            Vec::new()
        }

        pub fn set_primary_peer_path(&self, peer_addr: SocketAddr) -> Result<(), SctpError> {
            let _ = (self, peer_addr);
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn metrics(&self) -> SctpMetricsSnapshot {
            let _ = self;
            SctpMetricsSnapshot::default()
        }

        pub fn local_addresses(&self) -> Result<Vec<SocketAddr>, SctpError> {
            let _ = self;
            Err(SctpError::UnsupportedPlatform)
        }

        pub fn peer_addresses(&self) -> Result<Vec<SocketAddr>, SctpError> {
            let _ = self;
            Err(SctpError::UnsupportedPlatform)
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod receive_resume_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn diameter_peer() -> DiameterSctpPeer {
        DiameterSctpPeer::new_unprotected("127.0.0.1:3868".parse().unwrap())
    }

    fn diameter_inbound(ppid: PayloadProtocolIdentifier) -> InboundMessage {
        InboundMessage {
            payload: Bytes::from_static(b"diameter"),
            stream_id: DIAMETER_DEFAULT_STREAM_ID,
            ppid,
            order: DeliveryOrder::Ordered,
            assoc_id: 7,
            notification: false,
            event: None,
            truncated: false,
            control_truncated: false,
        }
    }

    fn reserved_diameter_dtls_ppid() -> PayloadProtocolIdentifier {
        PayloadProtocolIdentifier::new(47)
    }

    fn push_u16_ne(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_ne_bytes());
    }

    fn push_u32_ne(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_ne_bytes());
    }

    fn push_i32_ne(out: &mut Vec<u8>, value: i32) {
        out.extend_from_slice(&value.to_ne_bytes());
    }

    fn peer_addr_change_notification(
        peer_addr: SocketAddr,
        state: i32,
        error: i32,
        assoc_id: i32,
    ) -> Vec<u8> {
        let mut payload = Vec::with_capacity(SCTP_PEER_ADDR_CHANGE_BYTES);
        push_u16_ne(
            &mut payload,
            opc_libsctp_sys::SCTP_PEER_ADDR_CHANGE_NOTIFICATION,
        );
        push_u16_ne(&mut payload, 0);
        push_u32_ne(&mut payload, SCTP_PEER_ADDR_CHANGE_BYTES as u32);
        let mut storage = [0_u8; 128];
        match peer_addr {
            SocketAddr::V4(addr) => {
                storage[0..2].copy_from_slice(&2_u16.to_ne_bytes());
                storage[2..4].copy_from_slice(&addr.port().to_be_bytes());
                storage[4..8].copy_from_slice(&addr.ip().octets());
            }
            SocketAddr::V6(addr) => {
                storage[0..2].copy_from_slice(&10_u16.to_ne_bytes());
                storage[2..4].copy_from_slice(&addr.port().to_be_bytes());
                storage[4..8].copy_from_slice(&addr.flowinfo().to_be_bytes());
                storage[8..24].copy_from_slice(&addr.ip().octets());
                storage[24..28].copy_from_slice(&addr.scope_id().to_ne_bytes());
            }
        }
        payload.extend_from_slice(&storage);
        push_i32_ne(&mut payload, state);
        push_i32_ne(&mut payload, error);
        push_i32_ne(&mut payload, assoc_id);
        payload
    }

    fn sender_dry_notification(assoc_id: i32) -> Vec<u8> {
        let mut payload = Vec::with_capacity(SCTP_SENDER_DRY_EVENT_BYTES);
        push_u16_ne(
            &mut payload,
            opc_libsctp_sys::SCTP_SENDER_DRY_EVENT_NOTIFICATION,
        );
        push_u16_ne(&mut payload, 0);
        push_u32_ne(&mut payload, SCTP_SENDER_DRY_EVENT_BYTES as u32);
        push_i32_ne(&mut payload, assoc_id);
        payload
    }

    #[cfg(target_os = "linux")]
    fn synthetic_received(
        bytes: usize,
        stream_id: u16,
        ppid: PayloadProtocolIdentifier,
        assoc_id: i32,
        flags: opc_libsctp_sys::RecvFlags,
    ) -> opc_libsctp_sys::Received {
        opc_libsctp_sys::Received {
            bytes,
            info: (!flags.notification).then_some(opc_libsctp_sys::RecvInfo {
                stream_id,
                ssn: 0,
                flags: 0,
                ppid_network_order: ppid.to_network_order(),
                tsn: 0,
                cumulative_tsn: 0,
                context: 0,
                assoc_id,
            }),
            flags,
        }
    }

    #[cfg(target_os = "linux")]
    fn synthetic_recv_flags(
        notification: bool,
        end_of_record: bool,
        payload_truncated: bool,
        control_truncated: bool,
    ) -> opc_libsctp_sys::RecvFlags {
        opc_libsctp_sys::RecvFlags {
            notification,
            end_of_record,
            payload_truncated,
            control_truncated,
        }
    }

    #[cfg(target_os = "linux")]
    struct RepeatingSmallReceiveSource {
        marker: std::sync::atomic::AtomicU8,
    }

    #[cfg(target_os = "linux")]
    impl RepeatingSmallReceiveSource {
        fn new() -> Self {
            Self {
                marker: std::sync::atomic::AtomicU8::new(0),
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl ReceiveChunkSource for RepeatingSmallReceiveSource {
        #[allow(
            clippy::manual_async_fn,
            reason = "the private source contract must preserve a Send receive future"
        )]
        fn recv_chunk<'a>(
            &'a self,
            buffer: &'a mut [u8],
        ) -> impl std::future::Future<Output = Result<opc_libsctp_sys::Received, ReceiveFailure>>
               + Send
               + 'a {
            async move {
                let payload = buffer.get_mut(..37).ok_or_else(|| {
                    ReceiveFailure::close_socket(io_err(
                        "synthetic_recv",
                        io::Error::new(io::ErrorKind::InvalidData, "synthetic receive buffer"),
                    ))
                })?;
                payload.fill(self.marker.fetch_add(1, Ordering::Relaxed));
                Ok(synthetic_received(
                    payload.len(),
                    1,
                    DIAMETER_SCTP_PPID,
                    1,
                    synthetic_recv_flags(false, true, false, false),
                ))
            }
        }
    }

    fn authentication_notification(
        key_id: u16,
        alternate_key_id: u16,
        indication: u32,
        assoc_id: i32,
    ) -> Vec<u8> {
        let mut payload = Vec::with_capacity(SCTP_AUTHENTICATION_EVENT_BYTES);
        push_u16_ne(
            &mut payload,
            opc_libsctp_sys::SCTP_AUTHENTICATION_EVENT_NOTIFICATION,
        );
        push_u16_ne(&mut payload, 0);
        push_u32_ne(&mut payload, SCTP_AUTHENTICATION_EVENT_BYTES as u32);
        push_u16_ne(&mut payload, key_id);
        push_u16_ne(&mut payload, alternate_key_id);
        push_u32_ne(&mut payload, indication);
        push_i32_ne(&mut payload, assoc_id);
        payload
    }

    #[test]
    fn connect_progress_is_monotonic_and_redaction_safe() {
        let progress = SctpConnectProgressHandle::new();
        assert_eq!(
            progress.snapshot(),
            SctpConnectProgressSnapshot {
                stage: SctpConnectStage::NotStarted,
            }
        );

        progress.advance(SctpConnectStage::RemoteSetSubmitted);
        progress.advance(SctpConnectStage::OptionsApplied);
        progress.advance(SctpConnectStage::Established);
        progress.advance(SctpConnectStage::ConnectInProgress);

        assert_eq!(progress.snapshot().stage, SctpConnectStage::Established);
        assert_eq!(progress.snapshot().stage.as_str(), "established");
        let debug = format!("{progress:?}");
        assert!(!debug.contains("127.0.0.1"));
        assert!(!debug.contains("errno"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn connect_progress_records_immediate_submission_error_and_status_before_registration() {
        let error_progress = SctpConnectProgressHandle::new();
        let error = platform::record_remote_submission_result(
            &error_progress,
            Err(SctpError::UnsupportedFeature {
                feature: "test_connect_submission",
            }),
        )
        .unwrap_err();
        assert!(matches!(error, SctpError::UnsupportedFeature { .. }));
        assert_eq!(
            error_progress.snapshot().stage,
            SctpConnectStage::RemoteSetSubmitted
        );

        let registration_progress = SctpConnectProgressHandle::new();
        platform::record_connect_status(
            &registration_progress,
            opc_libsctp_sys::ConnectStatus::Connected,
        );
        let fd: OwnedFd = std::fs::File::open("/dev/null")
            .expect("open inert registration-failure descriptor")
            .into();
        assert!(matches!(
            platform::register_async_fd(fd),
            Err(SctpError::Io {
                operation: "async_fd",
                ..
            })
        ));
        assert_eq!(
            registration_progress.snapshot().stage,
            SctpConnectStage::ConnectImmediateSuccess
        );

        let pending_progress = SctpConnectProgressHandle::new();
        platform::record_connect_status(
            &pending_progress,
            opc_libsctp_sys::ConnectStatus::InProgress,
        );
        assert_eq!(
            pending_progress.snapshot().stage,
            SctpConnectStage::ConnectInProgress
        );
    }

    #[tokio::test]
    async fn connect_progress_preserves_handle_for_immediate_typed_config_error() {
        let mut config = SctpConnectConfig::new("127.0.0.1:3868".parse().unwrap());
        config.remote_addrs.clear();
        let (progress, connect) = SctpAssociation::connect_with_progress(config);

        assert!(matches!(
            connect.await,
            Err(SctpError::InvalidConfig {
                field: "remote_addrs",
                ..
            })
        ));
        assert_eq!(progress.snapshot().stage, SctpConnectStage::NotStarted);
    }

    #[test]
    fn authentication_config_requires_data_and_optionally_forward_tsn() {
        assert_eq!(
            SctpAuthenticationConfig::default()
                .chunk_types()
                .collect::<Vec<_>>(),
            vec![SCTP_DATA_CHUNK_TYPE]
        );
        assert_eq!(
            SctpAuthenticationConfig::data()
                .with_forward_tsn()
                .chunk_types()
                .collect::<Vec<_>>(),
            vec![SCTP_DATA_CHUNK_TYPE, SCTP_FORWARD_TSN_CHUNK_TYPE]
        );
    }

    #[test]
    fn peer_authentication_must_cover_every_configured_chunk() {
        assert!(validate_peer_authenticated_chunks(
            SctpAuthenticationConfig::data(),
            &[SCTP_DATA_CHUNK_TYPE]
        )
        .is_ok());
        assert!(matches!(
            validate_peer_authenticated_chunks(SctpAuthenticationConfig::data(), &[]),
            Err(SctpError::PeerAuthenticationChunkUnavailable {
                chunk_type: SCTP_DATA_CHUNK_TYPE
            })
        ));
        assert!(matches!(
            validate_peer_authenticated_chunks(
                SctpAuthenticationConfig::data().with_forward_tsn(),
                &[SCTP_DATA_CHUNK_TYPE]
            ),
            Err(SctpError::PeerAuthenticationChunkUnavailable {
                chunk_type: SCTP_FORWARD_TSN_CHUNK_TYPE
            })
        ));
        assert!(validate_peer_authenticated_chunks(
            SctpAuthenticationConfig::data().with_forward_tsn(),
            &[SCTP_FORWARD_TSN_CHUNK_TYPE, SCTP_DATA_CHUNK_TYPE]
        )
        .is_ok());
    }

    #[test]
    fn local_authentication_readback_requires_chunks_and_exact_requested_hmac_order() {
        let ordinary = SctpAuthenticationConfig::data();
        let preferred = ordinary.with_forward_tsn().with_sha256_preference();
        assert!(validate_local_authentication(ordinary, &[0], &[1]).is_ok());
        assert!(validate_local_authentication(preferred, &[0, 192], &[3, 1]).is_ok());
        assert!(validate_local_authentication(preferred, &[192, 0, 193], &[3, 1]).is_ok());
        for chunks in [&[][..], &[0], &[192]] {
            assert_eq!(
                validate_local_authentication(preferred, chunks, &[3, 1])
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        for hmac in [&[][..], &[1], &[1, 3], &[3]] {
            assert_eq!(
                validate_local_authentication(preferred, &[0, 192], hmac)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn notification_receive_capacity_is_independent_of_payload_cap() {
        assert_eq!(
            sctp_recv_chunk_capacity(1),
            MIN_SCTP_NOTIFICATION_RECV_BYTES
        );
        assert_eq!(
            sctp_recv_chunk_capacity(SCTP_RECV_CHUNK_BYTES * 2),
            SCTP_RECV_CHUNK_BYTES
        );
    }

    #[test]
    fn public_receive_futures_remain_send() {
        fn assert_send<T: Send>(_: T) {}
        fn endpoint(endpoint: &SctpEndpoint) {
            assert_send(endpoint.recv());
        }
        fn association(association: &SctpAssociation) {
            assert_send(association.recv());
        }
        fn receive_half(receive_half: &mut SctpAssociationReceiveHalf) {
            assert_send(receive_half.recv());
        }

        let _ = endpoint as fn(&SctpEndpoint);
        let _ = association as fn(&SctpAssociation);
        let _ = receive_half as fn(&mut SctpAssociationReceiveHalf);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn security_key_ownership_received_payload_keeps_its_zeroizing_owner() {
        for payload in [vec![0xab; 32], b"ngap-without-key".to_vec()] {
            let mut accumulator = ReceiveAccumulator::new(1024);
            let message = accumulator
                .push(
                    synthetic_received(
                        payload.len(),
                        1,
                        NGAP_PPID,
                        7,
                        synthetic_recv_flags(false, true, false, false),
                    ),
                    &payload,
                )
                .unwrap()
                .unwrap();
            assert_eq!(message.payload.as_ref(), payload.as_slice());
            // An owner-backed Bytes cannot shed its wiping destructor by
            // becoming an ordinary uniquely-owned BytesMut.
            assert!(message.payload.try_into_mut().is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn security_key_ownership_sctp_and_n2_handoff_wipe_the_last_payload_owner() {
        for payload in [vec![0xab; 32], b"ngap-without-key".to_vec()] {
            receive_payload::audit::take();
            let mut accumulator = ReceiveAccumulator::new(1024);
            let message = accumulator
                .push(
                    synthetic_received(
                        payload.len(),
                        1,
                        NGAP_PPID,
                        7,
                        synthetic_recv_flags(false, true, false, false),
                    ),
                    &payload,
                )
                .unwrap()
                .unwrap();
            receive_payload::audit::take();
            let pointer = message.payload.as_ptr() as usize;
            let n2::N2Inbound::Payload(admitted) = n2::UnprotectedN2Profile::new(1024)
                .unwrap()
                .admit(message)
                .unwrap()
            else {
                panic!("DATA payload");
            };
            let bytes = admitted.into_payload();
            let retained = bytes.clone();
            drop(bytes);
            assert!(receive_payload::audit::take().is_empty());
            assert_eq!(retained.as_ref(), payload.as_slice());
            drop(retained);
            assert_eq!(
                receive_payload::audit::take(),
                vec![(pointer, payload.len(), true)]
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn security_key_ownership_partial_receive_growth_and_rejection_wipe_storage() {
        receive_payload::audit::take();
        let mut accumulator = ReceiveAccumulator::new(128);
        let first = [0xab; 32];
        assert!(accumulator
            .push(
                synthetic_received(
                    32,
                    1,
                    NGAP_PPID,
                    7,
                    synthetic_recv_flags(false, false, false, false)
                ),
                &first,
            )
            .unwrap()
            .is_none());
        let old_pointer = accumulator.payload.as_ref().as_ptr() as usize;
        receive_payload::audit::take();
        let message = accumulator
            .push(
                synthetic_received(
                    64,
                    1,
                    NGAP_PPID,
                    7,
                    synthetic_recv_flags(false, true, false, false),
                ),
                &[0xcd; 64],
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            receive_payload::audit::take(),
            vec![(old_pointer, 32, true)]
        );
        let pointer = message.payload.as_ptr() as usize;
        assert!(n2::UnprotectedN2Profile::new(32)
            .unwrap()
            .admit(message)
            .is_err());
        assert_eq!(receive_payload::audit::take(), vec![(pointer, 96, true)]);

        let mut partial = ReceiveAccumulator::new(128);
        assert!(partial
            .push(
                synthetic_received(
                    32,
                    1,
                    NGAP_PPID,
                    7,
                    synthetic_recv_flags(false, false, false, false)
                ),
                &first,
            )
            .unwrap()
            .is_none());
        let pointer = partial.payload.as_ref().as_ptr() as usize;
        receive_payload::audit::take();
        drop(partial);
        assert_eq!(receive_payload::audit::take(), vec![(pointer, 32, true)]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receive_scratch_reuses_one_allocation_and_zeroizes_long_then_short() {
        let allocations_before = ReceiveScratch::allocation_count_for_current_test_thread();
        let mut scratch = ReceiveScratch::new();
        let expected_allocations = allocations_before.saturating_add(1);
        assert_eq!(
            ReceiveScratch::allocation_count_for_current_test_thread(),
            expected_allocations
        );
        let allocation = scratch.allocation_address();
        let long = vec![0xA5; 32 * 1024];
        scratch
            .chunk_mut(long.len())
            .expect("long chunk fits")
            .copy_from_slice(&long);
        let mut long_accumulator = ReceiveAccumulator::new(long.len());
        let long_prefix = scratch
            .written_prefix(long.len(), long.len())
            .expect("kernel length fits");
        let long_message = long_accumulator
            .push(
                synthetic_received(
                    long.len(),
                    7,
                    DIAMETER_SCTP_PPID,
                    11,
                    synthetic_recv_flags(false, true, false, false),
                ),
                long_prefix.as_slice(),
            )
            .expect("long chunk assembles")
            .expect("long message completes");
        drop(long_prefix);

        assert_eq!(long_message.payload.as_ref(), long.as_slice());
        assert_eq!(scratch.allocation_address(), allocation);
        assert!(scratch.is_zeroed());

        let short = [0x11, 0x22, 0x33];
        scratch
            .chunk_mut(short.len())
            .expect("short chunk fits")
            .copy_from_slice(&short);
        let mut short_accumulator = ReceiveAccumulator::new(short.len());
        let short_prefix = scratch
            .written_prefix(short.len(), short.len())
            .expect("kernel length fits");
        let short_message = short_accumulator
            .push(
                synthetic_received(
                    short.len(),
                    8,
                    NGAP_PPID,
                    12,
                    synthetic_recv_flags(false, true, false, false),
                ),
                short_prefix.as_slice(),
            )
            .expect("short chunk assembles")
            .expect("short message completes");
        drop(short_prefix);

        assert_eq!(short_message.payload.as_ref(), short.as_slice());
        assert_eq!(long_message.payload.as_ref(), long.as_slice());
        assert_eq!(scratch.allocation_address(), allocation);
        assert!(scratch.is_zeroed());
        let debug = format!("{scratch:?}");
        assert_eq!(debug, "ReceiveScratch { .. }");
        assert!(!debug.contains("65536"));
        assert!(!debug.contains("165"));
        assert_eq!(scratch.allocation_address(), allocation);
        assert_eq!(
            ReceiveScratch::allocation_count_for_current_test_thread(),
            expected_allocations
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn production_receive_path_reuses_socket_scratch_for_steady_state_messages() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime");
        let allocations_before = ReceiveScratch::allocation_count_for_current_test_thread();
        let owner = ReceiveOwner::new();
        let expected_scratch_allocations = allocations_before.saturating_add(1);
        assert_eq!(
            ReceiveScratch::allocation_count_for_current_test_thread(),
            expected_scratch_allocations
        );
        let source = RepeatingSmallReceiveSource::new();

        // Warm the current-thread runtime and the exact production record
        // assembly path before measuring its steady state.
        let warmup = runtime
            .block_on(owner.recv(&source, SCTP_RECV_CHUNK_BYTES))
            .expect("warmup receive");
        assert_eq!(warmup.payload.len(), 37);
        drop(warmup);

        let allocations = allocation_counter::measure(|| {
            runtime.block_on(async {
                for _ in 0..64 {
                    let message = owner
                        .recv(&source, SCTP_RECV_CHUNK_BYTES)
                        .await
                        .expect("steady-state receive");
                    assert_eq!(message.payload.len(), 37);
                    assert!(message
                        .payload
                        .iter()
                        .all(|byte| *byte == message.payload[0]));
                }
            });
        });

        // The returned 37-byte owned payloads allocate by design. The entire
        // measured path must nevertheless allocate less than one receive
        // scratch region; this deterministically fails if a fresh 64 KiB
        // temporary is added to the production loop.
        assert!(
            allocations.bytes_total < SCTP_RECV_CHUNK_BYTES as u64,
            "steady-state receive allocated {} bytes",
            allocations.bytes_total
        );
        assert_eq!(
            ReceiveScratch::allocation_count_for_current_test_thread(),
            expected_scratch_allocations
        );
        let scratch = runtime.block_on(owner.scratch.lock());
        assert!(scratch.is_zeroed());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reusable_scratch_preserves_notification_data_interleave_and_small_cap() {
        let mut scratch = ReceiveScratch::new();
        let notification = sender_dry_notification(29);
        scratch
            .chunk_mut(notification.len())
            .expect("notification fits")
            .copy_from_slice(&notification);
        let mut notification_accumulator = ReceiveAccumulator::new(1);
        let notification_prefix = scratch
            .written_prefix(notification.len(), notification.len())
            .expect("notification length fits");
        let notification_message = notification_accumulator
            .push(
                synthetic_received(
                    notification.len(),
                    0,
                    PayloadProtocolIdentifier::new(0),
                    0,
                    synthetic_recv_flags(true, true, false, false),
                ),
                notification_prefix.as_slice(),
            )
            .expect("notification assembles above data cap")
            .expect("notification completes");
        drop(notification_prefix);

        assert!(notification_message.notification);
        assert!(matches!(
            notification_message.event,
            Some(SctpEvent::SenderDry { assoc_id: 29 })
        ));
        assert!(scratch.is_zeroed());

        scratch
            .chunk_mut(1)
            .expect("data byte fits")
            .copy_from_slice(b"x");
        let mut data_accumulator = ReceiveAccumulator::new(1);
        let data_prefix = scratch.written_prefix(1, 1).expect("data length fits");
        let data_message = data_accumulator
            .push(
                synthetic_received(
                    1,
                    4,
                    DIAMETER_SCTP_PPID,
                    29,
                    synthetic_recv_flags(false, true, false, false),
                ),
                data_prefix.as_slice(),
            )
            .expect("data assembles")
            .expect("data completes");
        drop(data_prefix);

        assert_eq!(data_message.payload, Bytes::from_static(b"x"));
        assert_eq!(data_message.stream_id, 4);
        assert_eq!(data_message.ppid, DIAMETER_SCTP_PPID);
        assert_eq!(data_message.assoc_id, 29);
        assert!(scratch.is_zeroed());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reusable_scratch_reassembles_multichunk_and_zeroizes_cap_failures() {
        let mut scratch = ReceiveScratch::new();
        let first_len = SCTP_RECV_CHUNK_BYTES;
        scratch
            .chunk_mut(first_len)
            .expect("first chunk fits")
            .fill(0x41);
        let mut accumulator = ReceiveAccumulator::new(first_len + 17);
        let first_prefix = scratch
            .written_prefix(first_len, first_len)
            .expect("first length fits");
        assert!(accumulator
            .push(
                synthetic_received(
                    first_len,
                    3,
                    DIAMETER_SCTP_PPID,
                    41,
                    synthetic_recv_flags(false, false, true, false),
                ),
                first_prefix.as_slice(),
            )
            .expect("first chunk assembles")
            .is_none());
        drop(first_prefix);
        assert!(scratch.is_zeroed());

        let second = [0x42; 17];
        scratch
            .chunk_mut(second.len())
            .expect("second chunk fits")
            .copy_from_slice(&second);
        let second_prefix = scratch
            .written_prefix(second.len(), second.len())
            .expect("second length fits");
        let message = accumulator
            .push(
                synthetic_received(
                    second.len(),
                    9,
                    NGAP_PPID,
                    99,
                    synthetic_recv_flags(false, true, false, true),
                ),
                second_prefix.as_slice(),
            )
            .expect("second chunk assembles")
            .expect("record completes");
        drop(second_prefix);

        assert_eq!(message.payload.len(), first_len + second.len());
        assert!(message.payload[..first_len]
            .iter()
            .all(|byte| *byte == 0x41));
        assert_eq!(&message.payload[first_len..], second.as_slice());
        assert_eq!(message.stream_id, 3);
        assert_eq!(message.ppid, DIAMETER_SCTP_PPID);
        assert_eq!(message.assoc_id, 41);
        assert!(message.truncated);
        assert!(message.control_truncated);
        assert!(scratch.is_zeroed());

        scratch
            .chunk_mut(5)
            .expect("oversize chunk fits scratch")
            .fill(0xCC);
        let mut capped = ReceiveAccumulator::new(4);
        let oversize_prefix = scratch
            .written_prefix(5, 5)
            .expect("kernel length fits scratch");
        let error = capped
            .push(
                synthetic_received(
                    5,
                    1,
                    DIAMETER_SCTP_PPID,
                    1,
                    synthetic_recv_flags(false, true, false, false),
                ),
                oversize_prefix.as_slice(),
            )
            .expect_err("payload exceeds configured cap");
        drop(oversize_prefix);
        assert!(matches!(
            error,
            SctpError::MessageTooLarge {
                max_message_bytes: 4
            }
        ));
        assert!(scratch.is_zeroed());

        scratch
            .chunk_mut(4)
            .expect("offered chunk fits scratch")
            .fill(0xDD);
        assert!(scratch.written_prefix(5, 4).is_none());
        assert!(scratch.is_zeroed());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn receive_scratch_gate_serializes_concurrent_split_style_owners() {
        let gate = Arc::new(tokio::sync::Mutex::new(ReceiveScratch::new()));
        let (first_acquired_tx, first_acquired_rx) = tokio::sync::oneshot::channel();
        let (release_first_tx, release_first_rx) = tokio::sync::oneshot::channel();
        let first_gate = Arc::clone(&gate);
        let first = tokio::spawn(async move {
            let scratch = first_gate.lock().await;
            first_acquired_tx
                .send(scratch.allocation_address())
                .expect("first acquisition observed");
            let _ = release_first_rx.await;
            drop(scratch);
        });
        let first_address = first_acquired_rx.await.expect("first owner acquired gate");

        let (second_started_tx, second_started_rx) = tokio::sync::oneshot::channel();
        let (second_acquired_tx, mut second_acquired_rx) = tokio::sync::oneshot::channel();
        let second_gate = Arc::clone(&gate);
        let second = tokio::spawn(async move {
            second_started_tx.send(()).expect("second owner started");
            let scratch = second_gate.lock().await;
            second_acquired_tx
                .send(scratch.allocation_address())
                .expect("second acquisition observed");
        });
        second_started_rx.await.expect("second owner reached gate");
        tokio::task::yield_now().await;
        assert!(matches!(
            second_acquired_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));

        release_first_tx.send(()).expect("release first owner");
        let second_address = second_acquired_rx
            .await
            .expect("second owner acquired after release");
        first.await.expect("first owner completed");
        second.await.expect("second owner completed");
        assert_eq!(first_address, second_address);
    }

    #[test]
    fn auth_key_ids_follow_rfc_6083_rotation_without_zero() {
        assert_eq!(SctpAuthKeyId::new(0), None);
        assert_eq!(SctpAuthKeyId::new(1).unwrap().next_rfc6083().get(), 2);
        assert_eq!(
            SctpAuthKeyId::new(u16::MAX).unwrap().next_rfc6083().get(),
            1
        );
    }

    #[test]
    fn auth_keys_validate_rfc_6083_width_and_redact_material() {
        let key_id = SctpAuthKeyId::new(7).unwrap();
        let marker = b"sctp-auth-sensitive-marker";
        let mut material = vec![0_u8; 64];
        material[..marker.len()].copy_from_slice(marker);
        let key = SctpAuthKey::for_rfc6083(key_id, material).unwrap();

        assert_eq!(key.key_id(), key_id);
        assert_eq!(key.len(), 64);
        assert!(!key.is_empty());
        let debug = format!("{key:?}");
        assert!(debug.contains("<redacted>"));
        assert!(debug.contains("material_bytes"));
        assert!(!debug.contains("sctp-auth-sensitive-marker"));

        assert!(matches!(
            SctpAuthKey::for_rfc6083(key_id, vec![0_u8; 63]),
            Err(SctpError::InvalidConfig {
                field: "auth_key.material",
                ..
            })
        ));
        assert!(matches!(
            SctpAuthKey::new(key_id, Vec::new()),
            Err(SctpError::InvalidConfig {
                field: "auth_key.material",
                ..
            })
        ));
        assert!(matches!(
            SctpAuthKey::new(key_id, vec![0_u8; MAX_SCTP_AUTH_KEY_BYTES + 1]),
            Err(SctpError::InvalidConfig {
                field: "auth_key.material",
                ..
            })
        ));
    }

    #[test]
    fn ngap_ppid_network_order_round_trip() {
        let network = NGAP_PPID.to_network_order();
        assert_eq!(
            PayloadProtocolIdentifier::from_network_order(network),
            NGAP_PPID
        );
        assert_eq!(NGAP_PPID.get(), 60);
    }

    #[test]
    fn unprotected_diameter_ppid_matches_rfc_6733_value() {
        assert_eq!(DIAMETER_SCTP_PPID.get(), 46);

        let network = DIAMETER_SCTP_PPID.to_network_order();
        assert_eq!(
            PayloadProtocolIdentifier::from_network_order(network),
            DIAMETER_SCTP_PPID
        );
    }

    #[test]
    fn diameter_ppid_policies_default_to_standard_and_survive_peer_builders() {
        assert_eq!(
            DiameterInboundPpidPolicy::default(),
            DiameterInboundPpidPolicy::Strict
        );
        assert_eq!(
            diameter_peer().inbound_ppid_policy,
            DiameterInboundPpidPolicy::Strict
        );
        assert_eq!(
            DiameterOutboundPpidPolicy::default(),
            DiameterOutboundPpidPolicy::Standard
        );
        assert_eq!(
            diameter_peer().outbound_ppid_policy,
            DiameterOutboundPpidPolicy::Standard
        );
        assert_eq!(
            diameter_peer().protection,
            DiameterSctpProtection::Unprotected
        );
        assert_eq!(
            diameter_peer()
                .with_inbound_ppid_policy(DiameterInboundPpidPolicy::AcceptLegacyZero)
                .inbound_ppid_policy,
            DiameterInboundPpidPolicy::AcceptLegacyZero
        );
        assert_eq!(
            diameter_peer()
                .with_outbound_ppid_policy(DiameterOutboundPpidPolicy::LegacyZero)
                .outbound_ppid_policy,
            DiameterOutboundPpidPolicy::LegacyZero
        );
    }

    #[test]
    fn diameter_legacy_zero_observer_counts_and_warns_once_per_association() {
        let observer = DiameterLegacyZeroPpidObserver::default();

        assert!(observer.record_accept());
        assert!(!observer.record_accept());
        assert_eq!(observer.accepted_messages(), 2);
    }

    #[test]
    fn diameter_inbound_debug_does_not_expose_payload() {
        let inbound = DiameterSctpInbound::Payload(Bytes::from_static(b"diameter-secret"));
        let debug = format!("{inbound:?}");

        assert!(debug.contains("bytes"));
        assert!(!debug.contains("diameter-secret"));

        let message = diameter_inbound(DIAMETER_SCTP_PPID);
        let message_debug = format!("{message:?}");
        assert!(message_debug.contains("payload_bytes"));
        assert!(!message_debug.contains("diameter"));
    }

    #[test]
    fn parses_assoc_change_notification_event() {
        assert_eq!(opc_libsctp_sys::SCTP_ASSOC_CHANGE_NOTIFICATION, 0x8001);
        let mut payload = Vec::new();
        push_u16_ne(
            &mut payload,
            opc_libsctp_sys::SCTP_ASSOC_CHANGE_NOTIFICATION,
        );
        push_u16_ne(&mut payload, 0);
        push_u32_ne(&mut payload, 20);
        push_u16_ne(&mut payload, 1);
        push_u16_ne(&mut payload, 0);
        push_u16_ne(&mut payload, 16);
        push_u16_ne(&mut payload, 32);
        push_i32_ne(&mut payload, 7);

        assert_eq!(
            parse_sctp_event(&payload),
            Some(SctpEvent::AssociationChange {
                state: 1,
                error: 0,
                outbound_streams: 16,
                inbound_streams: 32,
                assoc_id: 7,
            })
        );
    }

    #[test]
    fn parses_shutdown_notification_event() {
        assert_eq!(opc_libsctp_sys::SCTP_SHUTDOWN_EVENT_NOTIFICATION, 0x8005);
        let mut payload = Vec::new();
        push_u16_ne(
            &mut payload,
            opc_libsctp_sys::SCTP_SHUTDOWN_EVENT_NOTIFICATION,
        );
        push_u16_ne(&mut payload, 0);
        push_u32_ne(&mut payload, 12);
        push_i32_ne(&mut payload, 9);

        assert_eq!(
            parse_sctp_event(&payload),
            Some(SctpEvent::Shutdown { assoc_id: 9 })
        );
    }

    #[test]
    fn parses_exact_sender_dry_notification_and_rejects_bad_lengths() {
        assert_eq!(opc_libsctp_sys::SCTP_SENDER_DRY_EVENT_NOTIFICATION, 0x8009);
        let payload = sender_dry_notification(11);
        assert_eq!(
            parse_sctp_event(&payload),
            Some(SctpEvent::SenderDry { assoc_id: 11 })
        );

        assert_eq!(parse_sctp_event(&payload[..payload.len() - 1]), None);
        let mut trailing = payload.clone();
        trailing.push(0);
        assert_eq!(parse_sctp_event(&trailing), None);
        let mut false_declared_length = payload;
        false_declared_length[4..8].copy_from_slice(&8_u32.to_ne_bytes());
        assert_eq!(parse_sctp_event(&false_declared_length), None);
    }

    #[test]
    fn parses_typed_authentication_notifications_and_rejects_bad_lengths() {
        assert_eq!(
            opc_libsctp_sys::SCTP_AUTHENTICATION_EVENT_NOTIFICATION,
            0x8008
        );
        for (raw, expected) in [
            (0, SctpAuthenticationIndication::NewKey),
            (1, SctpAuthenticationIndication::FreeKey),
            (2, SctpAuthenticationIndication::NoAuthentication),
            (77, SctpAuthenticationIndication::Unknown(77)),
        ] {
            let payload = authentication_notification(9, 8, raw, 17);
            assert_eq!(
                parse_sctp_event(&payload),
                Some(SctpEvent::Authentication {
                    key_id: 9,
                    alternate_key_id: 8,
                    indication: expected,
                    assoc_id: 17,
                })
            );
        }

        let payload = authentication_notification(9, 8, 1, 17);
        assert_eq!(parse_sctp_event(&payload[..payload.len() - 1]), None);
        let mut trailing = payload.clone();
        trailing.push(0);
        assert_eq!(parse_sctp_event(&trailing), None);
        let mut false_declared_length = payload;
        false_declared_length[4..8].copy_from_slice(&16_u32.to_ne_bytes());
        assert_eq!(parse_sctp_event(&false_declared_length), None);
    }

    #[tokio::test]
    async fn sender_drain_tracker_ignores_stale_dry_and_accepts_current_evidence() {
        let tracker = SctpSenderDrainTracker::default();
        tracker.record_event(SctpEvent::SenderDry { assoc_id: 3 });
        let stale_wait = tracker.prepare_wait().unwrap();
        assert!(matches!(
            SctpSenderDrainTracker::wait_for_dry_or_shutdown(stale_wait, Duration::from_millis(1))
                .await,
            Err(SctpError::SenderDrainTimeout)
        ));

        tracker.reset_idle();
        let current_wait = tracker.prepare_wait().unwrap();
        tracker.record_event(SctpEvent::SenderDry { assoc_id: 3 });
        assert_eq!(
            SctpSenderDrainTracker::wait_for_dry_or_shutdown(current_wait, Duration::from_secs(1))
                .await
                .unwrap(),
            SctpSenderDrainOutcome::SenderDry
        );
    }

    #[tokio::test]
    async fn sender_drain_tracker_reports_peer_shutdown_and_closed_states() {
        let tracker = SctpSenderDrainTracker::default();
        let shutdown_wait = tracker.prepare_wait().unwrap();
        tracker.record_event(SctpEvent::Shutdown { assoc_id: 5 });
        assert!(matches!(
            SctpSenderDrainTracker::wait_for_dry_or_shutdown(shutdown_wait, Duration::from_secs(1))
                .await,
            Err(SctpError::PeerShutdownDuringDrain)
        ));
        assert!(matches!(
            tracker.prepare_wait(),
            Err(SctpError::PeerShutdownDuringDrain)
        ));
        tracker.mark_closed();
        assert!(matches!(
            tracker.prepare_wait(),
            Err(SctpError::PeerShutdownDuringDrain)
        ));

        let tracker = SctpSenderDrainTracker::default();
        tracker.mark_closed();
        assert!(matches!(tracker.prepare_wait(), Err(SctpError::Closed)));
    }

    #[tokio::test]
    async fn sender_drain_tracker_rejects_zero_timeout() {
        let tracker = SctpSenderDrainTracker::default();
        let receiver = tracker.prepare_wait().unwrap();
        assert!(matches!(
            SctpSenderDrainTracker::wait_for_dry_or_shutdown(receiver, Duration::ZERO).await,
            Err(SctpError::InvalidConfig {
                field: "sender_drain_timeout",
                ..
            })
        ));
    }

    #[test]
    fn parses_ipv4_peer_addr_change_notification_event() {
        assert_eq!(opc_libsctp_sys::SCTP_PEER_ADDR_CHANGE_NOTIFICATION, 0x8002);
        let peer_addr = "192.0.2.10:3868".parse().unwrap();
        let payload = peer_addr_change_notification(peer_addr, 1, 113, 17);

        assert_eq!(
            parse_sctp_event(&payload),
            Some(SctpEvent::PeerAddrChange {
                peer_addr,
                state: SctpPeerAddrState::Unreachable,
                error: 113,
                assoc_id: 17,
            })
        );
    }

    #[test]
    fn parses_ipv6_peer_addr_change_notification_event() {
        // Independently authored Linux `sctp_paddr_change` fixture. In
        // particular, nonzero sin6_flowinfo is encoded in network order.
        let mut payload = [0_u8; 148];
        payload[0..2]
            .copy_from_slice(&opc_libsctp_sys::SCTP_PEER_ADDR_CHANGE_NOTIFICATION.to_ne_bytes());
        payload[4..8].copy_from_slice(&148_u32.to_ne_bytes());
        payload[8..10].copy_from_slice(&10_u16.to_ne_bytes());
        payload[10..12].copy_from_slice(&3868_u16.to_be_bytes());
        payload[12..16].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        payload[16..32].copy_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20,
        ]);
        payload[32..36].copy_from_slice(&3_u32.to_ne_bytes());
        payload[136..140].copy_from_slice(&4_i32.to_ne_bytes());
        payload[140..144].copy_from_slice(&0_i32.to_ne_bytes());
        payload[144..148].copy_from_slice(&21_i32.to_ne_bytes());
        let peer_addr = SocketAddr::V6(SocketAddrV6::new(
            "2001:db8::20".parse().unwrap(),
            3868,
            0x0102_0304,
            3,
        ));

        assert_eq!(
            parse_sctp_event(payload.as_slice()),
            Some(SctpEvent::PeerAddrChange {
                peer_addr,
                state: SctpPeerAddrState::MadePrimary,
                error: 0,
                assoc_id: 21,
            })
        );
    }

    #[test]
    fn peer_addr_change_state_values_match_linux_uapi() {
        assert_eq!(
            SctpPeerAddrState::from_kernel(0),
            SctpPeerAddrState::Available
        );
        assert_eq!(
            SctpPeerAddrState::from_kernel(1),
            SctpPeerAddrState::Unreachable
        );
        assert_eq!(
            SctpPeerAddrState::from_kernel(2),
            SctpPeerAddrState::Removed
        );
        assert_eq!(SctpPeerAddrState::from_kernel(3), SctpPeerAddrState::Added);
        assert_eq!(
            SctpPeerAddrState::from_kernel(4),
            SctpPeerAddrState::MadePrimary
        );
        assert_eq!(
            SctpPeerAddrState::from_kernel(5),
            SctpPeerAddrState::Confirmed
        );
        assert_eq!(
            SctpPeerAddrState::from_kernel(6),
            SctpPeerAddrState::PotentiallyFailed
        );
        assert_eq!(
            SctpPeerAddrState::from_kernel(77),
            SctpPeerAddrState::Unknown(77)
        );
    }

    #[test]
    fn rejects_malformed_peer_addr_change_notifications() {
        let peer_addr = "192.0.2.10:3868".parse().unwrap();
        let payload = peer_addr_change_notification(peer_addr, 0, 0, 1);

        assert_eq!(parse_sctp_event(&payload[..147]), None);

        let mut oversized = payload.clone();
        oversized.push(0);
        oversized[4..8].copy_from_slice(&149_u32.to_ne_bytes());
        assert_eq!(parse_sctp_event(&oversized), None);

        let mut trailing = payload.clone();
        trailing.push(0);
        assert_eq!(parse_sctp_event(&trailing), None);

        let mut unknown_family = payload;
        unknown_family[8..10].copy_from_slice(&99_u16.to_ne_bytes());
        assert_eq!(parse_sctp_event(&unknown_family), None);
    }

    #[test]
    fn peer_addr_event_and_health_debug_redact_addresses() {
        let peer_addr: SocketAddr = "192.0.2.10:3868".parse().unwrap();
        let event = SctpEvent::PeerAddrChange {
            peer_addr,
            state: SctpPeerAddrState::Available,
            error: 0,
            assoc_id: 7,
        };
        let event_debug = format!("{event:?}");
        assert!(event_debug.contains("<redacted>"));
        assert!(!event_debug.contains("192.0.2.10"));

        let health = SctpPathHealth {
            peer_addr,
            status: SctpPathStatus::Reachable,
            primary: true,
        };
        let health_debug = format!("{health:?}");
        assert!(health_debug.contains("<redacted>"));
        assert!(!health_debug.contains("192.0.2.10"));
    }

    #[test]
    fn sctp_health_original_struct_literal_remains_source_compatible() {
        let health = SctpHealth {
            platform_supported: true,
            socket_open: true,
            mode: SctpMode::OneToOne,
        };

        assert!(health.platform_supported);
        assert!(health.socket_open);
        assert_eq!(health.mode, SctpMode::OneToOne);
    }

    #[test]
    fn path_tracker_ignores_ipv6_flowinfo_for_identity() {
        let address: Ipv6Addr = "2001:db8::20".parse().unwrap();
        let configured = SocketAddr::V6(SocketAddrV6::new(address, 3868, 0, 3));
        let raw_current = SocketAddr::V6(SocketAddrV6::new(address, 3868, 0x0403_0201, 3));
        let notification = SocketAddr::V6(SocketAddrV6::new(address, 3868, 0x0102_0304, 3));
        let tracker = SctpPathTracker::new(&[configured]);

        tracker.initialize_primary_reachable(raw_current);
        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: notification,
            state: SctpPeerAddrState::Confirmed,
            error: 0,
            assoc_id: 7,
        });

        assert_eq!(
            tracker.snapshot(),
            vec![SctpPathHealth {
                peer_addr: configured,
                status: SctpPathStatus::Reachable,
                primary: true,
            }]
        );
    }

    #[test]
    fn path_tracker_preserves_order_and_applies_transitions() {
        let first: SocketAddr = "192.0.2.10:3868".parse().unwrap();
        let second: SocketAddr = "192.0.2.11:3868".parse().unwrap();
        let tracker = SctpPathTracker::new(&[first, second]);
        assert_eq!(
            tracker.snapshot(),
            vec![
                SctpPathHealth {
                    peer_addr: first,
                    status: SctpPathStatus::Unknown,
                    primary: true,
                },
                SctpPathHealth {
                    peer_addr: second,
                    status: SctpPathStatus::Unknown,
                    primary: false,
                },
            ]
        );

        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: second,
            state: SctpPeerAddrState::MadePrimary,
            error: 0,
            assoc_id: 7,
        });
        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: first,
            state: SctpPeerAddrState::PotentiallyFailed,
            error: 0,
            assoc_id: 7,
        });

        let paths = tracker.snapshot();
        assert_eq!(paths[0].status, SctpPathStatus::PotentiallyFailed);
        assert!(!paths[0].primary);
        assert_eq!(paths[1].status, SctpPathStatus::Unknown);
        assert!(paths[1].primary);
    }

    #[test]
    fn path_tracker_keeps_primary_designation_across_reachability_changes() {
        let first: SocketAddr = "192.0.2.10:3868".parse().unwrap();
        let second: SocketAddr = "192.0.2.11:3868".parse().unwrap();
        let tracker = SctpPathTracker::new(&[first, second]);

        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: first,
            state: SctpPeerAddrState::Unreachable,
            error: 113,
            assoc_id: 7,
        });
        let paths = tracker.snapshot();
        assert!(paths[0].primary);
        assert_eq!(paths[0].status, SctpPathStatus::Unreachable);

        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: first,
            state: SctpPeerAddrState::Available,
            error: 0,
            assoc_id: 7,
        });
        let paths = tracker.snapshot();
        assert!(paths[0].primary);
        assert_eq!(paths[0].status, SctpPathStatus::Reachable);

        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: first,
            state: SctpPeerAddrState::PotentiallyFailed,
            error: 0,
            assoc_id: 7,
        });
        let paths = tracker.snapshot();
        assert!(paths[0].primary);
        assert_eq!(paths[0].status, SctpPathStatus::PotentiallyFailed);

        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: second,
            state: SctpPeerAddrState::MadePrimary,
            error: 0,
            assoc_id: 7,
        });
        let paths = tracker.snapshot();
        assert!(!paths[0].primary);
        assert!(paths[1].primary);
        assert_eq!(paths[1].status, SctpPathStatus::Unknown);
    }

    #[test]
    fn explicit_primary_selection_does_not_manufacture_reachability() {
        let first: SocketAddr = "192.0.2.10:3868".parse().unwrap();
        let second: SocketAddr = "192.0.2.11:3868".parse().unwrap();
        let tracker = SctpPathTracker::new(&[first, second]);
        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: second,
            state: SctpPeerAddrState::PotentiallyFailed,
            error: 0,
            assoc_id: 7,
        });

        tracker.mark_primary(second);

        let paths = tracker.snapshot();
        assert!(!paths[0].primary);
        assert!(paths[1].primary);
        assert_eq!(paths[1].status, SctpPathStatus::PotentiallyFailed);
    }

    #[test]
    fn made_primary_event_preserves_unhealthy_path_status() {
        let first: SocketAddr = "192.0.2.10:3868".parse().unwrap();
        let second: SocketAddr = "192.0.2.11:3868".parse().unwrap();
        for state in [
            SctpPeerAddrState::PotentiallyFailed,
            SctpPeerAddrState::Unreachable,
        ] {
            let expected_status = match state {
                SctpPeerAddrState::PotentiallyFailed => SctpPathStatus::PotentiallyFailed,
                SctpPeerAddrState::Unreachable => SctpPathStatus::Unreachable,
                _ => unreachable!("test enumerates only unhealthy states"),
            };
            let tracker = SctpPathTracker::new(&[first, second]);
            tracker.record(SctpEvent::PeerAddrChange {
                peer_addr: second,
                state,
                error: 0,
                assoc_id: 7,
            });
            tracker.record(SctpEvent::PeerAddrChange {
                peer_addr: second,
                state: SctpPeerAddrState::MadePrimary,
                error: 0,
                assoc_id: 7,
            });

            let paths = tracker.snapshot();
            assert!(!paths[0].primary);
            assert!(paths[1].primary);
            assert_eq!(paths[1].status, expected_status);
        }
    }

    #[test]
    fn primary_selection_serializes_kernel_and_tracker_updates() {
        let first: SocketAddr = "192.0.2.10:3868".parse().unwrap();
        let second: SocketAddr = "192.0.2.11:3868".parse().unwrap();
        let peers = vec![first, second];
        let gate = Arc::new(Mutex::new(()));
        let tracker = Arc::new(SctpPathTracker::new(&peers));
        let kernel_primary = Arc::new(Mutex::new(first));
        let (first_selected_tx, first_selected_rx) = std::sync::mpsc::channel();
        let (release_first_tx, release_first_rx) = std::sync::mpsc::channel();

        let first_gate = Arc::clone(&gate);
        let first_tracker = Arc::clone(&tracker);
        let first_kernel_primary = Arc::clone(&kernel_primary);
        let first_peers = peers.clone();
        let first_worker = std::thread::spawn(move || {
            set_primary_path_serialized(
                &first_gate,
                &first_tracker,
                first,
                || Ok(first_peers),
                |canonical_peer| {
                    *first_kernel_primary.lock().unwrap() = canonical_peer;
                    first_selected_tx.send(()).unwrap();
                    release_first_rx.recv().unwrap();
                    Ok(())
                },
            )
        });
        first_selected_rx.recv().unwrap();

        let (second_started_tx, second_started_rx) = std::sync::mpsc::channel();
        let (second_entered_tx, second_entered_rx) = std::sync::mpsc::channel();
        let second_gate = Arc::clone(&gate);
        let second_tracker = Arc::clone(&tracker);
        let second_kernel_primary = Arc::clone(&kernel_primary);
        let second_worker = std::thread::spawn(move || {
            second_started_tx.send(()).unwrap();
            set_primary_path_serialized(
                &second_gate,
                &second_tracker,
                second,
                || {
                    second_entered_tx.send(()).unwrap();
                    Ok(peers)
                },
                |canonical_peer| {
                    *second_kernel_primary.lock().unwrap() = canonical_peer;
                    Ok(())
                },
            )
        });
        second_started_rx.recv().unwrap();
        assert!(matches!(
            second_entered_rx.recv_timeout(std::time::Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));

        release_first_tx.send(()).unwrap();
        first_worker.join().unwrap().unwrap();
        second_worker.join().unwrap().unwrap();
        assert_eq!(*kernel_primary.lock().unwrap(), second);
        let paths = tracker.snapshot();
        assert_eq!(paths.iter().filter(|path| path.primary).count(), 1);
        assert!(paths
            .iter()
            .any(|path| path.peer_addr == second && path.primary));
    }

    #[test]
    fn delayed_made_primary_event_reconciles_with_kernel_after_setter() {
        let first: SocketAddr = "192.0.2.10:3868".parse().unwrap();
        let second: SocketAddr = "192.0.2.11:3868".parse().unwrap();
        let peers = vec![first, second];
        let gate = Mutex::new(());
        let tracker = SctpPathTracker::new(&peers);
        let kernel_primary = Mutex::new(first);
        let stale_event = SctpEvent::PeerAddrChange {
            peer_addr: first,
            state: SctpPeerAddrState::MadePrimary,
            error: 0,
            assoc_id: 7,
        };

        // Model a notification that has already left the socket receive queue,
        // followed by a complete explicit selection before event application.
        set_primary_path_serialized(
            &gate,
            &tracker,
            second,
            || Ok(peers),
            |canonical_peer| {
                *kernel_primary.lock().unwrap() = canonical_peer;
                Ok(())
            },
        )
        .unwrap();
        record_path_event_serialized(&gate, &tracker, stale_event, || {
            Some(*kernel_primary.lock().unwrap())
        });

        let paths = tracker.snapshot();
        assert_eq!(paths.iter().filter(|path| path.primary).count(), 1);
        assert!(paths
            .iter()
            .any(|path| path.peer_addr == second && path.primary));

        // A failed health-only reconciliation must not regress to the stale
        // event address or turn notification delivery into a receive failure.
        record_path_event_serialized(&gate, &tracker, stale_event, || None);
        assert!(tracker
            .snapshot()
            .iter()
            .any(|path| path.peer_addr == second && path.primary));
    }

    #[test]
    fn path_tracker_maps_reachability_and_removal_states() {
        let peer_addr: SocketAddr = "192.0.2.10:3868".parse().unwrap();
        let tracker = SctpPathTracker::new(&[peer_addr]);
        for (state, expected_status) in [
            (SctpPeerAddrState::Available, SctpPathStatus::Reachable),
            (
                SctpPeerAddrState::PotentiallyFailed,
                SctpPathStatus::PotentiallyFailed,
            ),
            (SctpPeerAddrState::Unreachable, SctpPathStatus::Unreachable),
            (SctpPeerAddrState::Added, SctpPathStatus::Unknown),
            (SctpPeerAddrState::Confirmed, SctpPathStatus::Reachable),
            (SctpPeerAddrState::Removed, SctpPathStatus::Removed),
            (SctpPeerAddrState::Unknown(99), SctpPathStatus::Unknown),
        ] {
            tracker.record(SctpEvent::PeerAddrChange {
                peer_addr,
                state,
                error: 0,
                assoc_id: 7,
            });
            assert_eq!(tracker.snapshot()[0].status, expected_status);
        }
    }

    #[test]
    fn path_tracker_bounds_notification_discovered_paths() {
        let configured: Vec<_> = (1..=MAX_STATIC_MULTIHOMING_ADDRESSES)
            .map(|host| SocketAddr::from(([192, 0, 2, host as u8], 3868)))
            .collect();
        let tracker = SctpPathTracker::new(&configured);
        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: "198.51.100.1:3868".parse().unwrap(),
            state: SctpPeerAddrState::Available,
            error: 0,
            assoc_id: 7,
        });

        assert_eq!(tracker.snapshot().len(), MAX_STATIC_MULTIHOMING_ADDRESSES);
    }

    #[test]
    fn path_tracker_reuses_removed_slot_for_new_kernel_path() {
        let configured: Vec<_> = (1..=MAX_STATIC_MULTIHOMING_ADDRESSES)
            .map(|host| SocketAddr::from(([192, 0, 2, host as u8], 3868)))
            .collect();
        let tracker = SctpPathTracker::new(&configured);
        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: configured[0],
            state: SctpPeerAddrState::Removed,
            error: 0,
            assoc_id: 7,
        });
        let replacement: SocketAddr = "198.51.100.1:3868".parse().unwrap();
        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: replacement,
            state: SctpPeerAddrState::Available,
            error: 0,
            assoc_id: 7,
        });

        let paths = tracker.snapshot();
        assert_eq!(paths.len(), MAX_STATIC_MULTIHOMING_ADDRESSES);
        assert!(paths.iter().any(|path| {
            path.peer_addr == replacement && path.status == SctpPathStatus::Reachable
        }));
        assert!(!paths.iter().any(|path| path.peer_addr == configured[0]));
    }

    #[test]
    fn path_tracker_prioritizes_new_primary_at_capacity() {
        let configured: Vec<_> = (1..=MAX_STATIC_MULTIHOMING_ADDRESSES)
            .map(|host| SocketAddr::from(([192, 0, 2, host as u8], 3868)))
            .collect();
        let tracker = SctpPathTracker::new(&configured);
        let replacement: SocketAddr = "198.51.100.1:3868".parse().unwrap();
        tracker.record(SctpEvent::PeerAddrChange {
            peer_addr: replacement,
            state: SctpPeerAddrState::MadePrimary,
            error: 0,
            assoc_id: 7,
        });

        let paths = tracker.snapshot();
        assert_eq!(paths.len(), MAX_STATIC_MULTIHOMING_ADDRESSES);
        let primary_paths: Vec<_> = paths.iter().filter(|path| path.primary).collect();
        assert_eq!(primary_paths.len(), 1);
        assert_eq!(primary_paths[0].peer_addr, replacement);
        assert_eq!(primary_paths[0].status, SctpPathStatus::Unknown);
    }

    #[test]
    fn diameter_peer_projects_sctp_connect_config() {
        let peer = diameter_peer()
            .with_local_addr("127.0.0.1:0".parse().unwrap())
            .with_max_message_bytes(4096);

        let config = peer.sctp_connect_config().unwrap();

        assert_eq!(config.remote_addrs, vec![peer.remote_addr]);
        assert_eq!(config.local_addrs, vec![peer.local_addr.unwrap()]);
        assert_eq!(config.max_message_bytes, 4096);
        assert!(config.nodelay);
    }

    #[test]
    fn diameter_multihomed_connect_projection_preserves_ppid_policies() {
        let mut config = SctpConnectConfig::new("127.0.0.1:3868".parse().unwrap());
        config.remote_addrs.push("127.0.0.2:3868".parse().unwrap());
        config.local_addrs = vec![
            "127.0.0.3:0".parse().unwrap(),
            "127.0.0.4:0".parse().unwrap(),
        ];
        config.validate().unwrap();

        let peer = DiameterSctpAssociation::peer_from_connect_config(
            &config,
            DiameterInboundPpidPolicy::AcceptLegacyZero,
            DiameterOutboundPpidPolicy::LegacyZero,
        )
        .unwrap();

        assert_eq!(peer.remote_addr, config.remote_addrs[0]);
        assert_eq!(peer.local_addr, Some(config.local_addrs[0]));
        assert_eq!(peer.protection, DiameterSctpProtection::Unprotected);
        assert_eq!(
            peer.inbound_ppid_policy,
            DiameterInboundPpidPolicy::AcceptLegacyZero
        );
        assert_eq!(
            peer.outbound_ppid_policy,
            DiameterOutboundPpidPolicy::LegacyZero
        );
    }

    #[tokio::test]
    async fn diameter_full_policy_progress_preserves_handle_for_typed_config_error() {
        let mut config = SctpConnectConfig::new("127.0.0.1:3868".parse().unwrap());
        config.remote_addrs.clear();
        let (progress, connect) =
            DiameterSctpAssociation::connect_unprotected_with_config_and_ppid_policies_with_progress(
                config,
                DiameterInboundPpidPolicy::AcceptLegacyZero,
                DiameterOutboundPpidPolicy::LegacyZero,
            );

        assert!(matches!(
            connect.await,
            Err(DiameterSctpError::SctpConfig(SctpError::InvalidConfig {
                field: "remote_addrs",
                ..
            }))
        ));
        assert_eq!(progress.snapshot().stage, SctpConnectStage::NotStarted);
    }

    #[test]
    fn diameter_peer_rejects_invalid_sctp_config() {
        let peer = diameter_peer().with_local_addr("[::1]:0".parse().unwrap());

        let error = peer.sctp_connect_config().unwrap_err();

        assert!(matches!(error, DiameterSctpError::SctpConfig(_)));
        assert_eq!(error.as_str(), "diameter_sctp_config_error");
        assert_eq!(
            DiameterSctpConnectProjection::from_error(&error),
            DiameterSctpConnectProjection {
                outcome: DiameterSctpConnectOutcome::Failed,
                connected: false,
                unsupported_platform: false,
                error_code: Some("diameter_sctp_config_error"),
            }
        );
    }

    #[test]
    fn diameter_peer_rejects_zero_max_message_bytes() {
        let peer = diameter_peer().with_max_message_bytes(0);

        let error = peer.sctp_connect_config().unwrap_err();

        assert!(matches!(error, DiameterSctpError::SctpConfig(_)));
        assert_eq!(error.as_str(), "diameter_sctp_config_error");
    }

    #[tokio::test]
    async fn diameter_connect_rejects_invalid_config_before_socket_open() {
        let peer = diameter_peer().with_local_addr("[::1]:0".parse().unwrap());

        let error = peer.connect_association().await.unwrap_err();

        assert!(matches!(error, DiameterSctpError::SctpConfig(_)));
        assert_eq!(error.as_str(), "diameter_sctp_config_error");
    }

    #[tokio::test]
    async fn diameter_explicit_connect_rejects_invalid_config_before_socket_open() {
        let mut config = SctpConnectConfig::new("127.0.0.1:3868".parse().unwrap());
        config.remote_addrs.clear();

        let error = DiameterSctpAssociation::connect_unprotected_with_config(config)
            .await
            .unwrap_err();

        assert!(matches!(error, DiameterSctpError::SctpConfig(_)));
        assert_eq!(error.as_str(), "diameter_sctp_config_error");
    }

    #[test]
    fn diameter_capability_unavailable_has_distinct_error_code() {
        let error = DiameterSctpError::SctpConnect(SctpError::CapabilityUnavailable {
            capability: "static_multihoming",
            source: std::io::Error::from(std::io::ErrorKind::Unsupported),
        });

        assert_eq!(error.as_str(), "diameter_sctp_capability_unavailable");
        assert!(!error.is_unsupported_platform());
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn diameter_connect_reports_unsupported_platform_on_non_linux() {
        let error = diameter_peer().connect_association().await.unwrap_err();

        assert!(matches!(
            error,
            DiameterSctpError::SctpConnect(SctpError::UnsupportedPlatform)
        ));
        assert_eq!(error.as_str(), "diameter_sctp_unsupported_platform");

        let projection = DiameterSctpConnectProjection::from_error(&error);
        assert_eq!(
            projection.outcome,
            DiameterSctpConnectOutcome::UnsupportedPlatform
        );
        assert!(!projection.connected);
        assert!(projection.unsupported_platform);
        assert_eq!(
            projection.error_code,
            Some("diameter_sctp_unsupported_platform")
        );
    }

    #[test]
    fn diameter_outbound_message_defaults_to_46_and_supports_explicit_legacy_zero() {
        let unprotected = diameter_peer().outbound_message(Bytes::from_static(b"diameter"));
        assert_eq!(unprotected.stream_id, DIAMETER_DEFAULT_STREAM_ID);
        assert_eq!(unprotected.ppid, DIAMETER_SCTP_PPID);
        assert_ne!(unprotected.ppid, reserved_diameter_dtls_ppid());
        assert_eq!(unprotected.order, DeliveryOrder::Ordered);

        let compatibility = diameter_peer()
            .with_inbound_ppid_policy(DiameterInboundPpidPolicy::AcceptLegacyZero)
            .outbound_message(Bytes::from_static(b"diameter"));
        assert_eq!(compatibility.ppid, DIAMETER_SCTP_PPID);

        let outbound_legacy = diameter_peer()
            .with_outbound_ppid_policy(DiameterOutboundPpidPolicy::LegacyZero)
            .outbound_message(Bytes::from_static(b"diameter"));
        assert_eq!(outbound_legacy.ppid, PayloadProtocolIdentifier::new(0));
        assert_eq!(
            diameter_peer()
                .with_outbound_ppid_policy(DiameterOutboundPpidPolicy::LegacyZero)
                .inbound_ppid_policy,
            DiameterInboundPpidPolicy::Strict
        );
    }

    #[test]
    fn diameter_inbound_validation_rejects_non_payload_conditions() {
        let peer =
            diameter_peer().with_inbound_ppid_policy(DiameterInboundPpidPolicy::AcceptLegacyZero);

        let mut notification = diameter_inbound(NGAP_PPID);
        notification.notification = true;
        notification.truncated = true;
        let error = peer.validate_inbound_message(&notification).unwrap_err();
        assert_eq!(error.as_str(), "diameter_sctp_notification");

        let mut truncated = diameter_inbound(NGAP_PPID);
        truncated.truncated = true;
        let error = peer.validate_inbound_message(&truncated).unwrap_err();
        assert_eq!(error.as_str(), "diameter_sctp_truncated_payload");
    }

    #[test]
    fn diameter_inbound_validation_checks_selected_ppid() {
        let peer = diameter_peer();
        let message = diameter_inbound(DIAMETER_SCTP_PPID);

        let payload = peer.inbound_payload(&message).unwrap();

        assert_eq!(payload, &Bytes::from_static(b"diameter"));

        let error = peer
            .validate_inbound_message(&diameter_inbound(reserved_diameter_dtls_ppid()))
            .unwrap_err();
        assert!(matches!(
            error,
            DiameterSctpError::WrongPpid {
                expected: 46,
                actual: 47
            }
        ));
        assert_eq!(error.as_str(), "diameter_sctp_wrong_ppid");
    }

    #[test]
    fn diameter_strict_inbound_policy_rejects_legacy_zero_ppid() {
        let error = diameter_peer()
            .validate_inbound_message(&diameter_inbound(PayloadProtocolIdentifier::new(0)))
            .unwrap_err();

        assert!(matches!(
            error,
            DiameterSctpError::WrongPpid {
                expected: 46,
                actual: 0
            }
        ));
    }

    #[test]
    fn diameter_legacy_zero_policy_accepts_zero_and_standard_cleartext_ppid() {
        let peer =
            diameter_peer().with_inbound_ppid_policy(DiameterInboundPpidPolicy::AcceptLegacyZero);
        let legacy = diameter_inbound(PayloadProtocolIdentifier::new(0));
        let standard = diameter_inbound(DIAMETER_SCTP_PPID);

        assert_eq!(
            peer.inbound_payload(&legacy).unwrap(),
            &Bytes::from_static(b"diameter")
        );
        assert_eq!(
            peer.inbound_payload(&standard).unwrap(),
            &Bytes::from_static(b"diameter")
        );
    }

    #[test]
    fn diameter_legacy_zero_policy_rejects_every_other_cleartext_ppid() {
        let peer =
            diameter_peer().with_inbound_ppid_policy(DiameterInboundPpidPolicy::AcceptLegacyZero);
        let error = peer
            .validate_inbound_message(&diameter_inbound(NGAP_PPID))
            .unwrap_err();

        assert!(matches!(
            error,
            DiameterSctpError::WrongPpid {
                expected: 46,
                actual: 60
            }
        ));
        assert_eq!(error.as_str(), "diameter_sctp_wrong_ppid");
    }

    #[test]
    #[allow(deprecated)]
    fn diameter_legacy_dtls_peer_selector_fails_before_payload_framing() {
        let error = diameter_peer()
            .with_security(DiameterSctpSecurity::Dtls)
            .unwrap_err();

        assert!(matches!(
            error,
            DiameterSctpError::ProtectedTransportUnavailable
        ));
        assert_eq!(
            error.as_str(),
            "diameter_sctp_protected_transport_unavailable"
        );
        assert_eq!(error.to_string(), error.as_str());
    }

    #[allow(deprecated)]
    #[tokio::test]
    async fn diameter_legacy_dtls_connect_fails_before_config_or_socket_setup() {
        let mut invalid_config = SctpConnectConfig::new("127.0.0.1:3868".parse().unwrap());
        invalid_config.remote_addrs.clear();

        let strict_error = DiameterSctpAssociation::connect_with_config(
            invalid_config.clone(),
            DiameterSctpSecurity::Dtls,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            strict_error,
            DiameterSctpError::ProtectedTransportUnavailable
        ));

        let compatibility_error =
            DiameterSctpAssociation::connect_with_config_and_inbound_ppid_policy(
                invalid_config,
                DiameterSctpSecurity::Dtls,
                DiameterInboundPpidPolicy::AcceptLegacyZero,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            compatibility_error,
            DiameterSctpError::ProtectedTransportUnavailable
        ));

        let projection = DiameterSctpConnectProjection::from_error(&compatibility_error);
        assert_eq!(projection.outcome, DiameterSctpConnectOutcome::Failed);
        assert!(!projection.connected);
        assert_eq!(
            projection.error_code,
            Some("diameter_sctp_protected_transport_unavailable")
        );
    }

    #[allow(deprecated)]
    #[test]
    fn diameter_legacy_cleartext_selector_migrates_only_to_unprotected() {
        let peer = diameter_peer()
            .with_security(DiameterSctpSecurity::ClearText)
            .unwrap();
        let outbound = peer.outbound_message(Bytes::from_static(b"diameter"));

        assert_eq!(outbound.ppid, DIAMETER_SCTP_PPID);
        assert_ne!(outbound.ppid, reserved_diameter_dtls_ppid());
    }

    #[test]
    fn diameter_connect_projection_classifies_success_and_failures() {
        let connected = DiameterSctpConnectProjection::connected();
        assert_eq!(connected.outcome, DiameterSctpConnectOutcome::Connected);
        assert_eq!(connected.outcome.as_str(), "connected");
        assert!(connected.connected);
        assert!(!connected.unsupported_platform);
        assert_eq!(connected.error_code, None);

        let failed = DiameterSctpConnectProjection::failed("diameter_peer_unresolved");
        assert_eq!(failed.outcome, DiameterSctpConnectOutcome::Failed);
        assert_eq!(failed.outcome.as_str(), "failed");
        assert!(!failed.connected);
        assert!(!failed.unsupported_platform);
        assert_eq!(failed.error_code, Some("diameter_peer_unresolved"));

        let unsupported = DiameterSctpError::SctpConnect(SctpError::UnsupportedPlatform);
        let projection = DiameterSctpConnectProjection::from_error(&unsupported);
        assert_eq!(
            projection.outcome,
            DiameterSctpConnectOutcome::UnsupportedPlatform
        );
        assert_eq!(projection.outcome.as_str(), "unsupported_platform");
        assert!(!projection.connected);
        assert!(projection.unsupported_platform);
        assert_eq!(
            projection.error_code,
            Some("diameter_sctp_unsupported_platform")
        );

        let failed = DiameterSctpError::SctpSend(SctpError::UnsupportedFeature {
            feature: "test-only",
        });
        let projection = DiameterSctpConnectProjection::from_error(&failed);
        assert_eq!(projection.outcome, DiameterSctpConnectOutcome::Failed);
        assert!(!projection.connected);
        assert!(!projection.unsupported_platform);
        assert_eq!(projection.error_code, Some("diameter_sctp_send_error"));
    }

    #[test]
    fn diameter_peer_debug_redacts_socket_addresses() {
        let peer = diameter_peer().with_local_addr("127.0.0.1:0".parse().unwrap());

        let debug = format!("{peer:?}");

        assert!(debug.contains("DiameterSctpPeer"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("127.0.0.1"));
        assert!(!debug.contains("3868"));
    }

    #[test]
    fn endpoint_config_rejects_empty_addresses() {
        let mut config = SctpEndpointConfig::one_to_one("127.0.0.1:38412".parse().unwrap());
        config.local_addrs.clear();
        assert!(matches!(
            config.validate(),
            Err(SctpError::InvalidConfig {
                field: "local_addrs",
                ..
            })
        ));
    }

    #[test]
    fn endpoint_config_accepts_bounded_same_family_multihoming() {
        let mut config = SctpEndpointConfig::one_to_one("127.0.0.1:38412".parse().unwrap());
        config.local_addrs.push("127.0.0.2:38412".parse().unwrap());
        assert!(config.validate().is_ok());

        config.local_addrs.push("[::1]:38412".parse().unwrap());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn config_rejects_mixed_ports_and_unbounded_address_sets() {
        let mut mixed_ports = SctpEndpointConfig::one_to_one("127.0.0.1:38412".parse().unwrap());
        mixed_ports
            .local_addrs
            .push("127.0.0.2:38413".parse().unwrap());
        assert!(matches!(
            mixed_ports.validate(),
            Err(SctpError::InvalidConfig {
                field: "local_addrs",
                ..
            })
        ));

        let mut wildcard = SctpEndpointConfig::one_to_one("0.0.0.0:38412".parse().unwrap());
        wildcard
            .local_addrs
            .push("127.0.0.1:38412".parse().unwrap());
        assert!(matches!(
            wildcard.validate(),
            Err(SctpError::InvalidConfig {
                field: "local_addrs",
                ..
            })
        ));

        let mut unbounded = SctpEndpointConfig::one_to_one("127.0.0.1:38412".parse().unwrap());
        unbounded.local_addrs = (1..=MAX_STATIC_MULTIHOMING_ADDRESSES)
            .map(|last| {
                SocketAddr::new(std::net::Ipv4Addr::new(127, 0, 0, last as u8).into(), 38412)
            })
            .collect();
        assert!(unbounded.validate().is_ok());
        unbounded
            .local_addrs
            .push("127.0.1.1:38412".parse().unwrap());
        assert!(matches!(
            unbounded.validate(),
            Err(SctpError::InvalidConfig {
                field: "local_addrs",
                ..
            })
        ));
    }

    #[test]
    fn capabilities_advertise_static_multihoming_on_linux() {
        let capabilities = capabilities();
        assert_eq!(capabilities.platform_supported, cfg!(target_os = "linux"));
        assert_eq!(capabilities.static_multihoming, cfg!(target_os = "linux"));
        assert_eq!(capabilities.authentication_api(), cfg!(target_os = "linux"));
        assert_eq!(capabilities.sender_dry_api(), cfg!(target_os = "linux"));
    }

    #[test]
    fn authenticated_endpoint_rejects_one_to_many_before_socket_setup() {
        let config = SctpEndpointConfig::one_to_many("127.0.0.1:0".parse().unwrap());
        assert!(matches!(
            SctpEndpoint::bind_with_authentication(config, SctpAuthenticationConfig::data()),
            Err(SctpError::InvalidConfig { field: "mode", .. })
        ));
    }

    #[test]
    fn config_accepts_valid_custom_rto_and_heartbeat() {
        let mut config = SctpEndpointConfig::one_to_one("127.0.0.1:38412".parse().unwrap());
        config.rto = RtoConfig {
            initial_ms: Some(500),
            min_ms: Some(100),
            max_ms: Some(2_000),
        };
        config.heartbeat = HeartbeatConfig {
            interval_ms: Some(0),
            path_max_retrans: Some(3),
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn config_rejects_ambiguous_or_internally_unordered_path_tuning() {
        for rto in [
            RtoConfig {
                initial_ms: Some(0),
                ..RtoConfig::default()
            },
            RtoConfig {
                min_ms: Some(0),
                ..RtoConfig::default()
            },
            RtoConfig {
                max_ms: Some(0),
                ..RtoConfig::default()
            },
            RtoConfig {
                min_ms: Some(500),
                max_ms: Some(400),
                ..RtoConfig::default()
            },
            RtoConfig {
                initial_ms: Some(99),
                min_ms: Some(100),
                ..RtoConfig::default()
            },
            RtoConfig {
                initial_ms: Some(501),
                max_ms: Some(500),
                ..RtoConfig::default()
            },
        ] {
            let mut config = SctpConnectConfig::new("127.0.0.1:38412".parse().unwrap());
            config.rto = rto;
            assert!(matches!(
                config.validate(),
                Err(SctpError::InvalidConfig { field: "rto", .. })
            ));
        }

        let mut config = SctpConnectConfig::new("127.0.0.1:38412".parse().unwrap());
        config.heartbeat.path_max_retrans = Some(0);
        assert!(matches!(
            config.validate(),
            Err(SctpError::InvalidConfig {
                field: "heartbeat.path_max_retrans",
                ..
            })
        ));
    }

    #[test]
    fn connect_config_rejects_address_family_mismatch() {
        let mut config = SctpConnectConfig::new("[::1]:38412".parse().unwrap());
        config.local_addrs.push("127.0.0.1:0".parse().unwrap());
        assert!(matches!(
            config.validate(),
            Err(SctpError::InvalidConfig {
                field: "address_family",
                ..
            })
        ));
    }

    #[test]
    fn connect_config_validates_every_local_and_remote_address() {
        let mut config = SctpConnectConfig::new("127.0.0.1:38412".parse().unwrap());
        config.remote_addrs.push("127.0.0.2:38412".parse().unwrap());
        config.local_addrs.extend([
            "127.0.0.3:0".parse::<SocketAddr>().unwrap(),
            "127.0.0.4:0".parse::<SocketAddr>().unwrap(),
        ]);
        assert!(config.validate().is_ok());

        config.remote_addrs.push("[::1]:38413".parse().unwrap());
        assert!(matches!(
            config.validate(),
            Err(SctpError::InvalidConfig {
                field: "remote_addrs",
                ..
            })
        ));
    }

    #[test]
    fn mapped_ipv4_path_identity_preserves_port_and_scope_checks() {
        let v4 = "192.0.2.1:38412".parse().unwrap();
        let mapped = "[::ffff:192.0.2.1]:38412".parse().unwrap();
        assert!(same_sctp_path(v4, mapped));
        assert!(same_sctp_path(mapped, v4));
        assert!(!same_sctp_path(
            v4,
            "[::ffff:192.0.2.1]:38413".parse().unwrap()
        ));
        assert!(!same_sctp_path(
            v4,
            "[::ffff:192.0.2.1%3]:38412".parse().unwrap()
        ));
        assert!(!same_sctp_path(v4, "[::192.0.2.1]:38412".parse().unwrap()));
        assert!(!same_sctp_path(
            v4,
            "[::ffff:192.0.2.2]:38412".parse().unwrap()
        ));
    }

    #[test]
    fn outbound_unordered_sets_sctp_flag() {
        let mut message = OutboundMessage::ordered(Bytes::from_static(b"abc"), 7, NGAP_PPID);
        message.order = DeliveryOrder::Unordered;
        let info = sys_send_info(&message);
        assert_eq!(info.stream_id, 7);
        assert_eq!(info.ppid_network_order, NGAP_PPID.to_network_order());
        assert_ne!(info.flags & opc_libsctp_sys::SCTP_UNORDERED_FLAG, 0);
    }

    #[test]
    fn metrics_snapshot_counts_without_labels() {
        let metrics = SctpMetrics::default();
        metrics.record_tx(11);
        metrics.record_rx(13);
        metrics.record_accept();
        metrics.record_io_error();
        assert_eq!(
            metrics.snapshot(),
            SctpMetricsSnapshot {
                tx_messages: 1,
                tx_bytes: 11,
                rx_messages: 1,
                rx_bytes: 13,
                accepted_associations: 1,
                io_errors: 1,
                accepted_legacy_diameter_zero_ppid_messages: 0,
            }
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn bind_fails_closed_on_unsupported_platform() {
        let config = SctpEndpointConfig::one_to_one("127.0.0.1:38412".parse().unwrap());
        assert!(matches!(
            SctpEndpoint::bind(config),
            Err(SctpError::UnsupportedPlatform)
        ));
    }

    #[cfg(target_os = "linux")]
    async fn recv_data(association: &SctpAssociation) -> InboundMessage {
        loop {
            let message = association.recv().await.unwrap();
            if !message.notification {
                return message;
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn recv_endpoint_data(endpoint: &SctpEndpoint) -> InboundMessage {
        loop {
            let message = endpoint.recv().await.unwrap();
            if !message.notification {
                return message;
            }
        }
    }

    #[cfg(target_os = "linux")]
    struct SctpPathDrop {
        delete_rules: Vec<Vec<String>>,
    }

    #[cfg(target_os = "linux")]
    impl SctpPathDrop {
        fn install(server_ip: &str, server_port: u16) -> Self {
            let port = server_port.to_string();
            let rules = [
                vec![
                    "-p",
                    "sctp",
                    "-s",
                    server_ip,
                    "--sport",
                    port.as_str(),
                    "-j",
                    "DROP",
                ],
                vec![
                    "-p",
                    "sctp",
                    "-d",
                    server_ip,
                    "--dport",
                    port.as_str(),
                    "-j",
                    "DROP",
                ],
            ];
            let mut guard = Self {
                delete_rules: Vec::with_capacity(rules.len()),
            };
            for rule in rules {
                let mut insert = vec!["-w", "5", "-I", "OUTPUT", "1"];
                insert.extend(rule.iter().copied());
                run_iptables(&insert);

                let mut delete = vec![
                    "-w".to_string(),
                    "5".to_string(),
                    "-D".to_string(),
                    "OUTPUT".to_string(),
                ];
                delete.extend(rule.into_iter().map(str::to_string));
                guard.delete_rules.push(delete);
            }
            guard
        }

        fn remove(mut self) {
            while let Some(rule) = self.delete_rules.last() {
                let status = std::process::Command::new("sudo")
                    .arg("-n")
                    .arg("iptables")
                    .args(rule)
                    .status()
                    .expect("remove iptables SCTP qualification rule");
                assert!(
                    status.success(),
                    "iptables SCTP qualification cleanup failed"
                );
                self.delete_rules.pop();
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for SctpPathDrop {
        fn drop(&mut self) {
            for rule in self.delete_rules.iter().rev() {
                let _ = std::process::Command::new("sudo")
                    .arg("-n")
                    .arg("iptables")
                    .args(rule)
                    .status();
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn run_iptables(args: &[&str]) {
        let status = std::process::Command::new("sudo")
            .arg("-n")
            .arg("iptables")
            .args(args)
            .status()
            .expect("execute iptables for SCTP qualification");
        assert!(status.success(), "iptables SCTP qualification rule failed");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_data_message_reports_intact_metadata() {
        let server_addr: SocketAddr = "127.0.0.1:38413".parse().unwrap();
        let server = SctpEndpoint::bind(SctpEndpointConfig::one_to_one(server_addr)).unwrap();
        let (progress, connect) =
            SctpAssociation::connect_with_progress(SctpConnectConfig::new(server_addr));
        let client = connect.await.unwrap();
        assert_eq!(progress.snapshot().stage, SctpConnectStage::Established);
        let accepted = server.accept().await.unwrap();

        let payload = Bytes::from(vec![0x5A_u8; 300]);
        client
            .send(OutboundMessage::ordered(
                payload.clone(),
                1,
                DIAMETER_SCTP_PPID,
            ))
            .await
            .unwrap();

        let received = recv_data(&accepted).await;
        assert_eq!(received.payload, payload);
        assert!(!received.truncated);
        assert!(!received.control_truncated);
        assert_eq!(received.stream_id, 1);
        assert_eq!(received.ppid, DIAMETER_SCTP_PPID);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux SCTP plus passwordless sudo for a port-scoped blackhole"]
    async fn connect_progress_survives_pending_blackhole_timeout() {
        let server = SctpEndpoint::bind(SctpEndpointConfig::one_to_one(
            "127.0.0.1:0".parse().unwrap(),
        ))
        .unwrap();
        let server_addr = server.local_addresses().unwrap()[0];
        let blackhole = SctpPathDrop::install("127.0.0.1", server_addr.port());
        let (progress, connect) =
            SctpAssociation::connect_with_progress(SctpConnectConfig::new(server_addr));

        assert!(tokio::time::timeout(Duration::from_millis(100), connect)
            .await
            .is_err());
        assert_eq!(
            progress.snapshot().stage,
            SctpConnectStage::ConnectInProgress
        );
        blackhole.remove();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux SCTP multihoming plus passwordless sudo for a port-scoped blackhole"]
    async fn diameter_full_policy_progress_survives_multihomed_blackhole_timeout() {
        let mut server_config = SctpEndpointConfig::one_to_one("127.0.0.1:0".parse().unwrap());
        server_config
            .local_addrs
            .push("127.0.0.2:0".parse().unwrap());
        let server = SctpEndpoint::bind(server_config).unwrap();
        let mut remote_addrs = server.local_addresses().unwrap();
        remote_addrs.sort_unstable();
        let primary_blackhole = SctpPathDrop::install("127.0.0.1", remote_addrs[0].port());
        let secondary_blackhole = SctpPathDrop::install("127.0.0.2", remote_addrs[0].port());
        let mut config = SctpConnectConfig::new(remote_addrs[0]);
        config.remote_addrs = remote_addrs;
        let (progress, connect) =
            DiameterSctpAssociation::connect_unprotected_with_config_and_ppid_policies_with_progress(
                config,
                DiameterInboundPpidPolicy::AcceptLegacyZero,
                DiameterOutboundPpidPolicy::LegacyZero,
            );

        assert!(tokio::time::timeout(Duration::from_millis(100), connect)
            .await
            .is_err());
        assert_eq!(
            progress.snapshot().stage,
            SctpConnectStage::ConnectInProgress
        );
        secondary_blackhole.remove();
        primary_blackhole.remove();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_multi_chunk_message_is_not_reported_truncated() {
        let server_addr: SocketAddr = "127.0.0.1:38414".parse().unwrap();
        let server = SctpEndpoint::bind(SctpEndpointConfig::one_to_one(server_addr)).unwrap();
        let client = SctpAssociation::connect(SctpConnectConfig::new(server_addr))
            .await
            .unwrap();
        let accepted = server.accept().await.unwrap();

        // Larger than SCTP_RECV_CHUNK_BYTES so receive spans multiple chunks.
        let payload = Bytes::from(vec![0xC3_u8; 100_000]);
        client
            .send(OutboundMessage::ordered(
                payload.clone(),
                2,
                DIAMETER_SCTP_PPID,
            ))
            .await
            .unwrap();

        let received = recv_data(&accepted).await;
        assert_eq!(received.payload.len(), payload.len());
        assert_eq!(received.payload, payload);
        assert!(!received.truncated);
        assert!(!received.control_truncated);
        assert_eq!(received.stream_id, 2);
        assert_eq!(received.ppid, DIAMETER_SCTP_PPID);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn concurrent_association_receives_preserve_multi_chunk_messages() {
        let server_addr: SocketAddr = "127.0.0.1:38421".parse().unwrap();
        let server = SctpEndpoint::bind(SctpEndpointConfig::one_to_one(server_addr)).unwrap();
        let client = SctpAssociation::connect(SctpConnectConfig::new(server_addr))
            .await
            .unwrap();
        let accepted = server.accept().await.unwrap();
        let first_payload = Bytes::from(vec![0xA1_u8; 100_000]);
        let second_payload = Bytes::from(vec![0xB2_u8; 100_000]);

        let send_both = async {
            client
                .send(OutboundMessage::ordered(
                    first_payload.clone(),
                    1,
                    DIAMETER_SCTP_PPID,
                ))
                .await
                .unwrap();
            client
                .send(OutboundMessage::ordered(
                    second_payload.clone(),
                    2,
                    DIAMETER_SCTP_PPID,
                ))
                .await
                .unwrap();
        };
        let receive_both = async { tokio::join!(recv_data(&accepted), recv_data(&accepted)) };
        let (_, (first_received, second_received)) =
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                tokio::join!(send_both, receive_both)
            })
            .await
            .expect("concurrent multi-chunk receive timed out");

        let mut received = [first_received, second_received];
        received.sort_by_key(|message| message.payload.first().copied());
        assert_eq!(received[0].payload, first_payload);
        assert_eq!(received[0].stream_id, 1);
        assert_eq!(received[1].payload, second_payload);
        assert_eq!(received[1].stream_id, 2);
        assert!(received.iter().all(|message| {
            !message.truncated && !message.control_truncated && message.ppid == DIAMETER_SCTP_PPID
        }));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn concurrent_one_to_many_endpoint_receives_preserve_multi_chunk_messages() {
        let server = Arc::new(
            SctpEndpoint::bind(SctpEndpointConfig::one_to_many(
                "127.0.0.1:0".parse().unwrap(),
            ))
            .unwrap(),
        );
        let server_addr = server.local_addresses().unwrap()[0];
        let client = SctpAssociation::connect(SctpConnectConfig::new(server_addr))
            .await
            .unwrap();
        let first_payload = Bytes::from(vec![0x31_u8; 100_000]);
        let second_payload = Bytes::from(vec![0x42_u8; 100_000]);

        client
            .send(OutboundMessage::ordered(
                first_payload.clone(),
                1,
                DIAMETER_SCTP_PPID,
            ))
            .await
            .unwrap();
        client
            .send(OutboundMessage::ordered(
                second_payload.clone(),
                2,
                DIAMETER_SCTP_PPID,
            ))
            .await
            .unwrap();

        let first_server = Arc::clone(&server);
        let second_server = Arc::clone(&server);
        let (first_received, second_received) =
            tokio::time::timeout(std::time::Duration::from_secs(10), async move {
                tokio::join!(
                    recv_endpoint_data(&first_server),
                    recv_endpoint_data(&second_server)
                )
            })
            .await
            .expect("concurrent one-to-many receive timed out");

        let mut received = [first_received, second_received];
        received.sort_by_key(|message| message.payload.first().copied());
        assert_eq!(received[0].payload, first_payload);
        assert_eq!(received[0].stream_id, 1);
        assert_eq!(received[1].payload, second_payload);
        assert_eq!(received[1].stream_id, 2);
        assert!(received.iter().all(|message| {
            !message.truncated
                && !message.control_truncated
                && message.ppid == DIAMETER_SCTP_PPID
                && message.assoc_id != 0
        }));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_oversized_message_still_fails_closed() {
        let server_addr: SocketAddr = "127.0.0.1:38415".parse().unwrap();
        let mut config = SctpEndpointConfig::one_to_one(server_addr);
        config.max_message_bytes = 1024;
        let server = SctpEndpoint::bind(config).unwrap();
        let client = SctpAssociation::connect(SctpConnectConfig::new(server_addr))
            .await
            .unwrap();
        let accepted = server.accept().await.unwrap();

        client
            .send(OutboundMessage::ordered(
                Bytes::from(vec![0x7E_u8; 4096]),
                0,
                DIAMETER_SCTP_PPID,
            ))
            .await
            .unwrap();

        loop {
            match accepted.recv().await {
                Ok(message) if message.notification => continue,
                Ok(message) => panic!(
                    "oversized message was delivered ({} bytes)",
                    message.payload.len()
                ),
                Err(SctpError::MessageTooLarge { max_message_bytes }) => {
                    assert_eq!(max_message_bytes, 1024);
                    break;
                }
                Err(error) => panic!("unexpected receive error: {error}"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP-AUTH and sender-dry support"]
    async fn loopback_authenticated_association_switches_keys_and_drains() {
        let authentication = SctpAuthenticationConfig::data().with_sha256_preference();
        let mut server_config = SctpEndpointConfig::one_to_one("127.0.0.1:0".parse().unwrap());
        // Lifecycle notifications must remain intact even when the caller's
        // DATA cap is smaller than every typed notification.
        server_config.max_message_bytes = 1;
        let server = SctpEndpoint::bind_with_authentication(server_config, authentication).unwrap();
        let server_addr = server.local_addresses().unwrap()[0];
        let mut client_config = SctpConnectConfig::new(server_addr);
        client_config.max_message_bytes = 1;
        let client = tokio::time::timeout(
            Duration::from_secs(5),
            SctpAssociation::connect_with_authentication(client_config, authentication),
        )
        .await
        .expect("authenticated SCTP connect timed out")
        .unwrap();
        let accepted = tokio::time::timeout(Duration::from_secs(5), server.accept())
            .await
            .expect("authenticated SCTP accept timed out")
            .unwrap();
        assert!(client.is_pristine_rfc6083_auth_state());
        assert!(accepted.is_pristine_rfc6083_auth_state());
        for association in [&client, &accepted] {
            assert!(association
                .local_authenticated_chunks()
                .unwrap()
                .contains(&SCTP_DATA_CHUNK_TYPE));
        }

        let first_key_id = SctpAuthKeyId::new(1).unwrap();
        client
            .install_auth_key(SctpAuthKey::for_rfc6083(first_key_id, vec![0x11; 64]).unwrap())
            .await
            .unwrap();
        assert!(!client.is_pristine_rfc6083_auth_state());
        accepted
            .install_auth_key(SctpAuthKey::for_rfc6083(first_key_id, vec![0x11; 64]).unwrap())
            .await
            .unwrap();
        assert!(!accepted.is_pristine_rfc6083_auth_state());
        client.activate_auth_key(first_key_id).await.unwrap();
        accepted.activate_auth_key(first_key_id).await.unwrap();

        client
            .send(OutboundMessage::ordered(
                Bytes::from_static(b"x"),
                0,
                DIAMETER_SCTP_PPID,
            ))
            .await
            .unwrap();
        assert_eq!(recv_data(&accepted).await.payload, Bytes::from_static(b"x"));

        let (mut client_send, mut client_receive) = client.into_split();
        let (mut server_send, mut server_receive) = accepted.into_split();
        let client_pump = tokio::spawn(async move { while client_receive.recv().await.is_ok() {} });
        let server_pump = tokio::spawn(async move { while server_receive.recv().await.is_ok() {} });

        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                client_send.retire_initial_auth_key(Duration::from_secs(4)),
                server_send.retire_initial_auth_key(Duration::from_secs(4))
            )
        })
        .await
        .expect("initial SCTP-AUTH key retirement timed out")
        .unwrap();

        let second_key_id = first_key_id.next_rfc6083();
        client_send
            .install_auth_key(SctpAuthKey::for_rfc6083(second_key_id, vec![0x22; 64]).unwrap())
            .await
            .unwrap();
        server_send
            .install_auth_key(SctpAuthKey::for_rfc6083(second_key_id, vec![0x22; 64]).unwrap())
            .await
            .unwrap();
        client_send.activate_auth_key(second_key_id).await.unwrap();
        server_send.activate_auth_key(second_key_id).await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                client_send.retire_auth_key(first_key_id, Duration::from_secs(4)),
                server_send.retire_auth_key(first_key_id, Duration::from_secs(4))
            )
        })
        .await
        .expect("SCTP-AUTH retirement timed out")
        .unwrap();
        let (client_dry, server_dry) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                client_send.wait_for_sender_dry_or_shutdown(Duration::from_secs(4)),
                server_send.wait_for_sender_dry_or_shutdown(Duration::from_secs(4))
            )
        })
        .await
        .expect("sender-dry evidence timed out")
        .unwrap();
        assert_eq!(client_dry, SctpSenderDrainOutcome::SenderDry);
        assert_eq!(server_dry, SctpSenderDrainOutcome::SenderDry);

        drop(client_send);
        drop(server_send);
        client_pump.abort();
        server_pump.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_one_to_one_smoke() {
        let server_addr: SocketAddr = "127.0.0.1:38412".parse().unwrap();
        let server = SctpEndpoint::bind(SctpEndpointConfig::one_to_one(server_addr)).unwrap();
        let client = SctpAssociation::connect(SctpConnectConfig::new(server_addr))
            .await
            .unwrap();
        let accepted = server.accept().await.unwrap();

        assert_eq!(
            client.peer_path_health(),
            vec![SctpPathHealth {
                peer_addr: server_addr,
                status: SctpPathStatus::Reachable,
                primary: true,
            }]
        );
        let mut accepted_health_addrs: Vec<_> = accepted
            .peer_path_health()
            .into_iter()
            .map(|path| path.peer_addr)
            .collect();
        accepted_health_addrs.sort_unstable();
        let mut accepted_kernel_addrs = accepted.peer_addresses().unwrap();
        accepted_kernel_addrs.sort_unstable();
        assert_eq!(accepted_health_addrs, accepted_kernel_addrs);

        client
            .send(OutboundMessage::ordered(
                Bytes::from_static(b"ngap"),
                0,
                NGAP_PPID,
            ))
            .await
            .unwrap();
        let received = recv_data(&accepted).await;
        assert_eq!(received.payload, Bytes::from_static(b"ngap"));
        assert_eq!(received.ppid, NGAP_PPID);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP multihoming support"]
    async fn loopback_static_multihoming_binds_and_connects_full_sets() {
        let mut server_config = SctpEndpointConfig::one_to_one("127.0.0.1:0".parse().unwrap());
        server_config
            .local_addrs
            .push("127.0.0.2:0".parse().unwrap());
        server_config.rto = RtoConfig {
            initial_ms: Some(500),
            min_ms: Some(100),
            max_ms: Some(2_000),
        };
        server_config.heartbeat = HeartbeatConfig {
            interval_ms: Some(250),
            path_max_retrans: Some(2),
        };
        let server = SctpEndpoint::bind(server_config).unwrap();
        let mut server_addresses = server.local_addresses().unwrap();
        server_addresses.sort_unstable();
        assert_eq!(server_addresses.len(), 2);
        assert_eq!(server_addresses[0].ip().to_string(), "127.0.0.1");
        assert_eq!(server_addresses[1].ip().to_string(), "127.0.0.2");
        assert_ne!(server_addresses[0].port(), 0);
        assert_eq!(server_addresses[0].port(), server_addresses[1].port());

        let mut client_config = SctpConnectConfig::new(server_addresses[0]);
        client_config.remote_addrs = server_addresses.clone();
        client_config.local_addrs = vec![
            "127.0.0.3:0".parse().unwrap(),
            "127.0.0.4:0".parse().unwrap(),
        ];
        client_config.rto = RtoConfig {
            initial_ms: Some(500),
            min_ms: Some(100),
            max_ms: Some(2_000),
        };
        client_config.heartbeat = HeartbeatConfig {
            interval_ms: Some(250),
            path_max_retrans: Some(2),
        };
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            SctpAssociation::connect(client_config),
        )
        .await
        .expect("multihomed connect timed out")
        .unwrap();
        let accepted = tokio::time::timeout(std::time::Duration::from_secs(5), server.accept())
            .await
            .expect("multihomed accept timed out")
            .unwrap();

        let client_paths = client.peer_path_health();
        assert_eq!(client_paths.len(), 2);
        assert_eq!(client_paths[0].peer_addr, server_addresses[0]);
        assert_eq!(client_paths[1].peer_addr, server_addresses[1]);
        let primary_paths: Vec<_> = client_paths.iter().filter(|path| path.primary).collect();
        assert_eq!(primary_paths.len(), 1);
        assert_eq!(primary_paths[0].status, SctpPathStatus::Reachable);
        assert!(server_addresses.contains(&primary_paths[0].peer_addr));
        let mut accepted_health_addrs: Vec<_> = accepted
            .peer_path_health()
            .into_iter()
            .map(|path| path.peer_addr)
            .collect();
        accepted_health_addrs.sort_unstable();
        let mut accepted_kernel_addrs = accepted.peer_addresses().unwrap();
        accepted_kernel_addrs.sort_unstable();
        assert_eq!(accepted_health_addrs, accepted_kernel_addrs);

        let mut client_local = client.local_addresses().unwrap();
        client_local.sort_unstable();
        assert_eq!(client_local.len(), 2);
        assert_eq!(client_local[0].ip().to_string(), "127.0.0.3");
        assert_eq!(client_local[1].ip().to_string(), "127.0.0.4");

        let mut client_peer = client.peer_addresses().unwrap();
        client_peer.sort_unstable();
        assert_eq!(client_peer, server_addresses);

        let unknown_peer = SocketAddr::new(
            "127.0.0.9".parse::<std::net::IpAddr>().unwrap(),
            server_addresses[0].port(),
        );
        assert!(matches!(
            client.set_primary_peer_path(unknown_peer),
            Err(SctpError::InvalidConfig {
                field: "peer_addr",
                ..
            })
        ));
        client.set_primary_peer_path(server_addresses[1]).unwrap();
        let selected_primary: Vec<_> = client
            .peer_path_health()
            .into_iter()
            .filter(|path| path.primary)
            .collect();
        assert_eq!(selected_primary.len(), 1);
        assert_eq!(selected_primary[0].peer_addr, server_addresses[1]);

        client
            .send(OutboundMessage::ordered(
                Bytes::from_static(b"multihomed-sctp"),
                0,
                NGAP_PPID,
            ))
            .await
            .unwrap();
        let received =
            tokio::time::timeout(std::time::Duration::from_secs(5), recv_data(&accepted))
                .await
                .expect("multihomed payload timed out");
        assert_eq!(received.payload, Bytes::from_static(b"multihomed-sctp"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP and IPv6 loopback support"]
    async fn loopback_dual_stack_multihoming_selects_both_families() {
        for ipv6_first in [false, true] {
            let mut server_config = SctpEndpointConfig::one_to_one("127.0.0.1:0".parse().unwrap());
            server_config.local_addrs.push("[::1]:0".parse().unwrap());
            if ipv6_first {
                server_config.local_addrs.reverse();
            }
            let server = SctpEndpoint::bind(server_config).unwrap();
            let mut addresses = server.local_addresses().unwrap();
            addresses.sort_unstable();
            assert_eq!(addresses.len(), 2);
            assert_eq!(addresses[0].ip().to_string(), "127.0.0.1");
            assert_eq!(addresses[1].ip().to_string(), "::1");
            assert_ne!(addresses[0].port(), 0);
            assert_eq!(addresses[0].port(), addresses[1].port());
            if ipv6_first {
                addresses.reverse();
            }
            let mut config = SctpConnectConfig::new(addresses[0]);
            config.remote_addrs = addresses.clone();
            config.local_addrs = vec!["127.0.0.2:0".parse().unwrap(), "[::1]:0".parse().unwrap()];
            let client =
                tokio::time::timeout(Duration::from_secs(5), SctpAssociation::connect(config))
                    .await
                    .unwrap()
                    .unwrap();
            let accepted = tokio::time::timeout(Duration::from_secs(5), server.accept())
                .await
                .unwrap()
                .unwrap();
            let mut peer_addresses = client.peer_addresses().unwrap();
            peer_addresses.sort_unstable();
            let mut expected = addresses.clone();
            expected.sort_unstable();
            assert_eq!(peer_addresses, expected);
            let mut client_addresses = client.local_addresses().unwrap();
            client_addresses.sort_unstable();
            assert_eq!(client_addresses.len(), 2);
            assert_eq!(client_addresses[0].ip().to_string(), "127.0.0.2");
            assert_eq!(client_addresses[1].ip().to_string(), "::1");

            for address in addresses {
                client.set_primary_peer_path(address).unwrap();
                let paths = client.peer_path_health();
                assert_eq!(paths.len(), 2);
                let primary: Vec<_> = paths.iter().filter(|path| path.primary).collect();
                assert_eq!(primary.len(), 1);
                assert!(same_sctp_path(primary[0].peer_addr, address));
                client
                    .send(OutboundMessage::ordered(
                        Bytes::from_static(b"dual-stack"),
                        1,
                        NGAP_PPID,
                    ))
                    .await
                    .unwrap();
                let received = tokio::time::timeout(Duration::from_secs(5), recv_data(&accepted))
                    .await
                    .unwrap();
                assert_eq!(received.payload, Bytes::from_static(b"dual-stack"));
                assert_eq!(received.stream_id, 1);
                assert_eq!(received.ppid, NGAP_PPID);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP multihoming support"]
    async fn loopback_diameter_uses_explicit_multihoming_config() {
        let mut server_config = SctpEndpointConfig::one_to_one("127.0.0.1:0".parse().unwrap());
        server_config
            .local_addrs
            .push("127.0.0.2:0".parse().unwrap());
        let server = SctpEndpoint::bind(server_config).unwrap();
        let mut server_addresses = server.local_addresses().unwrap();
        server_addresses.sort_unstable();

        let mut client_config = SctpConnectConfig::new(server_addresses[0]);
        client_config.remote_addrs = server_addresses.clone();
        client_config.local_addrs = vec![
            "127.0.0.3:0".parse().unwrap(),
            "127.0.0.4:0".parse().unwrap(),
        ];
        client_config.rto = RtoConfig {
            initial_ms: Some(500),
            min_ms: Some(100),
            max_ms: Some(2_000),
        };
        client_config.heartbeat = HeartbeatConfig {
            interval_ms: Some(250),
            path_max_retrans: Some(2),
        };
        let (progress, connect) =
            DiameterSctpAssociation::connect_unprotected_with_config_and_ppid_policies_with_progress(
                client_config,
                DiameterInboundPpidPolicy::AcceptLegacyZero,
                DiameterOutboundPpidPolicy::Standard,
            );
        let client = tokio::time::timeout(std::time::Duration::from_secs(5), connect)
            .await
            .expect("multihomed Diameter connect timed out")
            .unwrap();
        assert_eq!(progress.snapshot().stage, SctpConnectStage::Established);
        let accepted = tokio::time::timeout(std::time::Duration::from_secs(5), server.accept())
            .await
            .expect("multihomed Diameter association was not accepted")
            .unwrap();

        let outbound = Bytes::from_static(b"diameter-multihomed-request");
        client
            .send_diameter_payload(outbound.clone())
            .await
            .unwrap();
        let received =
            tokio::time::timeout(std::time::Duration::from_secs(5), recv_data(&accepted))
                .await
                .expect("multihomed Diameter request timed out");
        assert_eq!(received.payload, outbound);
        assert_eq!(received.ppid, DIAMETER_SCTP_PPID);

        let inbound = Bytes::from_static(b"diameter-multihomed-answer");
        accepted
            .send(OutboundMessage::ordered(
                inbound.clone(),
                DIAMETER_DEFAULT_STREAM_ID,
                PayloadProtocolIdentifier::new(0),
            ))
            .await
            .unwrap();
        let received = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.recv_diameter_payload(),
        )
        .await
        .expect("multihomed Diameter answer timed out")
        .unwrap();
        assert_eq!(received, inbound);
        assert_eq!(client.peer().remote_addr, server_addresses[0]);
        assert_eq!(client.peer_path_health().len(), 2);
        client.set_primary_peer_path(server_addresses[1]).unwrap();
        assert_eq!(
            client
                .peer_path_health()
                .into_iter()
                .find(|path| path.primary)
                .map(|path| path.peer_addr),
            Some(server_addresses[1])
        );
        assert_eq!(
            client.peer().inbound_ppid_policy,
            DiameterInboundPpidPolicy::AcceptLegacyZero
        );
        assert_eq!(
            client.metrics().accepted_legacy_diameter_zero_ppid_messages,
            1
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux SCTP plus passwordless sudo for path isolation"]
    async fn static_multihoming_survives_primary_path_drop() {
        let mut server_config = SctpEndpointConfig::one_to_one("127.0.0.1:0".parse().unwrap());
        server_config
            .local_addrs
            .push("127.0.0.2:0".parse().unwrap());
        let server = SctpEndpoint::bind(server_config).unwrap();
        let mut server_addresses = server.local_addresses().unwrap();
        server_addresses.sort_unstable();
        let server_port = server_addresses[0].port();

        // Keep the secondary server address unreachable while the association
        // forms, proving that the first address is the live initial path.
        let secondary_block = SctpPathDrop::install("127.0.0.2", server_port);
        let mut client_config = SctpConnectConfig::new(server_addresses[0]);
        client_config.remote_addrs = server_addresses;
        client_config.local_addrs = vec![
            "127.0.0.3:0".parse().unwrap(),
            "127.0.0.4:0".parse().unwrap(),
        ];
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            SctpAssociation::connect(client_config),
        )
        .await
        .expect("primary SCTP path did not connect")
        .unwrap();
        let accepted = tokio::time::timeout(std::time::Duration::from_secs(5), server.accept())
            .await
            .expect("primary SCTP path was not accepted")
            .unwrap();
        client
            .send(OutboundMessage::ordered(
                Bytes::from_static(b"primary-path"),
                0,
                NGAP_PPID,
            ))
            .await
            .unwrap();
        let primary = tokio::time::timeout(std::time::Duration::from_secs(5), recv_data(&accepted))
            .await
            .expect("primary-path payload timed out");
        assert_eq!(primary.payload, Bytes::from_static(b"primary-path"));

        // Make the configured secondary address reachable, then remove the
        // established primary. Delivery must continue on the same association.
        secondary_block.remove();
        let primary_block = SctpPathDrop::install("127.0.0.1", server_port);
        client
            .send(OutboundMessage::ordered(
                Bytes::from_static(b"survived-path-failover"),
                0,
                NGAP_PPID,
            ))
            .await
            .unwrap();
        let failed_over =
            tokio::time::timeout(std::time::Duration::from_secs(45), recv_data(&accepted))
                .await
                .expect("SCTP association did not fail over to the secondary path");
        primary_block.remove();
        assert_eq!(
            failed_over.payload,
            Bytes::from_static(b"survived-path-failover")
        );
    }

    #[cfg(target_os = "linux")]
    async fn diameter_loopback(
        server_addr: SocketAddr,
    ) -> (SctpEndpoint, DiameterSctpAssociation, SctpAssociation) {
        let server = SctpEndpoint::bind(SctpEndpointConfig::one_to_one(server_addr)).unwrap();
        let client = DiameterSctpPeer::new_unprotected(server.local_addresses().unwrap()[0])
            .connect_association()
            .await
            .unwrap();
        let accepted = server.accept().await.unwrap();
        (server, client, accepted)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_diameter_legacy_zero_policy_is_inbound_only_and_counted() {
        let server_addr: SocketAddr = "127.0.0.1:38419".parse().unwrap();
        let server = SctpEndpoint::bind(SctpEndpointConfig::one_to_one(server_addr)).unwrap();
        let client = DiameterSctpPeer::new_unprotected(server_addr)
            .with_inbound_ppid_policy(DiameterInboundPpidPolicy::AcceptLegacyZero)
            .connect_association()
            .await
            .unwrap();
        let accepted = server.accept().await.unwrap();

        let outbound = Bytes::from_static(b"diameter-cer");
        client
            .send_diameter_payload(outbound.clone())
            .await
            .unwrap();
        let received = recv_data(&accepted).await;
        assert_eq!(received.payload, outbound);
        assert_eq!(received.ppid, DIAMETER_SCTP_PPID);

        for (payload, ppid) in [
            (
                Bytes::from_static(b"legacy-zero-cea"),
                PayloadProtocolIdentifier::new(0),
            ),
            (Bytes::from_static(b"standard-diameter"), DIAMETER_SCTP_PPID),
            (
                Bytes::from_static(b"second-legacy-zero"),
                PayloadProtocolIdentifier::new(0),
            ),
        ] {
            accepted
                .send(OutboundMessage::ordered(
                    payload.clone(),
                    DIAMETER_DEFAULT_STREAM_ID,
                    ppid,
                ))
                .await
                .unwrap();
            assert_eq!(client.recv_diameter_payload().await.unwrap(), payload);
        }

        assert_eq!(
            client.peer().inbound_ppid_policy,
            DiameterInboundPpidPolicy::AcceptLegacyZero
        );
        assert_eq!(
            client.metrics().accepted_legacy_diameter_zero_ppid_messages,
            2
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_diameter_explicit_legacy_zero_outbound_does_not_weaken_inbound() {
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = SctpEndpoint::bind(SctpEndpointConfig::one_to_one(bind_addr)).unwrap();
        let server_addr = server.local_addresses().unwrap()[0];
        let client = DiameterSctpPeer::new_unprotected(server_addr)
            .with_outbound_ppid_policy(DiameterOutboundPpidPolicy::LegacyZero)
            .connect_association()
            .await
            .unwrap();
        let accepted = server.accept().await.unwrap();

        let outbound = Bytes::from_static(b"legacy-zero-diameter-cer");
        client
            .send_diameter_payload(outbound.clone())
            .await
            .unwrap();
        let received = recv_data(&accepted).await;
        assert_eq!(received.payload, outbound);
        assert_eq!(received.ppid, PayloadProtocolIdentifier::new(0));
        assert_eq!(
            client.peer().inbound_ppid_policy,
            DiameterInboundPpidPolicy::Strict
        );
        assert_eq!(
            client.peer().outbound_ppid_policy,
            DiameterOutboundPpidPolicy::LegacyZero
        );

        accepted
            .send(OutboundMessage::ordered(
                Bytes::from_static(b"legacy-zero-diameter-cea"),
                DIAMETER_DEFAULT_STREAM_ID,
                PayloadProtocolIdentifier::new(0),
            ))
            .await
            .unwrap();
        let error = client.recv_diameter_payload().await.unwrap_err();
        assert!(matches!(
            error,
            DiameterSctpError::WrongPpid {
                expected: 46,
                actual: 0
            }
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_recv_diameter_payload_skips_leading_notification() {
        let server_addr: SocketAddr = "127.0.0.1:38416".parse().unwrap();
        let (_server, client, accepted) = diameter_loopback(server_addr).await;

        // The client's first inbound message is the COMM_UP association
        // notification; the Diameter payload sent here arrives after it.
        let payload = Bytes::from_static(b"diameter-cea");
        accepted
            .send(OutboundMessage::ordered(
                payload.clone(),
                DIAMETER_DEFAULT_STREAM_ID,
                DIAMETER_SCTP_PPID,
            ))
            .await
            .unwrap();

        let received = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.recv_diameter_payload(),
        )
        .await
        .expect("recv_diameter_payload timed out")
        .unwrap();
        assert_eq!(received, payload);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_diameter_recv_surfaces_transport_notification() {
        let server_addr: SocketAddr = "127.0.0.1:38420".parse().unwrap();
        let (_server, client, _accepted) = diameter_loopback(server_addr).await;

        let inbound = tokio::time::timeout(std::time::Duration::from_secs(5), client.recv())
            .await
            .expect("Diameter SCTP notification timed out")
            .unwrap();
        assert!(matches!(
            inbound,
            DiameterSctpInbound::Notification(Some(
                SctpEvent::AssociationChange { .. } | SctpEvent::PeerAddrChange { .. }
            ))
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_recv_diameter_payload_still_rejects_wrong_ppid() {
        let server_addr: SocketAddr = "127.0.0.1:38417".parse().unwrap();
        let (_server, client, accepted) = diameter_loopback(server_addr).await;

        accepted
            .send(OutboundMessage::ordered(
                Bytes::from_static(b"diameter"),
                DIAMETER_DEFAULT_STREAM_ID,
                reserved_diameter_dtls_ppid(),
            ))
            .await
            .unwrap();

        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.recv_diameter_payload(),
        )
        .await
        .expect("recv_diameter_payload timed out")
        .unwrap_err();
        assert!(matches!(
            error,
            DiameterSctpError::WrongPpid {
                expected: 46,
                actual: 47
            }
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_recv_diameter_payload_surfaces_close_after_shutdown() {
        let server_addr: SocketAddr = "127.0.0.1:38418".parse().unwrap();
        let (server, client, accepted) = diameter_loopback(server_addr).await;

        // Close the peer side: the client sees the shutdown notification,
        // skips it, and the next receive must report Closed, not spin.
        drop(accepted);
        drop(server);

        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.recv_diameter_payload(),
        )
        .await
        .expect("recv_diameter_payload timed out")
        .unwrap_err();
        assert!(matches!(
            error,
            DiameterSctpError::SctpRecv(SctpError::Closed)
        ));
        assert_eq!(error.as_str(), "diameter_sctp_recv_error");

        // Both close(2) and SHUT_RDWR preserve queued sends before SHUTDOWN.
        for explicit_shutdown in [false, true] {
            let (_server, client, accepted) =
                diameter_loopback("127.0.0.1:0".parse().unwrap()).await;
            for value in 0..8_u8 {
                accepted
                    .send(OutboundMessage::ordered(
                        Bytes::from(vec![value; 1024]),
                        0,
                        DIAMETER_SCTP_PPID,
                    ))
                    .await
                    .expect("queue final response");
            }
            if explicit_shutdown {
                accepted.abort_handle().abort();
                assert!(!accepted.health().socket_open);
            }
            drop(accepted);
            for value in 0..8_u8 {
                let payload =
                    tokio::time::timeout(Duration::from_secs(5), client.recv_diameter_payload())
                        .await
                        .expect("bounded queued delivery")
                        .expect("queued response survives close");
                assert_eq!(payload, Bytes::from(vec![value; 1024]));
            }
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(5), client.recv_diameter_payload())
                    .await
                    .expect("bounded shutdown"),
                Err(DiameterSctpError::SctpRecv(SctpError::Closed))
            ));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires Linux kernel SCTP support"]
    async fn loopback_wire_abort_closes_with_live_handles_and_pending_receive() {
        use std::future::Future;
        let (_server, client, accepted) = diameter_loopback("127.0.0.1:0".parse().unwrap()).await;
        // Drain COMM_UP before suspending a read on the association we abort.
        while accepted
            .imp
            .recv_buffered()
            .await
            .expect("buffered events")
            .is_some()
        {}
        let abort = accepted.abort_handle();
        let mut pending = Box::pin(accepted.recv());
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        abort
            .abort_on_wire()
            .expect("abort established association");
        assert!(!accepted.health().socket_open);
        let event = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let received = client
                    .association
                    .recv()
                    .await
                    .expect("peer terminal notification");
                if !matches!(
                    received.event,
                    Some(SctpEvent::AssociationChange { state: 0, .. })
                ) {
                    break received.event;
                }
            }
        })
        .await
        .expect("bounded peer abort");
        assert!(
            matches!(event, Some(SctpEvent::AssociationChange { state: 1, .. })),
            "ABORT must produce COMM_LOST, not graceful shutdown: {event:?}"
        );
        assert!(tokio::time::timeout(Duration::from_secs(1), pending)
            .await
            .expect("pending read interrupted")
            .is_err());
        abort.abort_on_wire().expect("idempotent abort");
        assert!(matches!(
            accepted
                .send(OutboundMessage::ordered(
                    Bytes::from_static(b"after abort"),
                    0,
                    DIAMETER_SCTP_PPID
                ))
                .await,
            Err(SctpError::Closed)
        ));

        // The payload facade leaves Diameter parsing to its caller. That caller
        // must retain the same wire-abort authority as a raw association.
        let (_listener, facade, peer) = diameter_loopback("127.0.0.1:0".parse().unwrap()).await;
        peer.send(OutboundMessage::ordered(
            Bytes::from_static(b"bad"),
            0,
            DIAMETER_SCTP_PPID,
        ))
        .await
        .expect("malformed Diameter payload");
        assert_eq!(
            facade.recv_diameter_payload().await.unwrap(),
            Bytes::from_static(b"bad")
        );
        let facade_abort = facade.abort_handle();
        facade_abort
            .abort_on_wire()
            .expect("caller aborts unparseable Diameter");
        assert!(!facade.health().socket_open);
        let event = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let message = peer.recv().await.expect("peer terminal notification");
                if matches!(message.event, Some(SctpEvent::AssociationChange { state, .. }) if state != 0)
                    || matches!(message.event, Some(SctpEvent::Shutdown { .. })) {
                    break message.event;
                }
            }
        })
        .await
        .expect("bounded facade abort");
        assert!(
            matches!(event, Some(SctpEvent::AssociationChange { state: 1, .. })),
            "facade caller must produce COMM_LOST: {event:?}"
        );
        facade_abort
            .abort_on_wire()
            .expect("idempotent facade abort");
    }

    #[tokio::test]
    async fn stream_reconfiguration_policy_bounds_and_dtls_prohibition() {
        let endpoint = SctpEndpointConfig::one_to_one("127.0.0.1:38412".parse().unwrap());
        assert_eq!(
            endpoint.stream_reconfig,
            SctpStreamReconfigPolicy::disabled()
        );
        assert!(!endpoint.stream_reconfig.is_enabled());
        let enabled_endpoint =
            endpoint.with_stream_reconfiguration(SctpStreamReconfigPolicy::all_enabled());
        assert!(enabled_endpoint.stream_reconfig.is_enabled());

        let connect = SctpConnectConfig::new("127.0.0.1:38412".parse().unwrap());
        assert_eq!(
            connect.stream_reconfig,
            SctpStreamReconfigPolicy::disabled()
        );
        let enabled_connect =
            connect.with_stream_reconfiguration(SctpStreamReconfigPolicy::stream_resets_only());
        assert_eq!(
            enabled_connect.stream_reconfig,
            SctpStreamReconfigPolicy {
                reset_streams: true,
                reset_association: false,
                add_streams: false,
            }
        );

        for bits in 0_u32..=0x07 {
            let sys = opc_libsctp_sys::StreamResetConfig::from_bits(bits).unwrap();
            let policy = policy_from_sys_stream_reset(sys);
            assert_eq!(sys_stream_reset_config(policy), sys);
            assert_eq!(policy.is_enabled(), bits != 0);
        }
        assert_eq!(
            sys_stream_reset_direction(SctpStreamResetDirection::Incoming).to_flags(),
            0x01
        );
        assert_eq!(
            sys_stream_reset_direction(SctpStreamResetDirection::Outgoing).to_flags(),
            0x02
        );
        assert_eq!(
            sys_stream_reset_direction(SctpStreamResetDirection::Both).to_flags(),
            0x03
        );

        assert!(validate_reset_streams_request(&[]).is_ok());
        assert!(validate_reset_streams_request(&[0; MAX_RESET_STREAM_IDS]).is_ok());
        assert!(matches!(
            validate_reset_streams_request(&[0; MAX_RESET_STREAM_IDS + 1]),
            Err(SctpError::InvalidConfig {
                field: "streams",
                ..
            })
        ));
        assert!(validate_add_streams_request(1, 0).is_ok());
        assert!(validate_add_streams_request(0, 1).is_ok());
        assert!(matches!(
            validate_add_streams_request(0, 0),
            Err(SctpError::InvalidConfig {
                field: "add_streams",
                ..
            })
        ));

        #[cfg(target_os = "linux")]
        {
            let (pristine, _peer1) = platform::synthetic_authenticated_association_for_test(
                SctpStreamReconfigPolicy::disabled(),
            );
            assert!(!pristine.has_stream_reconfiguration_enabled());
            assert!(
                pristine.is_pristine_rfc6083_auth_state(),
                "disabled stream reconfiguration keeps authenticated association RFC 6083 pristine"
            );
            assert!(matches!(
                pristine.reset_streams(
                    SctpStreamResetDirection::Outgoing,
                    &[0; MAX_RESET_STREAM_IDS + 1]
                ),
                Err(SctpError::InvalidConfig {
                    field: "streams",
                    ..
                })
            ));
            assert!(matches!(
                pristine.add_streams(0, 0),
                Err(SctpError::InvalidConfig {
                    field: "add_streams",
                    ..
                })
            ));
            // Attempting to enable stream reconfiguration permanently marks the
            // association ineligible for DTLS-over-SCTP protection even if the
            // underlying socket rejects IPPROTO_SCTP options.
            let _ =
                pristine.set_stream_reconfiguration(SctpStreamReconfigPolicy::stream_resets_only());
            assert!(pristine.has_stream_reconfiguration_enabled());
            assert!(
                !pristine.is_pristine_rfc6083_auth_state(),
                "enabling stream reconfiguration must disqualify RFC 6083 DTLS binding"
            );

            let (preconfigured, _peer2) = platform::synthetic_authenticated_association_for_test(
                SctpStreamReconfigPolicy::all_enabled(),
            );
            assert!(preconfigured.has_stream_reconfiguration_enabled());
            assert!(!preconfigured.is_pristine_rfc6083_auth_state());
        }

        #[cfg(unix)]
        {
            use std::io::Read;
            use std::os::fd::AsFd;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut peer = std::net::TcpStream::connect(addr).unwrap();
            let (accepted, _) = listener.accept().unwrap();
            set_socket_abort_on_close(accepted.as_fd()).unwrap();
            drop(accepted);
            let mut buf = [0_u8; 8];
            assert_eq!(
                peer.read(&mut buf).unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn loopback_stream_reconfiguration_enables_options_and_processes_reconfig_events() {
        let policy = SctpStreamReconfigPolicy::all_enabled();
        let server = match SctpEndpoint::bind(
            SctpEndpointConfig::one_to_one("127.0.0.1:0".parse().unwrap())
                .with_stream_reconfiguration(policy),
        ) {
            Ok(server) => server,
            Err(SctpError::Io {
                operation: "socket",
                source,
            }) => {
                assert!(opc_libsctp_sys::is_sctp_capability_unavailable(&source));
                return;
            }
            Err(other) => panic!("unexpected stream-reconfig endpoint bind error: {other}"),
        };
        let server_addr = server.local_addresses().unwrap()[0];
        let client_connect = SctpAssociation::connect(
            SctpConnectConfig::new(server_addr).with_stream_reconfiguration(policy),
        );
        let (client, accepted) = tokio::join!(client_connect, server.accept());
        let client = client.unwrap();
        let accepted = accepted.unwrap();

        assert!(client.has_stream_reconfiguration_enabled());
        assert!(accepted.has_stream_reconfiguration_enabled());
        assert_eq!(client.stream_reconfiguration().unwrap(), policy);
        assert_eq!(accepted.stream_reconfiguration().unwrap(), policy);

        client
            .send(OutboundMessage::ordered(
                Bytes::from_static(b"before-reset"),
                1,
                NGAP_PPID,
            ))
            .await
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let message = accepted.recv().await.unwrap();
                if !message.notification {
                    break message;
                }
            }
        })
        .await
        .expect("bounded pre-reset payload delivery");
        assert_eq!(first.payload, Bytes::from_static(b"before-reset"));
        assert_eq!(first.stream_id, 1);

        client
            .reset_streams(SctpStreamResetDirection::Outgoing, &[1])
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let item = accepted.recv().await.unwrap();
                if matches!(item.event, Some(SctpEvent::StreamReset { .. })) {
                    break item.event;
                }
            }
        })
        .await
        .expect("bounded stream reset notification");
        assert!(matches!(
            event,
            Some(SctpEvent::StreamReset {
                incoming: true,
                status: SctpReconfigurationStatus::Completed,
                ..
            })
        ));

        client
            .send(OutboundMessage::ordered(
                Bytes::from_static(b"after-reset"),
                1,
                NGAP_PPID,
            ))
            .await
            .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let message = accepted.recv().await.unwrap();
                if !message.notification {
                    break message;
                }
            }
        })
        .await
        .expect("bounded post-reset payload delivery");
        assert_eq!(second.payload, Bytes::from_static(b"after-reset"));
        assert_eq!(second.stream_id, 1);
    }
}
