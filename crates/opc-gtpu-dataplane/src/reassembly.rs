//! Post-reassembly downlink consumer for the kernel outer-fragment handoff.
//!
//! The tc downlink program passes outer IPv4 fragments to the kernel stack
//! unchanged (`TC_ACT_OK`); the kernel reassembles them under its bounded
//! `ipfrag` accounting and delivers exactly one complete UDP/2152 datagram to
//! the socket bound on the concrete local S2b-U address (never `0.0.0.0`).
//! This module is the SDK consumer for that re-entry point:
//! [`GtpuReassemblyConsumer::process`] mirrors the tc fast path's PDR
//! resolution, endpoint-binding validation, complete Active commit-graph
//! authorization, and inner destination checks, and returns the decapsulated
//! inner packet with its output bearer mark. Non-G-PDU GTP-U (echo, error
//! indication) is handed back for the control plane, matching the fast
//! path's pass-through.
//!
//! Deliberate, documented divergences from the tc fast path:
//!
//! - Checksum verification is the kernel's: socket delivery implies the
//!   kernel accepted the reassembled datagram, so the consumer performs no
//!   checksum probes of its own.
//! - Envelope padding strictness differs: tc requires the UDP end to equal
//!   the IPv4 end and drops padded envelopes, while the kernel strips layer-2
//!   padding before socket delivery, so a padded envelope that tc would drop
//!   unfragmented is accepted here after reassembly.
//! - The ingress ifindex and local destination are taken from the kernel's
//!   `IP_PKTINFO` control message. A positive per-datagram ifindex must match
//!   the sealed [`GtpuReassemblySocket`]; kernels that report zero after
//!   reassembly use only that socket's kernel-enforced `SO_BINDTODEVICE`
//!   identity. The SDK never substitutes an unverified caller value.
//!
//! The consumer's counters are userspace-side and deliberately *not* part of
//! the eBPF backend's identity-bound `datapath_snapshot` counters: the
//! snapshot aggregates the tc datapath's per-CPU maps, while these count the
//! post-reassembly socket path. Operators should monitor both.
//!
//! Socket lifecycle guidance for the embedding ePDG: call
//! [`GtpuReassemblySocket::set_receive_buffer_size`] for the expected
//! reassembled burst (kernel UDP buffer overruns drop silently and are not
//! visible in these counters), and shut down in reverse order —
//! detach the tc datapath first or close the consumer socket last — because
//! fragments arriving after the socket closes are answered with ICMP port
//! unreachable toward the PGW. Reassembly itself stays in the kernel, so
//! fragment memory and time are bounded by `net.ipv4.ipfrag_*` rather than
//! by any SDK state; the SDK never holds a userspace fragment cache.
//! Delivery of the decapsulated inner packet (route/XFRM injection) is the
//! embedding ePDG's choice and is deliberately out of scope here.

use std::fmt;
use std::net::Ipv4Addr;

use opc_gtpu_ebpf_common::{
    parse_gtpu_tpdu, DownlinkBindingMismatch, DownlinkEndpointBinding, MarkedBearerOwner,
    MarkedDownlinkPdr, PdpContextCommit, UplinkFar, UplinkFarKey, MAX_REASSEMBLED_GTPU_LEN,
};

use crate::model::GtpBearerMark;

mod ipv6_fragment;
pub use ipv6_fragment::{
    Ipv6ExpiredFragmentTrain, Ipv6FragmentReassembler, Ipv6FragmentReassemblyConfig,
    Ipv6FragmentReassemblyCounters, Ipv6FragmentReassemblyError, Ipv6FragmentReassemblyKey,
    Ipv6FragmentReassemblyOutcome, IPV6_FRAGMENT_REASSEMBLY_TIMEOUT,
};

// The reassembly bounds type and the GTP-U service port are referenced only by
// the sysctl and socket surfaces below, which are themselves Linux-only, so
// their imports carry the same gate instead of an `allow(unused_imports)`.
#[cfg(target_os = "linux")]
use crate::model::GTPU_PORT;
#[cfg(target_os = "linux")]
use opc_gtpu_ebpf_common::GtpuReassemblyBounds;

/// Read the live per-netns IPv4 reassembly bounds for capability reporting.
///
/// Returns `None` when either sysctl is unreadable; the bounds are never
/// fabricated from defaults, so a capability report carrying `None` means
/// "kernel limits unknown", not "kernel defaults".
#[cfg(target_os = "linux")]
#[must_use]
pub fn linux_reassembly_bounds() -> Option<GtpuReassemblyBounds> {
    fn read_sysctl_u32(path: &str) -> Option<u32> {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|value| value.trim().parse().ok())
    }
    Some(GtpuReassemblyBounds {
        max_inflight_bytes: read_sysctl_u32("/proc/sys/net/ipv4/ipfrag_high_thresh")?,
        timeout_seconds: read_sysctl_u32("/proc/sys/net/ipv4/ipfrag_time")?,
    })
}

/// Bounded Linux IPv4 fragment-reassembly counters from `/proc/net/snmp`.
///
/// Linux exposes timeout failures separately and all other failed fragment
/// sets (including conflicting overlaps and resource-pressure evictions) as
/// one aggregate. It does not expose stable per-cause overlap and resource
/// counters, so callers must not infer either individual cause from
/// [`failed`](Self::failed).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GtpuKernelIpv4ReassemblyStats {
    /// Received IPv4 fragments that required reassembly (`ReasmReqds`).
    pub fragments_requested: u64,
    /// Fragment sets successfully reassembled (`ReasmOKs`).
    pub succeeded: u64,
    /// Fragment sets evicted after their bounded timeout (`ReasmTimeout`).
    pub timed_out: u64,
    /// All failed fragment sets (`ReasmFails`), including conflicting
    /// overlaps, resource-pressure eviction, malformed sets, and timeouts.
    pub failed: u64,
}

/// Stable, redaction-safe failure reading Linux IPv4 reassembly counters.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GtpuKernelReassemblyStatsError {
    /// `/proc/net/snmp` could not be opened or read.
    Unavailable,
    /// The bounded input was oversized, non-UTF-8, incomplete, duplicated,
    /// non-numeric, or otherwise malformed.
    Malformed,
}

#[cfg(target_os = "linux")]
impl GtpuKernelReassemblyStatsError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "gtpu_kernel_reassembly_stats_unavailable",
            Self::Malformed => "gtpu_kernel_reassembly_stats_malformed",
        }
    }
}

#[cfg(target_os = "linux")]
impl fmt::Display for GtpuKernelReassemblyStatsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for GtpuKernelReassemblyStatsError {}

#[cfg(target_os = "linux")]
const MAX_PROC_NET_SNMP_BYTES: usize = 64 * 1024;

#[cfg(target_os = "linux")]
fn parse_linux_ipv4_reassembly_stats(
    input: &str,
) -> Result<GtpuKernelIpv4ReassemblyStats, GtpuKernelReassemblyStatsError> {
    if input.len() > MAX_PROC_NET_SNMP_BYTES {
        return Err(GtpuKernelReassemblyStatsError::Malformed);
    }

    let mut parsed = None;
    let mut lines = input.lines();
    while let Some(header_line) = lines.next() {
        if header_line.split_whitespace().next() != Some("Ip:") {
            continue;
        }
        if parsed.is_some() {
            return Err(GtpuKernelReassemblyStatsError::Malformed);
        }
        let value_line = lines
            .next()
            .ok_or(GtpuKernelReassemblyStatsError::Malformed)?;
        let mut headers = header_line.split_whitespace();
        let mut values = value_line.split_whitespace();
        if headers.next() != Some("Ip:") || values.next() != Some("Ip:") {
            return Err(GtpuKernelReassemblyStatsError::Malformed);
        }
        let headers = headers.collect::<Vec<_>>();
        let values = values.collect::<Vec<_>>();
        if headers.len() != values.len() || headers.is_empty() {
            return Err(GtpuKernelReassemblyStatsError::Malformed);
        }

        let mut stats = GtpuKernelIpv4ReassemblyStats::default();
        let mut required_fields = 0_u8;
        for (header, value) in headers.into_iter().zip(values) {
            let (slot, bit) = match header {
                "ReasmReqds" => (&mut stats.fragments_requested, 1_u8),
                "ReasmOKs" => (&mut stats.succeeded, 2_u8),
                "ReasmTimeout" => (&mut stats.timed_out, 4_u8),
                "ReasmFails" => (&mut stats.failed, 8_u8),
                _ => continue,
            };
            if required_fields & bit != 0 {
                return Err(GtpuKernelReassemblyStatsError::Malformed);
            }
            *slot = value
                .parse::<u64>()
                .map_err(|_| GtpuKernelReassemblyStatsError::Malformed)?;
            required_fields |= bit;
        }
        if required_fields != 0b1111 {
            return Err(GtpuKernelReassemblyStatsError::Malformed);
        }
        parsed = Some(stats);
    }

    parsed.ok_or(GtpuKernelReassemblyStatsError::Malformed)
}

/// Read a bounded, typed snapshot of Linux IPv4 fragment-reassembly counters.
///
/// The reader consumes at most 64 KiB, validates the paired `Ip:` header/value
/// rows and exact required field cardinality, and never includes procfs input
/// or I/O details in its error surface.
///
/// # Errors
///
/// Returns a stable [`GtpuKernelReassemblyStatsError`] when procfs is
/// unavailable or malformed.
#[cfg(target_os = "linux")]
pub fn read_linux_ipv4_reassembly_stats(
) -> Result<GtpuKernelIpv4ReassemblyStats, GtpuKernelReassemblyStatsError> {
    use std::io::Read;

    let file = std::fs::File::open("/proc/net/snmp")
        .map_err(|_| GtpuKernelReassemblyStatsError::Unavailable)?;
    let mut bytes = Vec::with_capacity(4 * 1024);
    file.take((MAX_PROC_NET_SNMP_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| GtpuKernelReassemblyStatsError::Unavailable)?;
    if bytes.len() > MAX_PROC_NET_SNMP_BYTES {
        return Err(GtpuKernelReassemblyStatsError::Malformed);
    }
    let input =
        std::str::from_utf8(&bytes).map_err(|_| GtpuKernelReassemblyStatsError::Malformed)?;
    parse_linux_ipv4_reassembly_stats(input)
}

#[cfg(target_os = "linux")]
fn authoritative_ingress_ifindex(
    reported_ifindex: i32,
    socket_ifindex: u32,
) -> std::io::Result<u32> {
    if socket_ifindex == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sealed reassembly socket ifindex must be positive",
        ));
    }
    let reported_ifindex = u32::try_from(reported_ifindex).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid kernel ingress ifindex",
        )
    })?;
    if reported_ifindex == 0 {
        return Ok(socket_ifindex);
    }
    if reported_ifindex != socket_ifindex {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "kernel ingress ifindex conflicts with the managed interface",
        ));
    }
    Ok(reported_ifindex)
}

#[cfg(target_os = "linux")]
fn validate_reassembly_socket_address(
    local: std::net::SocketAddr,
    expected_address: impl Into<std::net::IpAddr>,
    expected_port: u16,
) -> std::io::Result<()> {
    let expected_address = expected_address.into();
    if expected_address.is_unspecified() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reassembly socket must use a concrete UDP bind",
        ));
    }
    match local {
        local if local.ip() == expected_address && local.port() == expected_port => Ok(()),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "reassembly socket local binding changed",
        )),
    }
}

#[cfg(target_os = "linux")]
fn validate_reassembly_interface_name(interface_name: &str) -> std::io::Result<()> {
    let bytes = interface_name.as_bytes();
    if bytes.is_empty() || bytes.len() >= nix::libc::IFNAMSIZ || bytes.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid reassembly interface name",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_bound_device_readback(
    expected_name: &std::ffi::OsStr,
    expected_ifindex: u32,
    observed_name: &std::ffi::OsStr,
    observed_ifindex: u32,
) -> std::io::Result<()> {
    if expected_name.is_empty()
        || expected_ifindex == 0
        || observed_name.is_empty()
        || observed_ifindex == 0
        || observed_name != expected_name
        || observed_ifindex != expected_ifindex
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "reassembly socket device binding is not authoritative",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_reassembly_envelope_flags(
    flags: nix::sys::socket::MsgFlags,
) -> std::io::Result<()> {
    if flags
        .intersects(nix::sys::socket::MsgFlags::MSG_TRUNC | nix::sys::socket::MsgFlags::MSG_CTRUNC)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "truncated reassembly datagram envelope",
        ));
    }
    Ok(())
}

/// Exact outer provenance of one reassembled downlink GTP-U datagram.
///
/// The consumer receives these values from the delivery socket: peer address
/// and source port from the datagram source and the local destination from
/// `IP_PKTINFO`. A positive packet-info ifindex must match the sealed socket;
/// a zero packet-info ifindex uses only the same socket's live, verified
/// `SO_BINDTODEVICE` identity. These values authorize the datagram against the
/// same canonical
/// [`DownlinkEndpointBinding`] as the tc fast path.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DownlinkOuterProvenance {
    peer_address: Ipv4Addr,
    local_address: Ipv4Addr,
    ingress_ifindex: u32,
    source_port: u16,
}

impl DownlinkOuterProvenance {
    /// Construct one canonical provenance. Unspecified addresses and a zero
    /// ifindex cannot authorize anything and return `None`.
    // Minted from packet info, or from the IPv4 arm of control provenance.
    #[must_use]
    pub(crate) fn new(
        peer_address: Ipv4Addr,
        local_address: Ipv4Addr,
        ingress_ifindex: u32,
        source_port: u16,
    ) -> Option<Self> {
        if peer_address.is_unspecified() || local_address.is_unspecified() || ingress_ifindex == 0 {
            return None;
        }
        Some(Self {
            peer_address,
            local_address,
            ingress_ifindex,
            source_port,
        })
    }

    /// Return the outer peer (PGW) address.
    #[must_use]
    pub const fn peer_address(&self) -> Ipv4Addr {
        self.peer_address
    }

    /// Return the local outer destination address.
    #[must_use]
    pub const fn local_address(&self) -> Ipv4Addr {
        self.local_address
    }

    /// Return the ingress interface index the datagram arrived on.
    #[must_use]
    pub const fn ingress_ifindex(&self) -> u32 {
        self.ingress_ifindex
    }

    /// Return the outer UDP source port.
    #[must_use]
    pub const fn source_port(&self) -> u16 {
        self.source_port
    }
}

impl fmt::Debug for DownlinkOuterProvenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownlinkOuterProvenance")
            .field("peer_address", &"<redacted>")
            .field("local_address", &"<redacted>")
            .field("ingress_ifindex", &"<redacted>")
            .field("source_port", &"<redacted>")
            .finish()
    }
}

/// Sealed Linux UDP/2152 socket for authoritative post-reassembly delivery.
///
/// [`GtpuReassemblySocket::bind`] applies `SO_BINDTODEVICE` before `bind(2)`,
/// derives a positive ifindex from the interface name, binds a concrete local
/// IPv4 address, enables `IP_PKTINFO`, and verifies the kernel's device
/// readback before returning. Private fields and the absence of a wrapping
/// constructor prevent an ordinary unbound socket from becoming
/// authoritative.
#[cfg(target_os = "linux")]
pub struct GtpuReassemblySocket {
    socket: std::net::UdpSocket,
    control_identity: std::sync::Arc<()>,
    interface_name: std::ffi::OsString,
    ingress_ifindex: u32,
    local_address: std::net::IpAddr,
    port: u16,
    /// Cumulative kernel receive-queue drops reported by `SO_RXQ_OVFL`.
    queue_drops: std::sync::atomic::AtomicU32,
}

#[cfg(target_os = "linux")]
impl fmt::Debug for GtpuReassemblySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GtpuReassemblySocket")
            .field("interface_name", &"<redacted>")
            .field("ingress_ifindex", &"<redacted>")
            .field("local_address", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl GtpuReassemblySocket {
    /// Bind a sealed post-reassembly socket to `interface_name` and the
    /// concrete local S2b-U `local_address` on UDP/2152.
    ///
    /// `SO_BINDTODEVICE` is set before `bind(2)`. The returned identity comes
    /// from positive interface-name lookup plus exact kernel socket-option
    /// readback; no caller-provided ifindex is accepted.
    ///
    /// # Linux capability contract
    ///
    /// `sock_bindtoindex_locked()` (`net/core/sock.c`) gates on
    /// `sk->sk_bound_dev_if && !ns_capable(net->user_ns, CAP_NET_RAW)`, so the
    /// capability is consulted only for a socket that is *already*
    /// device-bound. The socket this call creates is normally unbound, and on
    /// upstream mainline since v5.7 (commit `c427bfec18f2`) its first device
    /// bind is therefore not capability-gated; upstream mainline before v5.7
    /// gates every device bind, in a function then named
    /// `sock_setbindtodevice_locked()`. A `sock_create` cgroup hook may
    /// nonetheless write `sk_bound_dev_if` during `socket(2)` (`ip vrf exec` is
    /// one such mechanism), and re-binding such a socket -- including to the
    /// same device -- does require `CAP_NET_RAW` in the user namespace that
    /// *owns* this network namespace, not merely in this network namespace. An
    /// unknown interface never reaches the kernel option at all: it fails this
    /// function's own `if_nametoindex` lookup first. Every version above scopes
    /// upstream mainline only; distribution kernels backport independently.
    /// This covers the kernel's own check only; LSM (for example SELinux) and
    /// seccomp policy are out of scope.
    ///
    /// # Errors
    ///
    /// Returns a redaction-safe `InvalidInput` for an empty/unknown interface
    /// or unspecified address. Socket creation, device binding, address
    /// binding, packet-info setup, or mismatched kernel readback return stable
    /// operation labels without the interface name or address.
    pub fn bind(local_address: Ipv4Addr, interface_name: &str) -> std::io::Result<Self> {
        Self::bind_on_port(local_address.into(), interface_name, GTPU_PORT)
    }

    /// Bind either control family; IPv6 never enters the IPv4 reassembly API.
    pub(crate) fn bind_control(
        local_address: std::net::IpAddr,
        interface_name: &str,
    ) -> std::io::Result<Self> {
        Self::bind_on_port(local_address, interface_name, GTPU_PORT)
    }

    /// Bind the backend-owned queue that receives authorized over-MTU G-PDUs
    /// steered away from UDP/2152 by tc
    /// ([`opc_gtpu_ebpf_common::GTPU_PACKET_TOO_BIG_QUEUE_PORT`]). A flood of
    /// such packets therefore fills only this queue, never the shared queue
    /// that carries Echo and reassembled G-PDUs.
    pub(crate) fn bind_packet_too_big_queue(
        local_address: Ipv4Addr,
        interface_name: &str,
    ) -> std::io::Result<Self> {
        Self::bind_on_port(
            local_address.into(),
            interface_name,
            opc_gtpu_ebpf_common::GTPU_PACKET_TOO_BIG_QUEUE_PORT,
        )
    }

    /// Bind the backend-owned queue that receives authorized G-PDUs whose
    /// inner IPv4 packet is a fragment, steered away from UDP/2152 by tc
    /// ([`opc_gtpu_ebpf_common::GTPU_INNER_FRAGMENT_QUEUE_PORT`]). Its
    /// receive buffer is this queue's own budget: a flood of inner fragments
    /// fills only it, never the packet-too-big queue or the shared queue.
    pub(crate) fn bind_inner_fragment_queue(
        local_address: Ipv4Addr,
        interface_name: &str,
    ) -> std::io::Result<Self> {
        Self::bind_on_port(
            local_address.into(),
            interface_name,
            opc_gtpu_ebpf_common::GTPU_INNER_FRAGMENT_QUEUE_PORT,
        )
    }

    /// Borrow this sealed socket's kernel receive queue for readiness
    /// registration.
    ///
    /// Callers inside the crate only. The descriptor is never exposed to a
    /// consumer: a readiness source registers it in a private epoll instance
    /// and exposes that instance instead.
    pub(crate) fn readiness_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd as _;

        self.socket.as_fd()
    }

    fn bind_on_port(
        local_address: std::net::IpAddr,
        interface_name: &str,
        port: u16,
    ) -> std::io::Result<Self> {
        use nix::sys::socket::{
            bind, getsockopt, setsockopt, socket, sockopt, AddressFamily, SockFlag, SockType,
            SockaddrStorage,
        };
        use std::ffi::OsString;
        use std::os::fd::{AsFd, AsRawFd};

        if local_address.is_unspecified() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid reassembly socket identity",
            ));
        }
        validate_reassembly_interface_name(interface_name)?;
        let interface_name = OsString::from(interface_name);
        let ingress_ifindex =
            nix::net::if_::if_nametoindex(interface_name.as_os_str()).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "reassembly interface lookup failed",
                )
            })?;
        if ingress_ifindex == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "reassembly interface lookup returned zero",
            ));
        }

        let fd = socket(
            if local_address.is_ipv4() {
                AddressFamily::Inet
            } else {
                AddressFamily::Inet6
            },
            SockType::Datagram,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .map_err(|error| {
            let error = std::io::Error::from(error);
            std::io::Error::new(error.kind(), "reassembly socket creation failed")
        })?;
        setsockopt(&fd, sockopt::BindToDevice, &interface_name).map_err(|error| {
            let error = std::io::Error::from(error);
            std::io::Error::new(error.kind(), "reassembly device binding failed")
        })?;
        if local_address.is_ipv6() {
            setsockopt(&fd, sockopt::Ipv6V6Only, &true).map_err(|error| {
                std::io::Error::new(
                    std::io::Error::from(error).kind(),
                    "control IPv6-only setup failed",
                )
            })?;
        }
        let address =
            crate::control_port::socket_io::local_tuple(local_address, port, ingress_ifindex);
        bind(fd.as_raw_fd(), &SockaddrStorage::from(address)).map_err(|error| {
            let error = std::io::Error::from(error);
            std::io::Error::new(error.kind(), "reassembly address binding failed")
        })?;
        crate::control_port::socket_io::set_packet_info(fd.as_fd(), local_address.is_ipv6())
            .map_err(|error| {
                std::io::Error::new(error.kind(), "reassembly packet-info setup failed")
            })?;
        setsockopt(&fd, sockopt::RxqOvfl, &1).map_err(|error| {
            let error = std::io::Error::from(error);
            std::io::Error::new(error.kind(), "reassembly queue-drop reporting setup failed")
        })?;
        let socket = std::net::UdpSocket::from(fd);
        validate_reassembly_socket_address(
            socket.local_addr().map_err(|error| {
                std::io::Error::new(error.kind(), "reassembly local binding readback failed")
            })?,
            local_address,
            port,
        )?;
        if socket.local_addr()? != address {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control socket scope mismatch",
            ));
        }
        let observed_name = getsockopt(&socket, sockopt::BindToDevice).map_err(|error| {
            let error = std::io::Error::from(error);
            std::io::Error::new(error.kind(), "reassembly device readback failed")
        })?;
        let observed_ifindex = if observed_name.is_empty() {
            0
        } else {
            nix::net::if_::if_nametoindex(observed_name.as_os_str()).map_err(|error| {
                let error = std::io::Error::from(error);
                std::io::Error::new(error.kind(), "reassembly device readback failed")
            })?
        };
        validate_bound_device_readback(
            interface_name.as_os_str(),
            ingress_ifindex,
            observed_name.as_os_str(),
            observed_ifindex,
        )?;
        Ok(Self {
            socket,
            control_identity: std::sync::Arc::new(()),
            interface_name,
            ingress_ifindex,
            local_address,
            port,
            queue_drops: std::sync::atomic::AtomicU32::new(0),
        })
    }

    /// Return the verified managed ingress ifindex without exposing the raw
    /// socket or interface name.
    #[must_use]
    pub const fn ingress_ifindex(&self) -> u32 {
        self.ingress_ifindex
    }

    /// Set the socket's receive timeout.
    ///
    /// # Errors
    ///
    /// Returns the underlying socket-option error.
    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    /// Request a positive receive-buffer size and return the kernel's
    /// effective `SO_RCVBUF` readback.
    ///
    /// Linux may clamp or account the requested size according to namespace
    /// limits, so callers should use the returned value as operational
    /// evidence. Neither the requested nor effective size appears in errors.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for zero, or a stable redaction-safe socket
    /// option/readback error.
    pub fn set_receive_buffer_size(&self, bytes: usize) -> std::io::Result<usize> {
        use nix::sys::socket::{getsockopt, setsockopt, sockopt};

        if bytes == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "reassembly receive buffer must be positive",
            ));
        }
        setsockopt(&self.socket, sockopt::RcvBuf, &bytes).map_err(|error| {
            let error = std::io::Error::from(error);
            std::io::Error::new(error.kind(), "reassembly receive-buffer setup failed")
        })?;
        getsockopt(&self.socket, sockopt::RcvBuf).map_err(|error| {
            let error = std::io::Error::from(error);
            std::io::Error::new(error.kind(), "reassembly receive-buffer readback failed")
        })
    }

    fn verify_live_binding(&self) -> std::io::Result<()> {
        use nix::sys::socket::{getsockopt, sockopt};

        let local = self.socket.local_addr().map_err(|error| {
            std::io::Error::new(error.kind(), "reassembly local binding readback failed")
        })?;
        validate_reassembly_socket_address(local, self.local_address, self.port)?;
        if local
            != crate::control_port::socket_io::local_tuple(
                self.local_address,
                self.port,
                self.ingress_ifindex,
            )
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control socket scope changed",
            ));
        }
        let observed_name = getsockopt(&self.socket, sockopt::BindToDevice).map_err(|error| {
            let error = std::io::Error::from(error);
            std::io::Error::new(error.kind(), "reassembly device readback failed")
        })?;
        let observed_ifindex = if observed_name.is_empty() {
            0
        } else {
            nix::net::if_::if_nametoindex(observed_name.as_os_str()).map_err(|error| {
                let error = std::io::Error::from(error);
                std::io::Error::new(error.kind(), "reassembly device readback failed")
            })?
        };
        validate_bound_device_readback(
            self.interface_name.as_os_str(),
            self.ingress_ifindex,
            observed_name.as_os_str(),
            observed_ifindex,
        )
    }

    /// Receive one complete reassembled UDP/2152 datagram with authoritative
    /// outer provenance.
    ///
    /// Live local-address and `SO_BINDTODEVICE` readback are verified before
    /// every receive. A positive `IP_PKTINFO` ifindex must exactly match the
    /// sealed socket. Linux kernels that report zero for an already
    /// reassembled datagram use only the socket's kernel-enforced device
    /// identity. Payload/control truncation is rejected before provenance or
    /// GTP-U parsing.
    ///
    /// # Errors
    ///
    /// Returns stable, redaction-safe errors for lost socket identity,
    /// truncated envelopes, absent packet info, conflicting provenance, or
    /// the underlying receive operation.
    pub fn receive(&self, buffer: &mut [u8]) -> std::io::Result<(usize, DownlinkOuterProvenance)> {
        if self.local_address.is_ipv6() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "IPv6 control socket has no IPv4 reassembly provenance",
            ));
        }
        let (length, provenance) =
            self.receive_with_flags(buffer, nix::sys::socket::MsgFlags::empty())?;
        Ok((
            length,
            provenance.ipv4().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid IPv4 provenance")
            })?,
        ))
    }

    /// Nonblocking receive from the same queue used for reassembled G-PDUs.
    ///
    /// A single caller must demultiplex this queue: do not concurrently call
    /// `receive` and this method, or bind a competing reuse-port socket. The
    /// returned G-PDU bytes/provenance can be passed to the existing reassembly
    /// consumer. Malformed and unsupported-required-extension events must not
    /// be decapsulated. This socket observation does not prove tc attachment,
    /// an installed tunnel or peer admission.
    ///
    /// # Errors
    /// Refuses a cap outside 8..=65,507 bytes, truncated payload/control data,
    /// or lost exact binding. `Ok(None)` means the queue was empty.
    pub fn try_receive_datagram(
        &self,
        maximum_bytes: usize,
    ) -> Result<
        Option<crate::control_port::GtpuControlDatagram>,
        crate::control_port::GtpuControlPortError,
    > {
        use crate::control_port::{
            GtpuControlDatagram, GtpuControlPortError, GTPU_CONTROL_MAX_DATAGRAM,
        };
        if !(8..=GTPU_CONTROL_MAX_DATAGRAM).contains(&maximum_bytes) {
            return Err(GtpuControlPortError::InvalidLimits);
        }
        let mut bytes = vec![0; maximum_bytes];
        match self.receive_with_flags(&mut bytes, nix::sys::socket::MsgFlags::MSG_DONTWAIT) {
            Ok((length, provenance)) => {
                bytes.truncate(length);
                Ok(Some(GtpuControlDatagram::received(
                    bytes.into(),
                    provenance,
                    std::sync::Arc::clone(&self.control_identity),
                )))
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Send one budgeted response through its exact receiving socket.
    ///
    /// The local IP/port and device binding are rechecked, and the response
    /// keeps the message-specific destination chosen by its receive event.
    /// Consumes the plan on every outcome. A success reports UDP payload bytes
    /// accepted by the local kernel, not peer delivery or session authority.
    ///
    /// # Errors
    /// Refuses another socket's plan, lost binding, a nonblocking send failure
    /// or an unexpected partial write. No automatic retry or queue is created.
    pub fn send_control_response(
        &self,
        plan: crate::control_port::GtpuControlSendPlan,
    ) -> Result<usize, crate::control_port::GtpuControlPortError> {
        use crate::control_port::GtpuControlPortError;

        if !std::sync::Arc::ptr_eq(&plan.socket_identity, &self.control_identity) {
            return Err(GtpuControlPortError::SocketMismatch);
        }
        if self.port != GTPU_PORT
            || plan.source
                != crate::control_port::socket_io::local_tuple(
                    self.local_address,
                    GTPU_PORT,
                    self.ingress_ifindex,
                )
        {
            return Err(GtpuControlPortError::InvalidTuple);
        }
        self.send_control_bytes(plan.peer, &plan.bytes)
    }

    /// Cumulative datagrams the kernel dropped from this socket's receive
    /// queue before they could be read, as last reported by `SO_RXQ_OVFL`.
    pub(crate) fn queue_drops(&self) -> u32 {
        self.queue_drops.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Internal send path for one in-tunnel error G-PDU, used only by the
    /// backend-owned downlink consumer under the attachment mutation guard.
    /// The G-PDU is sent from this socket's exact local UDP/2152 tuple to the
    /// committed peer's UDP/2152; its payload is already encapsulated.
    pub(crate) fn send_in_tunnel_error(
        &self,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        gpdu: &[u8],
    ) -> Result<usize, crate::control_port::GtpuControlPortError> {
        use crate::control_port::GtpuControlPortError;
        if std::net::IpAddr::V4(local) != self.local_address
            || self.port != GTPU_PORT
            || peer.is_unspecified()
            || peer.is_multicast()
            || peer.is_broadcast()
        {
            return Err(GtpuControlPortError::InvalidTuple);
        }
        self.send_control_bytes(std::net::SocketAddr::from((peer, GTPU_PORT)), gpdu)
    }

    /// Internal send path used only under the backend's retired-source request,
    /// attachment mutation lock and protected namespace effect lease. Public
    /// control responses continue to require their receive-bound affine plan.
    pub(crate) fn send_retired_n3_end_marker(
        &self,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        teid: crate::PeerTeid,
    ) -> Result<usize, crate::control_port::GtpuControlPortError> {
        use crate::control_port::GtpuControlPortError;
        use opc_proto_gtpu::{GtpuControlMessage, GtpuEndMarker, GtpuTunnelEndpointId};
        if std::net::IpAddr::V4(local) != self.local_address
            || peer.is_unspecified()
            || peer.is_multicast()
            || peer.is_broadcast()
        {
            return Err(GtpuControlPortError::InvalidTuple);
        }
        let bytes = GtpuControlMessage::EndMarker(GtpuEndMarker::new(GtpuTunnelEndpointId::new(
            teid.get(),
        )))
        .to_bytes(opc_protocol::EncodeContext::default())
        .map_err(|_| GtpuControlPortError::Encoding)?;
        self.send_control_bytes(std::net::SocketAddr::from((peer, GTPU_PORT)), &bytes)
    }

    fn send_control_bytes(
        &self,
        peer: std::net::SocketAddr,
        bytes: &[u8],
    ) -> Result<usize, crate::control_port::GtpuControlPortError> {
        use std::os::fd::AsFd;
        self.verify_live_binding()?;
        let source = crate::control_port::socket_io::local_tuple(
            self.local_address,
            self.port,
            self.ingress_ifindex,
        );
        let written =
            crate::control_port::socket_io::send(self.socket.as_fd(), source, peer, bytes)?;
        self.verify_live_binding()?;
        Ok(written)
    }

    fn receive_with_flags(
        &self,
        buffer: &mut [u8],
        flags: nix::sys::socket::MsgFlags,
    ) -> std::io::Result<(usize, crate::control_port::GtpuControlProvenance)> {
        use crate::control_port::{socket_io, GtpuControlProvenance};
        use std::os::fd::AsFd;
        self.verify_live_binding()?;
        let received = socket_io::receive(self.socket.as_fd(), buffer, flags)?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::WouldBlock))?;
        // Close the receive race before trusting zero-ifindex reassembly info.
        self.verify_live_binding()?;
        let reported = i32::try_from(received.ifindex).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid ingress interface")
        })?;
        let ingress_ifindex = authoritative_ingress_ifindex(reported, self.ingress_ifindex)?;
        if received.local != self.local_address {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "kernel local destination conflicts with sealed socket",
            ));
        }
        if let Some(drops) = received.queue_drops {
            self.queue_drops
                .store(drops, std::sync::atomic::Ordering::Relaxed);
        }
        let provenance = GtpuControlProvenance::new(
            received.peer,
            socket_io::local_tuple(received.local, GTPU_PORT, ingress_ifindex),
            ingress_ifindex,
        )
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "non-canonical provenance")
        })?;
        Ok((received.length, provenance))
    }
}

#[cfg(target_os = "linux")]
impl crate::control_port::GtpuControlPort for GtpuReassemblySocket {
    fn send_echo_request(
        &self,
        source: std::net::SocketAddr,
        peer: std::net::SocketAddr,
        sequence: u16,
    ) -> Result<usize, crate::control_port::GtpuControlPortError> {
        use crate::control_port::{echo_request_bytes, GtpuControlPortError};
        if source
            != crate::control_port::socket_io::local_tuple(
                self.local_address,
                GTPU_PORT,
                self.ingress_ifindex,
            )
            || self.port != GTPU_PORT
        {
            return Err(GtpuControlPortError::InvalidTuple);
        }
        let bytes = echo_request_bytes(source, peer, sequence)?;
        self.send_control_bytes(peer, &bytes)
    }

    fn try_receive_datagram(
        &self,
        maximum_bytes: usize,
    ) -> Result<
        Option<crate::control_port::GtpuControlDatagram>,
        crate::control_port::GtpuControlPortError,
    > {
        Self::try_receive_datagram(self, maximum_bytes)
    }

    fn send_control_response(
        &self,
        plan: crate::control_port::GtpuControlSendPlan,
    ) -> Result<usize, crate::control_port::GtpuControlPortError> {
        Self::send_control_response(self, plan)
    }
}

/// Typed resolution of the downlink PDR lookup for one G-PDU TEID.
///
/// The lookup closure must return [`GtpuReassemblyPdr::Corrupt`] for every
/// state the tc fast path drops as malformed: a TEID present in *both* the
/// legacy and marked PDR maps (externally corrupted duplicate ownership) and
/// a marked PDR carrying the reserved zero bearer mark. Returning
/// `Configured` for either would let the socket path deliver packets the tc
/// path drops fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GtpuReassemblyPdr {
    /// One canonical PDR authorizes the TEID.
    Configured(MarkedDownlinkPdr),
    /// The persisted PDR state is corrupt; fail closed.
    Corrupt,
}

/// Redaction-safe selector used for every component-map read of one
/// post-reassembly PDP graph.
///
/// Construct it from the PDR once, then use this same value for the FAR,
/// DSCP, owner (when marked), and commit lookups. Binding it into a
/// [`GtpuReassemblyGraphIdentity`] before calling
/// [`reassembly_commit_authorizes_graph`] ties the observed graph to the
/// current PDR and prevents an old selector's commit from authorizing a new or
/// mixed PDR.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GtpuReassemblySelector {
    key: UplinkFarKey,
}

impl fmt::Debug for GtpuReassemblySelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GtpuReassemblySelector")
            .field("ue_ip", &"<redacted>")
            .field("bearer_mark", &"<redacted>")
            .finish()
    }
}

impl GtpuReassemblySelector {
    /// Derive the exact default/marked component-map selector from a PDR.
    /// An unspecified UE PAA is never a valid map selector and returns
    /// `None`.
    #[must_use]
    pub fn from_pdr(pdr: MarkedDownlinkPdr) -> Option<Self> {
        if pdr.ue_ip == [0; 4] {
            None
        } else {
            Some(Self {
                key: UplinkFarKey {
                    ue_ip: pdr.ue_ip,
                    bearer_mark: pdr.bearer_mark,
                },
            })
        }
    }

    /// UE PAA key used by the default maps.
    #[must_use]
    pub const fn ue_ip(self) -> [u8; 4] {
        self.key.ue_ip
    }

    /// Whether this selector uses the additive marked maps.
    #[must_use]
    pub fn is_marked(self) -> bool {
        self.key.bearer_mark != [0; 4]
    }

    /// Exact eight-byte key for the additive marked maps, or `None` for a
    /// default bearer.
    #[must_use]
    pub fn marked_map_key(self) -> Option<[u8; 8]> {
        if self.is_marked() {
            Some(self.key.encode())
        } else {
            None
        }
    }
}

/// Validated identity tying one observed component-map selector to the exact
/// PDR and local TEID being authorized.
///
/// Construction rejects an old-selector/new-PDR mix before any commit can be
/// evaluated. All forwarding identifiers stay redacted from `Debug`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GtpuReassemblyGraphIdentity {
    selector: GtpuReassemblySelector,
    local_teid: [u8; 4],
    pdr: MarkedDownlinkPdr,
}

impl fmt::Debug for GtpuReassemblyGraphIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GtpuReassemblyGraphIdentity")
            .field("selector", &"<redacted>")
            .field("local_teid", &"<redacted>")
            .field("pdr", &"<redacted>")
            .finish()
    }
}

impl GtpuReassemblyGraphIdentity {
    /// Bind the selector actually used for component-map reads to the current
    /// PDR and local TEID. A mismatched selector or zero TEID fails closed.
    #[must_use]
    pub fn new(
        observed_selector: GtpuReassemblySelector,
        local_teid: [u8; 4],
        pdr: MarkedDownlinkPdr,
    ) -> Option<Self> {
        (local_teid != [0; 4] && GtpuReassemblySelector::from_pdr(pdr) == Some(observed_selector))
            .then_some(Self {
                selector: observed_selector,
                local_teid,
                pdr,
            })
    }
}

/// Validate the complete authoritative graph for one post-reassembly
/// delivery.
///
/// The caller must derive the selector from the current PDR, use that same
/// value to read `far`, `dscp`, and `owner` from their live maps first, bind it
/// into `identity`, then read `commit` **last** and invoke this function. The
/// identity constructor rejects an old-selector/new-PDR mix. The read order
/// makes the Active commit the publication fence: a concurrent install,
/// replacement, or removal either leaves the old exact graph authorized or
/// exposes a Pending/Removing/mismatched graph that fails closed.
///
/// For a default bearer (`pdr.bearer_mark == 0`), `owner` is ignored because
/// the default schema has no owner-journal entry. For a marked bearer, an exact
/// Active owner matching the commit is mandatory.
#[must_use]
pub fn reassembly_commit_authorizes_graph(
    commit: &PdpContextCommit,
    identity: GtpuReassemblyGraphIdentity,
    binding: &DownlinkEndpointBinding,
    far: &UplinkFar,
    dscp: Option<u8>,
    owner: Option<&MarkedBearerOwner>,
) -> bool {
    GtpuReassemblySelector::from_pdr(identity.pdr) == Some(identity.selector)
        && commit.authorizes_graph(identity.local_teid, far, dscp, binding)
        && (identity.pdr.bearer_mark == [0; 4]
            || owner.is_some_and(|owner| *owner == commit.marked_owner()))
}

/// Stable, redaction-safe reason a reassembled datagram was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GtpuReassemblyDrop {
    /// The reassembled message violates the GTP-U framing invariants, or the
    /// persisted PDR state is corrupt (dual-map TEID or reserved zero mark).
    Malformed,
    /// The datagram exceeds the bounded maximum reassembled length.
    Oversized,
    /// No PDR exists for the G-PDU TEID.
    UnknownTeid,
    /// The outer provenance failed the canonical endpoint binding, or the
    /// complete Active PDP commit graph did not authorize the delivery.
    BindingMismatch(DownlinkBindingMismatch),
    /// The inner destination does not match the session's UE PAA.
    DestinationMismatch,
}

/// Fixed-cardinality counters of the post-reassembly consumer, mirroring the
/// fixed-cardinality datapath counters of the tc fast path.
///
/// These are userspace counters for the socket re-entry path and are
/// intentionally separate from the eBPF backend's `datapath_snapshot`
/// per-CPU map aggregates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GtpuReassemblyCounters {
    /// Reassembled G-PDUs decapsulated and handed to the embedding ePDG.
    pub decapsulated: u64,
    /// Messages passed through for controls or unknown required extensions.
    pub control_plane: u64,
    /// Reassembled messages dropped as malformed, including corrupt PDR
    /// state (dual-map TEID, reserved zero mark).
    pub malformed: u64,
    /// Unknown-TEID G-PDUs; no inner forwarding, with possible eBPF control handoff.
    pub unknown_teid: u64,
    /// G-PDUs dropped by the outer-endpoint binding or the marked-bearer
    /// owner journal.
    pub binding_drops: u64,
    /// G-PDUs dropped because the inner destination is not the session's UE.
    pub destination_mismatches: u64,
    /// Datagrams rejected before parsing because they exceed the bounded
    /// maximum reassembled length.
    pub oversized: u64,
}

/// Outcome of processing one reassembled downlink datagram.
#[derive(Clone, PartialEq, Eq)]
pub enum GtpuReassemblyOutcome {
    /// The datagram was authorized and decapsulated exactly once.
    Decapsulated {
        /// The complete inner packet (bounded by the reassembled datagram).
        inner_packet: Vec<u8>,
        /// Output bearer mark for XFRM policy selection; `None` is the
        /// default bearer (mark zero), matching the fast path.
        bearer_mark: Option<GtpBearerMark>,
    },
    /// Control message or unknown required extension: hand the complete
    /// datagram to the shared GTP-U control consumer, without decapsulation.
    ControlPlane,
    /// Fail-closed drop with a bounded typed reason.
    Dropped(GtpuReassemblyDrop),
}

impl fmt::Debug for GtpuReassemblyOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decapsulated {
                inner_packet,
                bearer_mark,
            } => f
                .debug_struct("Decapsulated")
                .field("inner_packet", &"<redacted>")
                .field("inner_packet_len", &inner_packet.len())
                .field(
                    "bearer_mark",
                    &bearer_mark.map(|_| "<redacted>").unwrap_or("default"),
                )
                .finish(),
            Self::ControlPlane => f.write_str("ControlPlane"),
            Self::Dropped(reason) => f.debug_tuple("Dropped").field(reason).finish(),
        }
    }
}

/// Stable, redaction-safe reason a backend-authoritative downlink consumer
/// dropped one received G-PDU.
///
/// Every variant is value-free. It is returned by
/// [`GtpuControlPort::try_receive_downlink`](crate::control_port::GtpuControlPort::try_receive_downlink)
/// and never carries addresses, TEIDs, marks or packet bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GtpuDownlinkDrop {
    /// GTP-U framing or the inner packet violates the fast-path invariants,
    /// or the persisted PDR state is corrupt (dual-map TEID, reserved mark).
    /// This includes an authorized inner IPv4 packet whose header the
    /// kernel's IPv4 input would discard: a header length below five words
    /// or beyond the packet, a wrong header checksum, or a total length that
    /// does not cover the header or exceeds the received length.
    Malformed,
    /// The outer endpoint binding, owner journal, grouped generation, or
    /// complete Active commit graph did not authorize the packet.
    BindingMismatch(DownlinkBindingMismatch),
    /// The inner destination is not the session's UE PAA.
    DestinationMismatch,
    /// The attachment is not currently authoritative: cleanup-only,
    /// successor-pending, traffic gate closed, hooks replaced, or a map read
    /// failed. Nothing is decapsulated while authority is unknown.
    StateUnavailable,
    /// An authorized over-MTU packet exceeded its destination's inner
    /// fragmentation budget ([`GtpuInnerFragmentRateLimit`]). It was neither
    /// fragmented nor signalled.
    InnerFragmentRateLimited,
    /// An authorized over-MTU packet needed a new per-destination budget, but
    /// the oldest entry had not passed both the 255-second idle grace and
    /// full token refill. Nothing was evicted and no budget was consumed;
    /// the packet was not fragmented.
    InnerFragmentCapacityExhausted,
    /// An authorized over-MTU packet carries IPv4 options. The inner
    /// fragmenter implements neither the RFC 791 option copy rules nor a
    /// router's option processing, so the packet is not fragmented.
    InnerUnfragmentable,
}

/// Bounded, value-free counters of one backend-owned downlink consumer.
///
/// These count the userspace post-reassembly path of one managed attachment
/// registration. They are separate from the tc datapath's per-CPU counters
/// and from the kernel's `/proc/net/snmp` reassembly counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GtpuDownlinkCounters {
    /// G-PDUs authorized and decapsulated exactly once.
    pub decapsulated: u64,
    /// Of [`Self::decapsulated`], the G-PDUs whose inner IPv4 packet was a
    /// fragment (More Fragments set, or a non-zero fragment offset), returned
    /// unmodified. It is counted by content, whatever queue delivered the
    /// G-PDU. tc hands every such fragment of a context with a downlink inner
    /// MTU to the consumer and keeps no hand-off counter of its own.
    pub decapsulated_inner_fragments: u64,
    /// Non-G-PDU messages handed back for control processing.
    pub control_plane: u64,
    /// G-PDUs whose TEID selects no installed tunnel (no inner forwarding).
    pub unknown_tunnel: u64,
    /// Malformed framing, malformed inner packets (including an inner IPv4
    /// header that fails validation) and corrupt PDR state.
    pub malformed: u64,
    /// Endpoint, owner, generation or commit-graph authorization failures.
    pub binding_drops: u64,
    /// Inner destination was not the session PAA.
    pub destination_mismatches: u64,
    /// Attachment authority was unavailable when the datagram was processed.
    pub state_unavailable: u64,
    /// Authorized G-PDUs whose inner packet exceeded the session's downlink
    /// inner MTU under the in-tunnel Packet Too Big opt-in and was not
    /// forwarded.
    pub packet_too_big: u64,
    /// In-tunnel ICMP errors accepted by the local kernel for the peer.
    pub packet_too_big_signalled: u64,
    /// Over-MTU packets dropped without an error by the rate limit.
    pub packet_too_big_rate_limited: u64,
    /// Over-MTU packets whose in-tunnel error was suppressed because the
    /// per-session table's oldest entry had not passed both the 255-second
    /// idle grace and full token refill. Nothing was evicted or consumed.
    pub packet_too_big_capacity_exhausted: u64,
    /// Over-MTU packets for which no error may or could be sent: an invalid
    /// invoking header (RFC 1812 5.2.2), a never-answer rule (RFC 1122
    /// 3.2.2), no authorized default-bearer uplink, or a failed submission.
    pub packet_too_big_unsendable: u64,
    /// Cumulative datagrams the kernel dropped from the shared UDP/2152 queue
    /// before the consumer read them (`SO_RXQ_OVFL`).
    pub shared_queue_drops: u64,
    /// Cumulative tc-steered over-MTU G-PDUs the kernel dropped from the
    /// dedicated packet-too-big queue (`SO_RXQ_OVFL`). This is the hand-off
    /// overload signal; tc itself keeps no hand-off counter.
    pub packet_too_big_queue_drops: u64,
    /// Cumulative tc-steered inner-fragment G-PDUs the kernel dropped from
    /// the dedicated inner-fragment queue (`SO_RXQ_OVFL`): that queue's
    /// overload signal. Its receive buffer is the whole budget of the
    /// inner-fragment hand-off, so these drops never come at the expense of
    /// the packet-too-big queue or the shared queue.
    ///
    /// Like the other two queue-drop counters, this is the count the kernel
    /// reported with the last datagram received from that queue. Drops since
    /// then, or from a queue that is not being served, are not included yet.
    pub inner_fragment_queue_drops: u64,
    /// Authorized over-MTU packets fragmented under the default policy and
    /// returned as [`GtpuDownlinkEvent::Fragmented`].
    pub inner_fragmented: u64,
    /// Fragments returned in those events.
    pub inner_fragments: u64,
    /// Over-MTU packets dropped by the per-destination fragmentation budget.
    pub inner_fragment_rate_limited: u64,
    /// Over-MTU packets dropped because the oldest per-destination budget had
    /// not passed both the 255-second idle grace and full token refill.
    /// Nothing was evicted or consumed.
    pub inner_fragment_capacity_exhausted: u64,
    /// Over-MTU packets not fragmented because they carry IPv4 options.
    pub inner_unfragmentable: u64,
}

impl GtpuDownlinkCounters {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn record_drop(&mut self, reason: GtpuDownlinkDrop) {
        let slot = match reason {
            GtpuDownlinkDrop::Malformed => &mut self.malformed,
            GtpuDownlinkDrop::BindingMismatch(_) => &mut self.binding_drops,
            GtpuDownlinkDrop::DestinationMismatch => &mut self.destination_mismatches,
            GtpuDownlinkDrop::StateUnavailable => &mut self.state_unavailable,
            GtpuDownlinkDrop::InnerFragmentRateLimited => &mut self.inner_fragment_rate_limited,
            GtpuDownlinkDrop::InnerFragmentCapacityExhausted => {
                &mut self.inner_fragment_capacity_exhausted
            }
            GtpuDownlinkDrop::InnerUnfragmentable => &mut self.inner_unfragmentable,
        };
        *slot = slot.saturating_add(1);
    }
}

/// One inner packet and its output bearer metadata.
///
/// The control port produces this after receive authorization and validation.
/// The public [`crate::testkit`] can also construct unvalidated fixtures: the
/// type alone is neither validation evidence nor forwarding authority. The
/// injector validates packet structure again before sending.
///
/// The inner bytes are subscriber traffic. `Debug` exposes only the family
/// and length; the bearer mark is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct GtpuDecapsulatedDownlink {
    inner_packet: bytes::Bytes,
    bearer_mark: Option<GtpBearerMark>,
    family: crate::model::GtpAddressFamily,
}

impl fmt::Debug for GtpuDecapsulatedDownlink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GtpuDecapsulatedDownlink")
            .field("family", &self.family)
            .field("inner_packet_len", &self.inner_packet.len())
            .field(
                "bearer_mark",
                &self.bearer_mark.map(|_| "<redacted>").unwrap_or("default"),
            )
            .finish()
    }
}

impl GtpuDecapsulatedDownlink {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new(
        inner_packet: bytes::Bytes,
        bearer_mark: Option<GtpBearerMark>,
        family: crate::model::GtpAddressFamily,
    ) -> Self {
        Self {
            inner_packet,
            bearer_mark,
            family,
        }
    }

    /// Inner packet bytes, unmodified. For control-port outcomes, an IPv4
    /// header has passed validation and the bytes end at its total length;
    /// trailing T-PDU octets are excluded. Testkit fixtures need not satisfy
    /// these conditions.
    #[must_use]
    pub fn inner_packet(&self) -> &[u8] {
        &self.inner_packet
    }

    /// Consume the event and return the inner packet bytes.
    #[must_use]
    pub fn into_inner_packet(self) -> bytes::Bytes {
        self.inner_packet
    }

    /// Output bearer mark for XFRM policy selection. `None` is the default
    /// bearer (mark zero), exactly as the tc fast path stamps it.
    #[must_use]
    pub const fn bearer_mark(&self) -> Option<GtpBearerMark> {
        self.bearer_mark
    }

    /// Inner packet family.
    #[must_use]
    pub const fn family(&self) -> crate::model::GtpAddressFamily {
        self.family
    }
}

/// What happened to the single in-tunnel error for one over-MTU packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GtpuPacketTooBigSignal {
    /// One RFC 1191 error was encapsulated in the default-bearer uplink G-PDU and
    /// accepted by the local kernel toward the peer (not a delivery receipt).
    Sent,
    /// The attachment's error rate limit suppressed the error.
    RateLimited,
    /// The oldest per-session budget had not passed both the 255-second idle
    /// grace and full token refill; no error was sent and nothing was evicted.
    CapacityExhausted,
    /// The error could not be built or submitted; nothing was sent.
    Unsendable,
}

/// A downlink inner packet that exceeded its session's inner MTU.
///
/// The packet itself is never forwarded or returned. `Debug` exposes only
/// the family, the MTU (a path property) and the signal outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GtpuDownlinkPacketTooBig {
    family: crate::model::GtpAddressFamily,
    mtu: u16,
    signal: GtpuPacketTooBigSignal,
}

impl GtpuDownlinkPacketTooBig {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) const fn new(
        family: crate::model::GtpAddressFamily,
        mtu: u16,
        signal: GtpuPacketTooBigSignal,
    ) -> Self {
        Self {
            family,
            mtu,
            signal,
        }
    }

    /// Inner packet family.
    #[must_use]
    pub const fn family(&self) -> crate::model::GtpAddressFamily {
        self.family
    }

    /// The session's downlink inner MTU that the packet exceeded.
    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Outcome of the in-tunnel error for this packet.
    #[must_use]
    pub const fn signal(&self) -> GtpuPacketTooBigSignal {
        self.signal
    }
}

/// Explicit per-session rate limit for in-tunnel Packet Too Big errors.
///
/// Each offending session (its local TEID) has its own token bucket
/// (RFC 1812 section 4.3.2.8): up to `burst` errors may be sent back to back,
/// and one token is restored every `refill_interval`. While the session
/// stays tracked, a flood toward one PAA therefore exhausts only that
/// session's budget, never another subscriber's. The default is a burst of
/// 16 with one token per 10 ms (100 errors per second per session).
///
/// At most 4,096 sessions are tracked per attachment. A session used within
/// the last 255 seconds (the maximum datagram lifetime, RFC 791 section 3.1)
/// is never evicted, so pressure from new sessions cannot reset another
/// session's budget. When every tracked session is inside that grace, a new
/// session's error budget is refused fail closed and counted in
/// [`GtpuDownlinkCounters::packet_too_big_capacity_exhausted`] instead of
/// evicting one. Reclamation requires both 255 seconds idle and a fully
/// refilled bucket, preserving even limits whose refill takes longer than
/// the datagram lifetime. Explicitly replacing the limit restarts every
/// session's bucket full while retaining tracked identities and their eviction
/// grace. A new attachment registration starts fresh budgets; this state does
/// not survive restart or re-adoption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GtpuPacketTooBigRateLimit {
    burst: u32,
    refill_interval: std::time::Duration,
}

impl Default for GtpuPacketTooBigRateLimit {
    fn default() -> Self {
        Self {
            burst: 16,
            refill_interval: std::time::Duration::from_millis(10),
        }
    }
}

impl GtpuPacketTooBigRateLimit {
    /// Create a limit. A zero burst or zero interval returns `None`.
    #[must_use]
    pub fn new(burst: u32, refill_interval: std::time::Duration) -> Option<Self> {
        (burst != 0 && !refill_interval.is_zero()).then_some(Self {
            burst,
            refill_interval,
        })
    }

    /// Maximum back-to-back errors.
    #[must_use]
    pub const fn burst(&self) -> u32 {
        self.burst
    }

    /// Interval restoring one token.
    #[must_use]
    pub const fn refill_interval(&self) -> std::time::Duration {
        self.refill_interval
    }
}

/// One token bucket for [`GtpuPacketTooBigRateLimit`] and
/// [`GtpuInnerFragmentRateLimit`].
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct TokenBucket {
    tokens: u32,
    last_refill: std::time::Instant,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl TokenBucket {
    /// Take one token at `now`, refilling whole intervals since the last
    /// refill. Returns `false` when the bucket is empty.
    fn admit(
        &mut self,
        burst: u32,
        refill_interval: std::time::Duration,
        now: std::time::Instant,
    ) -> bool {
        self.refill(burst, refill_interval, now);
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }

    fn refill(
        &mut self,
        burst: u32,
        refill_interval: std::time::Duration,
        now: std::time::Instant,
    ) {
        let last = self.last_refill;
        let elapsed = now.saturating_duration_since(last);
        let intervals = elapsed.as_nanos() / refill_interval.as_nanos().max(1);
        if intervals > 0 {
            let restored = u32::try_from(intervals).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(restored).min(burst);
            let advanced = refill_interval
                .checked_mul(restored)
                .and_then(|advance| last.checked_add(advance));
            self.last_refill = advanced.unwrap_or(now).min(now);
        }
    }
}

/// Maximum sessions whose Packet Too Big budget, or destinations whose inner
/// fragmentation budget, one attachment tracks.
const PACKET_TOO_BIG_TRACKED_SESSIONS: usize = 4_096;

/// Outcome of one admission against a [`SessionBuckets`] table.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum BucketAdmission<'a, T> {
    /// The key's bucket had a token; `T` is its per-key state.
    Admitted(&'a mut T),
    /// The key is tracked and its bucket is empty.
    RateLimited,
    /// The oldest key is inside its eviction grace or has not fully refilled.
    /// Nothing was evicted, created or consumed.
    CapacityExhausted,
}

/// One slot of a [`SessionBuckets`] doubly linked LRU.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct BucketEntry<T> {
    key: [u8; 4],
    bucket: TokenBucket,
    last_use: std::time::Instant,
    state: T,
    /// Next less recently used slot toward the tail, if any.
    older: Option<usize>,
    /// Next more recently used slot toward the head, if any.
    newer: Option<usize>,
}

/// Bounded per-key token buckets, least recently used first out, each with a
/// small piece of per-key state.
///
/// Only the least recently used key is an eviction candidate, and only when
/// it has been idle for at least one maximum datagram lifetime and its bucket
/// has fully refilled. A new key is
/// otherwise refused fail closed: nothing is evicted, so another destination's
/// token bucket, budget and Identification sequence are never reset by
/// pressure from new keys. The grace protects RFC 6864 section 4.3
/// Identification uniqueness; full refill preserves the configured
/// token-bucket envelope across re-creation even at slow refill rates.
///
/// The LRU is a slot-indexed intrusive list: hash lookup plus a bounded number
/// of index updates per admission, independent of how many keys are tracked.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct SessionBuckets<T> {
    burst: u32,
    refill_interval: std::time::Duration,
    eviction_grace: std::time::Duration,
    entries: Vec<Option<BucketEntry<T>>>,
    free: Vec<usize>,
    index: std::collections::HashMap<[u8; 4], usize>,
    /// Most recently used slot.
    head: Option<usize>,
    /// Least recently used slot: the only eviction candidate.
    tail: Option<usize>,
    /// Test-only count of data-structure steps, to pin the O(1) bound.
    #[cfg(test)]
    work: usize,
}

// Keys are TEIDs or UE addresses: never render them.
impl<T> fmt::Debug for SessionBuckets<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionBuckets")
            .field("burst", &self.burst)
            .field("refill_interval", &self.refill_interval)
            .field("eviction_grace", &self.eviction_grace)
            .field("tracked", &self.index.len())
            .finish()
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl<T> SessionBuckets<T> {
    fn new(
        burst: u32,
        refill_interval: std::time::Duration,
        eviction_grace: std::time::Duration,
    ) -> Self {
        Self {
            burst,
            refill_interval,
            eviction_grace,
            entries: Vec::new(),
            free: Vec::new(),
            index: std::collections::HashMap::new(),
            head: None,
            tail: None,
            #[cfg(test)]
            work: 0,
        }
    }

    #[cfg(test)]
    fn work(&self) -> usize {
        self.work
    }

    #[cfg(test)]
    fn step(&mut self) {
        self.work = self.work.saturating_add(1);
    }

    #[cfg(not(test))]
    fn step(&mut self) {}

    fn tracked(&self) -> usize {
        self.index.len()
    }

    /// Apply a new token-bucket shape, keeping each tracked key's state and
    /// tokens, including refill earned under the old shape, capped at the new burst.
    fn replace_limit(
        &mut self,
        burst: u32,
        refill_interval: std::time::Duration,
        now: std::time::Instant,
    ) {
        if (burst, refill_interval) == (self.burst, self.refill_interval) {
            return;
        }
        for entry in self.entries.iter_mut().flatten() {
            entry.bucket.refill(self.burst, self.refill_interval, now);
            entry.bucket.tokens = entry.bucket.tokens.min(burst);
            // A faster replacement must not turn time accrued under the old
            // rate into an immediate extra burst.
            entry.bucket.last_refill = entry.bucket.last_refill.max(now);
        }
        self.burst = burst;
        self.refill_interval = refill_interval;
    }

    /// Detach `slot` from the LRU list.
    fn unlink(&mut self, slot: usize) {
        self.step();
        let Some(entry) = self.entries[slot].as_mut() else {
            return;
        };
        let (newer, older) = (entry.newer, entry.older);
        entry.newer = None;
        entry.older = None;
        match newer {
            Some(newer) => {
                if let Some(neighbour) = self.entries[newer].as_mut() {
                    neighbour.older = older;
                }
            }
            None => self.head = older,
        }
        match older {
            Some(older) => {
                if let Some(neighbour) = self.entries[older].as_mut() {
                    neighbour.newer = newer;
                }
            }
            None => self.tail = newer,
        }
    }

    /// Attach `slot` as the most recently used entry.
    fn link_front(&mut self, slot: usize) {
        self.step();
        let older = self.head;
        if let Some(entry) = self.entries[slot].as_mut() {
            entry.newer = None;
            entry.older = older;
        }
        if let Some(head) = older {
            if let Some(entry) = self.entries[head].as_mut() {
                entry.newer = Some(slot);
            }
        }
        self.head = Some(slot);
        if self.tail.is_none() {
            self.tail = Some(slot);
        }
    }

    fn touch(&mut self, slot: usize) {
        self.unlink(slot);
        self.link_front(slot);
    }

    /// Evict the least recently used slot. Caller checked its grace.
    fn evict_tail(&mut self) {
        let Some(tail) = self.tail else {
            return;
        };
        self.unlink(tail);
        self.step();
        if let Some(entry) = self.entries[tail].take() {
            self.index.remove(&entry.key);
            self.free.push(tail);
        }
    }

    fn insert(&mut self, key: [u8; 4], now: std::time::Instant, init: impl FnOnce() -> T) -> usize {
        let slot = if let Some(slot) = self.free.pop() {
            slot
        } else {
            self.entries.push(None);
            self.entries.len() - 1
        };
        self.step();
        self.entries[slot] = Some(BucketEntry {
            key,
            bucket: TokenBucket {
                tokens: self.burst,
                last_refill: now,
            },
            last_use: now,
            state: init(),
            older: None,
            newer: None,
        });
        self.index.insert(key, slot);
        self.link_front(slot);
        slot
    }

    /// Whether the oldest key has passed the grace and recovered its budget.
    fn tail_is_evictable(&mut self, now: std::time::Instant) -> bool {
        self.tail.is_some_and(|tail| {
            self.entries[tail].as_mut().is_some_and(|entry| {
                if now.saturating_duration_since(entry.last_use) < self.eviction_grace {
                    return false;
                }
                entry.bucket.refill(self.burst, self.refill_interval, now);
                entry.bucket.tokens == self.burst
            })
        })
    }

    /// Take one token from `key`'s bucket at `now`, creating a full bucket
    /// with `init` state when the key is untracked and the table has room (or
    /// its oldest key is outside the eviction grace and fully refilled).
    ///
    /// A rate-limited call still counts as a use for eviction purposes.
    fn admit(
        &mut self,
        key: [u8; 4],
        now: std::time::Instant,
        init: impl FnOnce() -> T,
    ) -> BucketAdmission<'_, T> {
        let (burst, refill_interval) = (self.burst, self.refill_interval);
        if let Some(slot) = self.index.get(&key).copied() {
            self.touch(slot);
            let Some(entry) = self.entries[slot].as_mut() else {
                return BucketAdmission::CapacityExhausted;
            };
            entry.last_use = entry.last_use.max(now);
            if !entry.bucket.admit(burst, refill_interval, now) {
                return BucketAdmission::RateLimited;
            }
            return BucketAdmission::Admitted(&mut entry.state);
        }
        if self.tracked() >= PACKET_TOO_BIG_TRACKED_SESSIONS {
            if !self.tail_is_evictable(now) {
                return BucketAdmission::CapacityExhausted;
            }
            self.evict_tail();
        }
        let slot = self.insert(key, now, init);
        let Some(entry) = self.entries[slot].as_mut() else {
            return BucketAdmission::CapacityExhausted;
        };
        if !entry.bucket.admit(burst, refill_interval, now) {
            return BucketAdmission::RateLimited;
        }
        BucketAdmission::Admitted(&mut entry.state)
    }
}

/// Outcome of one per-session Packet Too Big error-budget admission.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PacketTooBigAdmission {
    /// The session's bucket had a token.
    Admitted,
    /// The session is tracked and its bucket is empty.
    RateLimited,
    /// The oldest session is inside its grace or has not fully refilled;
    /// nothing was evicted or consumed.
    CapacityExhausted,
}

/// Per-session token buckets for [`GtpuPacketTooBigRateLimit`].
#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct PacketTooBigLimiter(SessionBuckets<()>);

impl Default for PacketTooBigLimiter {
    fn default() -> Self {
        Self::new(GtpuPacketTooBigRateLimit::default())
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl PacketTooBigLimiter {
    pub(crate) fn new(limit: GtpuPacketTooBigRateLimit) -> Self {
        Self(SessionBuckets::new(
            limit.burst,
            limit.refill_interval,
            MAXIMUM_DATAGRAM_LIFETIME,
        ))
    }

    pub(crate) fn set_limit(&mut self, limit: GtpuPacketTooBigRateLimit, now: std::time::Instant) {
        // Explicit PTB reconfiguration starts each session with a full burst,
        // including equal limits, while preserving the bounded tracking table.
        self.0.burst = limit.burst;
        self.0.refill_interval = limit.refill_interval;
        for entry in self.0.entries.iter_mut().flatten() {
            entry.bucket.tokens = limit.burst;
            entry.bucket.last_refill = entry.bucket.last_refill.max(now);
        }
    }

    /// Take one token from `session`'s bucket at `now`; other sessions are
    /// unaffected.
    pub(crate) fn admit(
        &mut self,
        session: [u8; 4],
        now: std::time::Instant,
    ) -> PacketTooBigAdmission {
        match self.0.admit(session, now, || ()) {
            BucketAdmission::Admitted(()) => PacketTooBigAdmission::Admitted,
            BucketAdmission::RateLimited => PacketTooBigAdmission::RateLimited,
            BucketAdmission::CapacityExhausted => PacketTooBigAdmission::CapacityExhausted,
        }
    }
}

/// An over-MTU downlink IPv4 packet fragmented before
/// encapsulation under the default
/// [`GtpuDownlinkOversizePolicy::FragmentInner`](crate::GtpuDownlinkOversizePolicy::FragmentInner).
///
/// Control-port outcomes follow receive authorization and the procedure below.
/// Public [`crate::testkit`] fixtures need not satisfy it; this type alone is
/// neither validation evidence nor forwarding authority. The injector validates
/// packet structure and ordering again before sending.
///
/// For control-port outcomes, every fragment is one complete IPv4 datagram of
/// at most [`Self::mtu`] octets, in offset order, built by the RFC 791 section
/// 3.2 procedure: the
/// original 20-octet header is copied, and the total length, More Fragments
/// flag, fragment offset and header checksum are set per fragment. Don't
/// Fragment is cleared, the owner-approved RFC 4459 section 3.4 policy. All
/// fragments carry one Identification: the original's when the packet was
/// itself a fragment, otherwise a fresh non-zero value from the destination's
/// own sequence (RFC 6864 sections 4.1 and 4.3). TTL and every other field
/// are unchanged: unlike a forwarding router (RFC 1812 section 5.3.1), this
/// path does not decrement TTL.
///
/// The caller injects every fragment, in order, toward XFRM with
/// [`Self::bearer_mark`], exactly as it injects a
/// [`GtpuDecapsulatedDownlink`]. The fragments are subscriber traffic:
/// `Debug` exposes only their count and the MTU; the bearer mark is
/// redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct GtpuFragmentedDownlink {
    fragments: Vec<bytes::Bytes>,
    bearer_mark: Option<GtpBearerMark>,
    mtu: u16,
}

impl fmt::Debug for GtpuFragmentedDownlink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GtpuFragmentedDownlink")
            .field("fragments", &self.fragments.len())
            .field("mtu", &self.mtu)
            .field(
                "bearer_mark",
                &self.bearer_mark.map(|_| "<redacted>").unwrap_or("default"),
            )
            .finish()
    }
}

impl GtpuFragmentedDownlink {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new(
        fragments: Vec<bytes::Bytes>,
        bearer_mark: Option<GtpBearerMark>,
        mtu: u16,
    ) -> Self {
        Self {
            fragments,
            bearer_mark,
            mtu,
        }
    }

    /// The fragment bytes. Control-port outcomes contain complete IPv4
    /// fragments in offset order; testkit fixtures may be malformed.
    #[must_use]
    pub fn fragments(&self) -> &[bytes::Bytes] {
        &self.fragments
    }

    /// Consume the event and return its fragment bytes in their stored order.
    #[must_use]
    pub fn into_fragments(self) -> Vec<bytes::Bytes> {
        self.fragments
    }

    /// Output bearer mark for XFRM policy selection. `None` is the default
    /// bearer (mark zero), exactly as the tc fast path stamps it.
    #[must_use]
    pub const fn bearer_mark(&self) -> Option<GtpBearerMark> {
        self.bearer_mark
    }

    /// The session's downlink inner MTU that the packet exceeded; no
    /// fragment is longer.
    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Inner packet family: always IPv4. IPv6 has no in-network
    /// fragmentation (RFC 8200 section 4.5).
    #[must_use]
    pub const fn family(&self) -> crate::model::GtpAddressFamily {
        crate::model::GtpAddressFamily::Ipv4
    }
}

/// Longest time an IPv4 datagram can remain in the internet system: the
/// 255-second Time to Live ceiling of RFC 791 section 3.1. It bounds the
/// maximum datagram lifetime within which RFC 6864 section 4.3 forbids a
/// source of non-atomic datagrams to repeat an Identification.
const MAXIMUM_DATAGRAM_LIFETIME: std::time::Duration = std::time::Duration::from_secs(255);

/// Explicit per-destination rate limit for inner fragmentation under the
/// default [`GtpuDownlinkOversizePolicy::FragmentInner`](crate::GtpuDownlinkOversizePolicy::FragmentInner).
///
/// Each destination (the session's UE address) has its own token bucket:
/// up to `burst` over-MTU packets may be fragmented back to back, and one
/// token is restored every `refill_interval`. While the destination stays
/// tracked under one unchanged limit, this bounds the consumer's
/// fragmentation work per destination, so a flood toward one PAA exhausts
/// only its own budget. It also keeps the destination's 16-bit
/// Identification sequence from repeating within the maximum datagram
/// lifetime, as RFC 6864 sections 4.3 and 5.2 require of a source of
/// non-atomic datagrams: a limit that could admit more than 65,535 packets
/// in 255 seconds (`burst` + ⌈255 s / `refill_interval`⌉) is refused. The
/// default is a burst of 64 with one token per 4 ms (250 packets per second
/// per destination), at most 64 + 63,750 packets in any 255 seconds.
///
/// At most 4,096 destinations are tracked per attachment. A destination used
/// within the last 255 seconds (the maximum datagram lifetime) is never
/// evicted, so pressure from new destinations cannot reset another
/// destination's budget or Identification sequence. When every tracked
/// destination is inside that grace, a new destination is refused fail closed
/// and counted in
/// [`GtpuDownlinkCounters::inner_fragment_capacity_exhausted`] instead of
/// evicting one. Reclamation requires both 255 seconds idle and a fully
/// refilled bucket. Re-creation then preserves RFC 6864 section 4.3
/// uniqueness and the configured rate bound, including slow refill rates.
///
/// A new attachment registration (a process restart, a re-adoption or a
/// re-created attachment) still restarts every destination with a full bucket
/// and a new random sequence, possibly within 255 seconds of the previous
/// registration's Identifications. This type keeps no durable state across
/// registrations; that reset is the documented residual of the host-side
/// budget (#1018).
///
/// A separate sliding count enforces at most 65,535 admissions per
/// destination across every live limit replacement. Its 256 one-second bins
/// conservatively retain admissions for up to one extra second and expire at
/// most 256 bins per admission, independently of the number of destinations.
/// The counters add 512 bytes per tracked destination (2 MiB at capacity),
/// plus fixed bookkeeping. Replacements preserve sequences and at most the
/// current tokens, without granting a new burst or repricing elapsed time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GtpuInnerFragmentRateLimit {
    burst: u32,
    refill_interval: std::time::Duration,
}

impl Default for GtpuInnerFragmentRateLimit {
    fn default() -> Self {
        Self {
            burst: 64,
            refill_interval: std::time::Duration::from_millis(4),
        }
    }
}

impl GtpuInnerFragmentRateLimit {
    /// Create a limit. A zero burst, a zero interval, or a limit that could
    /// admit more than 65,535 packets within 255 seconds returns `None`.
    ///
    /// A bucket can admit `burst` + ⌈255 s / `refill_interval`⌉ packets in a
    /// half-open 255-second window: it opens with a full bucket just before
    /// a refill instant and takes every refill as it arrives.
    #[must_use]
    pub fn new(burst: u32, refill_interval: std::time::Duration) -> Option<Self> {
        if burst == 0 || refill_interval.is_zero() {
            return None;
        }
        let refills = MAXIMUM_DATAGRAM_LIFETIME
            .as_nanos()
            .div_ceil(refill_interval.as_nanos());
        (u128::from(burst) + refills <= u128::from(u16::MAX)).then_some(Self {
            burst,
            refill_interval,
        })
    }

    /// Maximum back-to-back fragmented packets per destination.
    #[must_use]
    pub const fn burst(&self) -> u32 {
        self.burst
    }

    /// Interval restoring one token.
    #[must_use]
    pub const fn refill_interval(&self) -> std::time::Duration {
        self.refill_interval
    }
}

/// Outcome of one per-destination inner fragmentation admission.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InnerFragmentAdmission {
    /// A token was taken; `Some` is the newly assigned Identification for an
    /// atomic datagram, `None` admits a datagram that keeps its own.
    Admitted(Option<u16>),
    /// The destination is tracked and its budget is empty.
    RateLimited,
    /// The oldest destination is inside its grace or has not fully refilled;
    /// nothing was evicted or consumed.
    CapacityExhausted,
}

/// Per-destination budgets and Identification sequences for
/// [`GtpuInnerFragmentRateLimit`].
#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct InnerFragmentBudget {
    buckets: SessionBuckets<FragmentSequence>,
    /// Per-registration random SipHash keys seeding each destination's
    /// first Identification, so a destination re-created after eviction
    /// restarts from an unpredictable value rather than a fixed one.
    seed_keys: std::collections::hash_map::RandomState,
    seeded: u64,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct FragmentSequence {
    next: u16,
    lifetime: FragmentLifetimeBudget,
}

/// A fixed-size conservative sliding count, independent of limit replacement.
/// The extra bin keeps admissions at the end of a second for at least 255 s.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct FragmentLifetimeBudget {
    origin: std::time::Instant,
    second: u64,
    bins: [u16; 256],
    total: u32,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl FragmentLifetimeBudget {
    fn new(now: std::time::Instant) -> Self {
        Self {
            origin: now,
            second: 0,
            bins: [0; 256],
            total: 0,
        }
    }

    fn admit(&mut self, now: std::time::Instant) -> bool {
        let second = now
            .saturating_duration_since(self.origin)
            .as_secs()
            .max(self.second);
        if second - self.second >= 256 {
            self.bins.fill(0);
            self.total = 0;
        } else if second > self.second {
            for elapsed in self.second + 1..=second {
                let bin = &mut self.bins[(elapsed % 256) as usize];
                self.total -= u32::from(*bin);
                *bin = 0;
            }
        }
        self.second = second;
        if self.total >= u32::from(u16::MAX) {
            return false;
        }
        self.bins[(second % 256) as usize] += 1;
        self.total += 1;
        true
    }
}

impl Default for InnerFragmentBudget {
    fn default() -> Self {
        Self::new(GtpuInnerFragmentRateLimit::default())
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl InnerFragmentBudget {
    pub(crate) fn new(limit: GtpuInnerFragmentRateLimit) -> Self {
        Self {
            buckets: SessionBuckets::new(
                limit.burst,
                limit.refill_interval,
                MAXIMUM_DATAGRAM_LIFETIME,
            ),
            seed_keys: std::collections::hash_map::RandomState::new(),
            seeded: 0,
        }
    }

    /// The exact limit this budget currently enforces.
    fn current_limit(&self) -> GtpuInnerFragmentRateLimit {
        GtpuInnerFragmentRateLimit {
            burst: self.buckets.burst,
            refill_interval: self.buckets.refill_interval,
        }
    }

    /// Install a valid limit while preserving every destination's sequence,
    /// lifetime admissions and at most its current tokens. The independent
    /// lifetime budget enforces the 65,535 bound across every replacement.
    pub(crate) fn set_limit(
        &mut self,
        limit: GtpuInnerFragmentRateLimit,
        now: std::time::Instant,
    ) -> bool {
        if limit == self.current_limit() {
            return true;
        }
        self.buckets
            .replace_limit(limit.burst, limit.refill_interval, now);
        true
    }

    /// Take one token from `destination`'s budget at `now` and, for an
    /// atomic datagram (RFC 6864 section 4), assign the next non-zero
    /// Identification of its sequence.
    pub(crate) fn admit(
        &mut self,
        destination: [u8; 4],
        now: std::time::Instant,
        atomic: bool,
    ) -> InnerFragmentAdmission {
        use std::hash::{BuildHasher, Hash, Hasher};
        self.seeded = self.seeded.wrapping_add(1);
        let (keys, seeded) = (&self.seed_keys, self.seeded);
        let outcome = self.buckets.admit(destination, now, || {
            let mut hasher = keys.build_hasher();
            destination.hash(&mut hasher);
            seeded.hash(&mut hasher);
            // 1..=65,535: zero is never assigned.
            FragmentSequence {
                next: u16::try_from(hasher.finish() % u64::from(u16::MAX))
                    .map_or(1, |value| value + 1),
                lifetime: FragmentLifetimeBudget::new(now),
            }
        });
        let assigned = match outcome {
            BucketAdmission::RateLimited => return InnerFragmentAdmission::RateLimited,
            BucketAdmission::CapacityExhausted => {
                return InnerFragmentAdmission::CapacityExhausted;
            }
            BucketAdmission::Admitted(sequence) => {
                if !sequence.lifetime.admit(now) {
                    return InnerFragmentAdmission::RateLimited;
                }
                if atomic {
                    let identification = sequence.next;
                    sequence.next = match identification.wrapping_add(1) {
                        0 => 1,
                        following => following,
                    };
                    Some(identification)
                } else {
                    None
                }
            }
        };
        InnerFragmentAdmission::Admitted(assigned)
    }
}

/// One event from a backend-authoritative shared GTP-U receive queue.
///
/// See [`GtpuControlPort::try_receive_downlink`](crate::control_port::GtpuControlPort::try_receive_downlink).
#[derive(Debug)]
#[non_exhaustive]
pub enum GtpuDownlinkEvent {
    /// The G-PDU was authorized by the backend's own commit-last map reads
    /// and decapsulated exactly once. The caller delivers the inner packet
    /// (route/XFRM injection with the returned mark).
    ///
    /// The inner packet is returned unmodified. For IPv4 the consumer first
    /// validates the header as the kernel's IPv4 input does for a packet that
    /// tc decapsulated (version, header length, header checksum and total
    /// length), because an `IP_HDRINCL` injection would repair a wrong
    /// checksum or length; a packet that fails is
    /// [`GtpuDownlinkDrop::Malformed`]. Octets after the total length are
    /// trimmed.
    ///
    /// The packet can be an IPv4 fragment: tc hands every inner fragment of a
    /// context with a downlink inner MTU to this consumer, so that all
    /// fragments of one datagram leave through the caller. A packet without
    /// Don't Fragment is not fragmented here and can exceed that MTU.
    Decapsulated(GtpuDecapsulatedDownlink),
    /// A non-G-PDU message (typed control, unmodelled message or unsupported
    /// required extension). Use the existing response planners.
    Control(crate::control_port::GtpuControlDatagram),
    /// A G-PDU whose TEID currently selects no installed tunnel. It was not
    /// decapsulated. This is an observation, not an absence receipt: the
    /// caller must establish tunnel absence before planning an Error
    /// Indication.
    UnknownTunnel(crate::control_port::GtpuControlDatagram),
    /// Fail-closed drop with a bounded typed reason.
    Dropped(GtpuDownlinkDrop),
    /// An authorized packet exceeded the session's downlink inner MTU under
    /// the in-tunnel Packet Too Big opt-in. It was not forwarded; at most one
    /// in-tunnel error was sent for it.
    PacketTooBig(GtpuDownlinkPacketTooBig),
    /// An authorized inner IPv4 packet with Don't Fragment set exceeded the
    /// session's downlink inner MTU and was fragmented (the default policy).
    /// The caller injects every fragment, in order, toward XFRM with the
    /// returned mark, exactly like a `Decapsulated` packet.
    Fragmented(GtpuFragmentedDownlink),
}

/// Post-reassembly downlink consumer: the SDK GTP-U consumer that kernel
/// reassembly re-enters, backed by the caller's authoritative PDR,
/// endpoint-binding, and complete commit-graph state.
///
/// The three closures are the integration seam:
///
/// - `lookup_pdr` resolves a TEID to a typed [`GtpuReassemblyPdr`]; it must
///   report `Corrupt` for dual-map TEIDs and reserved zero marks, exactly
///   the states the tc program drops as malformed.
/// - `lookup_binding` serves the canonical endpoint binding for the TEID.
/// - `authorize_complete_graph` is consulted for **every** bearer. Production
///   callers derive one [`GtpuReassemblySelector`] from the supplied PDR, use
///   that same selector for the FAR, DSCP, owner, and commit map reads, then
///   read the `PdpContextCommit` record last and return true only when
///   [`reassembly_commit_authorizes_graph`] accepts the exact
///   `(selector, teid, pdr, binding, FAR, DSCP, owner)` graph. Commit-last
///   observation is the publication fence: Pending/Removing, an absent commit,
///   an old-selector/new-PDR pair, or any mixed graph must return false. This
///   mirrors the tc path across install, replacement, removal, and
///   crash-recovery windows.
///
/// Keeping the state source caller-supplied makes the consumer
/// backend-neutral and lets the embedding ePDG decide how read-back state is
/// refreshed.
pub struct GtpuReassemblyConsumer<P, B, A> {
    lookup_pdr: P,
    lookup_binding: B,
    authorize_complete_graph: A,
    counters: GtpuReassemblyCounters,
}

impl<P, B, A> fmt::Debug for GtpuReassemblyConsumer<P, B, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GtpuReassemblyConsumer")
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

impl<P, B, A> GtpuReassemblyConsumer<P, B, A>
where
    P: Fn([u8; 4]) -> Option<GtpuReassemblyPdr>,
    B: Fn([u8; 4]) -> Option<DownlinkEndpointBinding>,
    A: Fn([u8; 4], MarkedDownlinkPdr, &DownlinkEndpointBinding) -> bool,
{
    /// Construct a consumer over the PDR lookup, endpoint-binding lookup, and
    /// complete committed-graph authorization callback.
    pub fn new(lookup_pdr: P, lookup_binding: B, authorize_complete_graph: A) -> Self {
        Self {
            lookup_pdr,
            lookup_binding,
            authorize_complete_graph,
            counters: GtpuReassemblyCounters::default(),
        }
    }

    /// Return the bounded consumer counters.
    #[must_use]
    pub const fn counters(&self) -> GtpuReassemblyCounters {
        self.counters
    }

    /// Process one complete reassembled UDP/2152 datagram.
    ///
    /// `message` is the exact UDP payload delivered by the socket. It is
    /// bounded by [`MAX_REASSEMBLED_GTPU_LEN`]; larger inputs are dropped
    /// before parsing. Each call processes one complete socket datagram and
    /// yields at most one decapsulated packet. Fragment overlap and duplicate
    /// acceptance are kernel-version-dependent; this consumer does not claim
    /// to deduplicate separate socket deliveries.
    pub fn process(
        &mut self,
        message: &[u8],
        provenance: &DownlinkOuterProvenance,
    ) -> GtpuReassemblyOutcome {
        if message.len() > MAX_REASSEMBLED_GTPU_LEN {
            self.counters.oversized += 1;
            return GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::Oversized);
        }
        let tpdu = match parse_gtpu_tpdu(message) {
            Ok(Some(tpdu)) => tpdu,
            Ok(None) => {
                self.counters.control_plane += 1;
                return GtpuReassemblyOutcome::ControlPlane;
            }
            Err(_) => {
                self.counters.malformed += 1;
                return GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::Malformed);
            }
        };
        let pdr = match (self.lookup_pdr)(tpdu.teid) {
            None => {
                self.counters.unknown_teid += 1;
                return GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::UnknownTeid);
            }
            Some(GtpuReassemblyPdr::Corrupt) => {
                // Dual-map TEID or reserved zero mark: the tc program drops
                // these as malformed, and so does this path.
                self.counters.malformed += 1;
                return GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::Malformed);
            }
            Some(GtpuReassemblyPdr::Configured(pdr)) => pdr,
        };
        let Some(binding) = (self.lookup_binding)(tpdu.teid) else {
            self.counters.binding_drops += 1;
            return GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::BindingMismatch(
                DownlinkBindingMismatch::Invalid,
            ));
        };
        if let Err(reason) = binding.validate_ipv4_packet(
            provenance.peer_address.octets(),
            provenance.local_address.octets(),
            provenance.ingress_ifindex,
            provenance.source_port,
        ) {
            self.counters.binding_drops += 1;
            return GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::BindingMismatch(reason));
        }
        // The complete graph gate applies to default and marked bearers. Its
        // final read must be the authoritative Active PdpContextCommit.
        if !(self.authorize_complete_graph)(tpdu.teid, pdr, &binding) {
            self.counters.binding_drops += 1;
            return GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::BindingMismatch(
                DownlinkBindingMismatch::Invalid,
            ));
        }
        let output_mark = u32::from_be_bytes(pdr.bearer_mark);
        // Mirror the fast path: the T-PDU must be an inner IPv4 packet
        // addressed to the session's UE PAA. `parse_gtpu_tpdu` already
        // guarantees at least a minimum inner header.
        if tpdu.payload[0] >> 4 != 4 {
            self.counters.malformed += 1;
            return GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::Malformed);
        }
        if tpdu.payload[16..20] != pdr.ue_ip {
            self.counters.destination_mismatches += 1;
            return GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::DestinationMismatch);
        }
        let bearer_mark = GtpBearerMark::new(output_mark);
        self.counters.decapsulated += 1;
        GtpuReassemblyOutcome::Decapsulated {
            inner_packet: tpdu.payload.to_vec(),
            bearer_mark,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opc_gtpu_ebpf_common::{
        GtpuEndpointAddress, GtpuSourcePortPolicy, GtpuUplinkSourcePortPolicy,
        MarkedBearerOwnerPhase,
    };

    const UE: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 2);
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const TEID: [u8; 4] = [0x10, 0, 0, 1];

    fn provenance() -> DownlinkOuterProvenance {
        DownlinkOuterProvenance::new(PEER, LOCAL, 7, 2152).unwrap()
    }

    fn binding() -> DownlinkEndpointBinding {
        DownlinkEndpointBinding::new(
            GtpuEndpointAddress::Ipv4(PEER.octets()),
            GtpuEndpointAddress::Ipv4(LOCAL.octets()),
            7,
            GtpuSourcePortPolicy::Any,
        )
        .unwrap()
    }

    fn pdr(mark: [u8; 4]) -> MarkedDownlinkPdr {
        MarkedDownlinkPdr {
            ue_ip: UE.octets(),
            bearer_mark: mark,
        }
    }

    fn far() -> UplinkFar {
        UplinkFar {
            peer_ip: PEER.octets(),
            local_ip: LOCAL.octets(),
            o_teid: [0x20, 0, 0, 1],
        }
    }

    fn commit(phase: MarkedBearerOwnerPhase) -> PdpContextCommit {
        PdpContextCommit::new(
            TEID,
            far(),
            None,
            binding(),
            GtpuUplinkSourcePortPolicy::LegacyServicePort,
            phase,
        )
        .unwrap()
    }

    type PdrLookup = Box<dyn Fn([u8; 4]) -> Option<GtpuReassemblyPdr>>;
    type BindingLookup = Box<dyn Fn([u8; 4]) -> Option<DownlinkEndpointBinding>>;
    type GraphAuthorizer =
        Box<dyn Fn([u8; 4], MarkedDownlinkPdr, &DownlinkEndpointBinding) -> bool>;

    fn consumer(
        mark: [u8; 4],
    ) -> GtpuReassemblyConsumer<PdrLookup, BindingLookup, GraphAuthorizer> {
        consumer_with_authority(mark, true)
    }

    fn consumer_with_authority(
        mark: [u8; 4],
        graph_authorized: bool,
    ) -> GtpuReassemblyConsumer<PdrLookup, BindingLookup, GraphAuthorizer> {
        GtpuReassemblyConsumer::new(
            Box::new(move |teid| (teid == TEID).then(|| GtpuReassemblyPdr::Configured(pdr(mark)))),
            Box::new(move |teid| (teid == TEID).then(binding)),
            Box::new(
                move |_: [u8; 4], _: MarkedDownlinkPdr, _: &DownlinkEndpointBinding| {
                    graph_authorized
                },
            ),
        )
    }

    fn inner_packet(dst: Ipv4Addr) -> Vec<u8> {
        let mut inner = vec![
            0x45, 0, 0, 24, 0, 0, 0, 0, 64, 17, 0, 0, 10, 45, 0, 9, 0, 0, 0, 0,
        ];
        inner[16..20].copy_from_slice(&dst.octets());
        inner.extend_from_slice(b"data");
        inner
    }

    fn gpdu(teid: [u8; 4], inner: &[u8]) -> Vec<u8> {
        let mut message = vec![0x30, 0xFF, 0, 0, teid[0], teid[1], teid[2], teid[3]];
        let declared = u16::try_from(inner.len()).unwrap();
        message[2..4].copy_from_slice(&declared.to_be_bytes());
        message.extend_from_slice(inner);
        message
    }

    #[test]
    fn authorized_marked_datagram_decapsulates_with_output_mark() {
        let mut consumer = consumer(0x0102_0304_u32.to_be_bytes());
        let outcome = consumer.process(&gpdu(TEID, &inner_packet(UE)), &provenance());
        let GtpuReassemblyOutcome::Decapsulated {
            inner_packet: delivered,
            bearer_mark,
        } = outcome
        else {
            panic!("expected decapsulation, got {outcome:?}");
        };
        assert_eq!(delivered, inner_packet(UE));
        assert_eq!(bearer_mark, GtpBearerMark::new(0x0102_0304));
        assert_eq!(consumer.counters().decapsulated, 1);
    }

    #[test]
    fn decapsulation_outcome_debug_redacts_inner_packet_and_bearer_mark() {
        let mut consumer = consumer(0x0102_0304_u32.to_be_bytes());
        let outcome = consumer.process(&gpdu(TEID, &inner_packet(UE)), &provenance());
        let debug = format!("{outcome:?}");
        assert!(debug.contains("<redacted>"));
        assert!(debug.contains("inner_packet_len"));
        assert!(!debug.contains("10, 45"));
        assert!(!debug.contains("16909060"));
    }

    #[test]
    fn default_bearer_requires_complete_active_graph_authorization() {
        let mut rejected = consumer_with_authority([0; 4], false);
        assert_eq!(
            rejected.process(&gpdu(TEID, &inner_packet(UE)), &provenance()),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::BindingMismatch(
                DownlinkBindingMismatch::Invalid
            ))
        );
        let mut authorized = consumer_with_authority([0; 4], true);
        assert!(matches!(
            authorized.process(&gpdu(TEID, &inner_packet(UE)), &provenance()),
            GtpuReassemblyOutcome::Decapsulated {
                bearer_mark: None,
                ..
            }
        ));
    }

    #[test]
    fn commit_last_graph_validator_rejects_transaction_and_mixed_graph_states() {
        let active = commit(MarkedBearerOwnerPhase::Active);
        let default_pdr = pdr([0; 4]);
        let default_selector = GtpuReassemblySelector::from_pdr(default_pdr).unwrap();
        let selector_debug = format!("{default_selector:?}");
        assert!(selector_debug.contains("<redacted>"));
        assert!(!selector_debug.contains("10, 45"));
        let default_identity =
            GtpuReassemblyGraphIdentity::new(default_selector, TEID, default_pdr).unwrap();
        let identity_debug = format!("{default_identity:?}");
        assert!(identity_debug.contains("<redacted>"));
        assert!(!identity_debug.contains("10, 45"));
        assert!(reassembly_commit_authorizes_graph(
            &active,
            default_identity,
            &binding(),
            &far(),
            None,
            None,
        ));
        for phase in [
            MarkedBearerOwnerPhase::Pending,
            MarkedBearerOwnerPhase::Removing,
        ] {
            assert!(!reassembly_commit_authorizes_graph(
                &active.with_phase(phase),
                default_identity,
                &binding(),
                &far(),
                None,
                None,
            ));
        }
        let wrong_far = UplinkFar {
            peer_ip: [192, 0, 2, 99],
            ..far()
        };
        assert!(!reassembly_commit_authorizes_graph(
            &active,
            default_identity,
            &binding(),
            &wrong_far,
            None,
            None,
        ));

        let replacement_pdr = MarkedDownlinkPdr {
            ue_ip: [10, 45, 0, 3],
            bearer_mark: [0; 4],
        };
        assert!(
            GtpuReassemblyGraphIdentity::new(default_selector, TEID, replacement_pdr).is_none(),
            "an old selector must not bind to a replacement PDR"
        );

        let marked = pdr(0x0102_0304_u32.to_be_bytes());
        let marked_selector = GtpuReassemblySelector::from_pdr(marked).unwrap();
        let marked_identity =
            GtpuReassemblyGraphIdentity::new(marked_selector, TEID, marked).unwrap();
        assert!(!reassembly_commit_authorizes_graph(
            &active,
            marked_identity,
            &binding(),
            &far(),
            None,
            None,
        ));
        let owner = active.marked_owner();
        assert!(reassembly_commit_authorizes_graph(
            &active,
            marked_identity,
            &binding(),
            &far(),
            None,
            Some(&owner),
        ));
    }

    #[test]
    fn marked_bearer_without_owner_authorization_fails_closed() {
        let mut consumer = consumer_with_authority(0x0102_0304_u32.to_be_bytes(), false);
        assert_eq!(
            consumer.process(&gpdu(TEID, &inner_packet(UE)), &provenance()),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::BindingMismatch(
                DownlinkBindingMismatch::Invalid
            ))
        );
        let counters = consumer.counters();
        assert_eq!(counters.binding_drops, 1);
        assert_eq!(counters.decapsulated, 0);
    }

    #[test]
    fn corrupt_pdr_state_fails_closed_like_the_tc_path() {
        // Dual-map TEID or marked PDR with a reserved zero mark must surface
        // as Corrupt from the lookup; the consumer drops as malformed.
        let mut consumer = GtpuReassemblyConsumer::new(
            Box::new(|_teid| Some(GtpuReassemblyPdr::Corrupt)) as PdrLookup,
            Box::new(move |teid| (teid == TEID).then(binding)) as BindingLookup,
            Box::new(|_: [u8; 4], _: MarkedDownlinkPdr, _: &DownlinkEndpointBinding| true)
                as GraphAuthorizer,
        );
        assert_eq!(
            consumer.process(&gpdu(TEID, &inner_packet(UE)), &provenance()),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::Malformed)
        );
        let counters = consumer.counters();
        assert_eq!(counters.malformed, 1);
        assert_eq!(counters.decapsulated, 0);
    }

    #[test]
    fn every_drop_reason_is_typed_and_counted() {
        let mut consumer = consumer([0; 4]);
        // Unknown TEID.
        assert_eq!(
            consumer.process(&gpdu([0x20, 0, 0, 9], &inner_packet(UE)), &provenance()),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::UnknownTeid)
        );
        // Wrong outer peer.
        let wrong_peer =
            DownlinkOuterProvenance::new(Ipv4Addr::new(192, 0, 2, 11), LOCAL, 7, 2152).unwrap();
        assert_eq!(
            consumer.process(&gpdu(TEID, &inner_packet(UE)), &wrong_peer),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::BindingMismatch(
                DownlinkBindingMismatch::PeerAddress
            ))
        );
        // Wrong ingress ifindex.
        let wrong_ifindex = DownlinkOuterProvenance::new(PEER, LOCAL, 8, 2152).unwrap();
        assert_eq!(
            consumer.process(&gpdu(TEID, &inner_packet(UE)), &wrong_ifindex),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::BindingMismatch(
                DownlinkBindingMismatch::IngressAttachment
            ))
        );
        // Inner destination mismatch.
        assert_eq!(
            consumer.process(
                &gpdu(TEID, &inner_packet(Ipv4Addr::new(10, 45, 0, 9))),
                &provenance()
            ),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::DestinationMismatch)
        );
        // Malformed framing.
        assert_eq!(
            consumer.process(&[0x30, 0xFF, 0, 1], &provenance()),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::Malformed)
        );
        // Non-IPv4 inner.
        let mut v6_inner = vec![0x60; 40];
        v6_inner.extend_from_slice(&[0; 8]);
        assert_eq!(
            consumer.process(&gpdu(TEID, &v6_inner), &provenance()),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::Malformed)
        );
        let counters = consumer.counters();
        assert_eq!(counters.unknown_teid, 1);
        assert_eq!(counters.binding_drops, 2);
        assert_eq!(counters.destination_mismatches, 1);
        assert_eq!(counters.malformed, 2);
        assert_eq!(counters.decapsulated, 0);
    }

    #[test]
    fn non_gpdu_messages_pass_to_the_control_plane() {
        let mut consumer = consumer([0; 4]);
        let mut echo = vec![0x30, 0x01, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0];
        echo[0] = 0x32;
        assert_eq!(
            consumer.process(&echo, &provenance()),
            GtpuReassemblyOutcome::ControlPlane
        );
        assert_eq!(consumer.counters().control_plane, 1);
    }

    #[test]
    fn oversized_datagrams_are_dropped_before_parsing() {
        let mut consumer = consumer([0; 4]);
        let oversized = vec![0x30; MAX_REASSEMBLED_GTPU_LEN + 1];
        assert_eq!(
            consumer.process(&oversized, &provenance()),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::Oversized)
        );
        assert_eq!(consumer.counters().oversized, 1);
        // The exact bounded maximum is admitted to the parser.
        let mut maximum = vec![0x30, 0xFF, 0, 0, 0, 0, 0, 0];
        maximum.resize(MAX_REASSEMBLED_GTPU_LEN, 0);
        let _ = consumer.process(&maximum, &provenance());
        assert_eq!(consumer.counters().oversized, 1);
    }

    #[test]
    fn missing_binding_fails_closed() {
        let mut consumer = GtpuReassemblyConsumer::new(
            Box::new(move |teid| (teid == TEID).then(|| GtpuReassemblyPdr::Configured(pdr([0; 4]))))
                as PdrLookup,
            Box::new(|_teid| None) as BindingLookup,
            Box::new(|_: [u8; 4], _: MarkedDownlinkPdr, _: &DownlinkEndpointBinding| true)
                as GraphAuthorizer,
        );
        assert_eq!(
            consumer.process(&gpdu(TEID, &inner_packet(UE)), &provenance()),
            GtpuReassemblyOutcome::Dropped(GtpuReassemblyDrop::BindingMismatch(
                DownlinkBindingMismatch::Invalid
            ))
        );
    }

    #[test]
    fn provenance_rejects_noncanonical_identity_and_redacts_debug() {
        assert!(DownlinkOuterProvenance::new(Ipv4Addr::UNSPECIFIED, LOCAL, 7, 2152).is_none());
        assert!(DownlinkOuterProvenance::new(PEER, Ipv4Addr::UNSPECIFIED, 7, 2152).is_none());
        assert!(DownlinkOuterProvenance::new(PEER, LOCAL, 0, 2152).is_none());
        let debug = format!("{:?}", provenance());
        assert!(!debug.contains("192"));
        assert!(!debug.contains("2152"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ipv4_reassembly_stats_parser_is_bounded_and_strict() {
        let stats = parse_linux_ipv4_reassembly_stats(
            "Tcp: RtoAlgorithm\nTcp: 1\n\
             Ip: ReasmFails ReasmOKs ReasmReqds ReasmTimeout\n\
             Ip: 4 5 9 3\n",
        )
        .unwrap();
        assert_eq!(
            stats,
            GtpuKernelIpv4ReassemblyStats {
                fragments_requested: 9,
                succeeded: 5,
                timed_out: 3,
                failed: 4,
            }
        );

        for malformed in [
            "",
            "Ip: ReasmFails ReasmOKs ReasmReqds ReasmTimeout\n",
            "Ip: ReasmFails ReasmOKs ReasmReqds ReasmTimeout\nTcp: 4 5 9 3\n",
            "Ip: ReasmFails ReasmOKs ReasmReqds\nIp: 4 5 9\n",
            "Ip: ReasmFails ReasmOKs ReasmReqds ReasmTimeout\nIp: 4 5 9\n",
            "Ip: ReasmFails ReasmOKs ReasmReqds ReasmTimeout\nIp: 4 5 9 invalid\n",
            "Ip: ReasmFails ReasmFails ReasmOKs ReasmReqds ReasmTimeout\nIp: 4 4 5 9 3\n",
            "Ip: ReasmFails ReasmOKs ReasmReqds ReasmTimeout\nIp: 4 5 9 3\nIp: ReasmFails ReasmOKs ReasmReqds ReasmTimeout\nIp: 4 5 9 3\n",
        ] {
            assert_eq!(
                parse_linux_ipv4_reassembly_stats(malformed),
                Err(GtpuKernelReassemblyStatsError::Malformed),
                "malformed SNMP input must fail closed"
            );
        }

        let oversized = "x".repeat(MAX_PROC_NET_SNMP_BYTES + 1);
        assert_eq!(
            parse_linux_ipv4_reassembly_stats(&oversized),
            Err(GtpuKernelReassemblyStatsError::Malformed)
        );
        assert_eq!(
            GtpuKernelReassemblyStatsError::Unavailable.code(),
            "gtpu_kernel_reassembly_stats_unavailable"
        );
        assert_eq!(
            GtpuKernelReassemblyStatsError::Malformed.to_string(),
            "gtpu_kernel_reassembly_stats_malformed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ipv4_reassembly_stats_live_read_is_typed() {
        let stats = read_linux_ipv4_reassembly_stats().unwrap();
        assert!(stats.fragments_requested >= stats.succeeded);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reassembly_receive_validators_reject_weak_or_truncated_identity() {
        use nix::sys::socket::MsgFlags;
        use std::ffi::OsStr;
        use std::net::{Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

        assert!(validate_reassembly_interface_name("123456789012345").is_ok());
        for invalid_name in ["", "1234567890123456", "s2b\0u"] {
            let error = validate_reassembly_interface_name(invalid_name).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(error.to_string(), "invalid reassembly interface name");
        }

        let valid = SocketAddr::V4(SocketAddrV4::new(LOCAL, GTPU_PORT));
        assert!(validate_reassembly_socket_address(valid, LOCAL, GTPU_PORT).is_ok());
        assert_eq!(
            validate_reassembly_socket_address(valid, Ipv4Addr::UNSPECIFIED, GTPU_PORT)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        for invalid in [
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, GTPU_PORT)),
            SocketAddr::V4(SocketAddrV4::new(LOCAL, 0)),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, GTPU_PORT, 0, 0)),
        ] {
            assert_eq!(
                validate_reassembly_socket_address(invalid, LOCAL, GTPU_PORT)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidData
            );
        }

        let device = OsStr::new("s2bu");
        assert!(validate_bound_device_readback(device, 7, device, 7).is_ok());
        for (expected_name, expected_ifindex, observed_name, observed_ifindex) in [
            (device, 7, OsStr::new(""), 0),
            (device, 7, OsStr::new("other"), 8),
            (device, 7, device, 8),
            (OsStr::new(""), 7, device, 7),
            (device, 0, device, 7),
        ] {
            let error = validate_bound_device_readback(
                expected_name,
                expected_ifindex,
                observed_name,
                observed_ifindex,
            )
            .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(
                error.to_string(),
                "reassembly socket device binding is not authoritative"
            );
        }

        assert!(validate_reassembly_envelope_flags(MsgFlags::empty()).is_ok());
        for truncated in [
            MsgFlags::MSG_TRUNC,
            MsgFlags::MSG_CTRUNC,
            MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC,
        ] {
            let error = validate_reassembly_envelope_flags(truncated).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "truncated reassembly datagram envelope");
        }

        assert_eq!(authoritative_ingress_ifindex(7, 7).unwrap(), 7);
        assert_eq!(authoritative_ingress_ifindex(0, 7).unwrap(), 7);
        assert_eq!(
            authoritative_ingress_ifindex(7, 0).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            authoritative_ingress_ifindex(-1, 7).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(
            authoritative_ingress_ifindex(8, 7).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    /// The most packets `limit` lets one destination fragment in any
    /// half-open 255-second window: open the window with a full bucket just
    /// before a refill instant, drain it, then take every refill as it comes.
    fn worst_case_lifetime_admissions(limit: GtpuInnerFragmentRateLimit) -> u32 {
        use std::time::{Duration, Instant};
        let mut budget = InnerFragmentBudget::new(limit);
        let destination = UE.octets();
        let start = Instant::now();
        // Refill instants are start + k * interval; idle until full again.
        assert!(matches!(
            budget.admit(destination, start, true),
            InnerFragmentAdmission::Admitted(_)
        ));
        let interval = limit.refill_interval();
        let full_refill = start + interval * (limit.burst() + 2);
        let window_start = full_refill - Duration::from_nanos(1);
        let window_end = window_start + Duration::from_secs(255);
        let mut admitted = 0;
        while matches!(
            budget.admit(destination, window_start, true),
            InnerFragmentAdmission::Admitted(_)
        ) {
            admitted += 1;
        }
        let mut now = full_refill;
        while now < window_end {
            assert!(matches!(
                budget.admit(destination, now, true),
                InnerFragmentAdmission::Admitted(_)
            ));
            admitted += 1;
            now += interval;
        }
        admitted
    }

    fn require_fragmentation(admission: InnerFragmentAdmission) -> Option<u16> {
        match admission {
            InnerFragmentAdmission::Admitted(assigned) => assigned,
            other => panic!("expected an admitted fragmentation, got {other:?}"),
        }
    }

    #[test]
    fn rate_budget_retention_preserves_slow_packet_too_big_buckets() {
        use std::time::{Duration, Instant};
        let mut limiter = PacketTooBigLimiter::new(
            GtpuPacketTooBigRateLimit::new(1, Duration::from_secs(3_600)).unwrap(),
        );
        let start = Instant::now();
        for key in 0..4_096_u32 {
            assert_eq!(
                limiter.admit(key.to_be_bytes(), start),
                PacketTooBigAdmission::Admitted
            );
        }
        for age in [254, 255, 3_599] {
            let now = start + Duration::from_secs(age);
            assert_eq!(
                limiter.admit(4_096_u32.to_be_bytes(), now),
                PacketTooBigAdmission::CapacityExhausted,
                "an idle but depleted bucket must remain tracked"
            );
            assert_eq!(
                limiter.admit(0_u32.to_be_bytes(), now),
                PacketTooBigAdmission::RateLimited
            );
        }
        assert_eq!(
            limiter.admit(4_096_u32.to_be_bytes(), start + Duration::from_secs(3_600)),
            PacketTooBigAdmission::Admitted
        );
        assert_eq!(limiter.0.tracked(), 4_096);
    }

    #[test]
    fn rate_budget_retention_preserves_slow_fragment_buckets() {
        use std::time::{Duration, Instant};
        let mut budget = InnerFragmentBudget::new(
            GtpuInnerFragmentRateLimit::new(2, Duration::from_secs(3_600)).unwrap(),
        );
        let start = Instant::now();
        let first = require_fragmentation(budget.admit(0_u32.to_be_bytes(), start, true)).unwrap();
        for key in 1..4_096_u32 {
            require_fragmentation(budget.admit(key.to_be_bytes(), start, true));
        }
        let later = start + Duration::from_secs(255);
        assert_eq!(
            budget.admit(4_096_u32.to_be_bytes(), later, true),
            InnerFragmentAdmission::CapacityExhausted
        );
        assert_eq!(
            require_fragmentation(budget.admit(0_u32.to_be_bytes(), later, true)),
            Some(first.checked_add(1).unwrap_or(1)),
            "table pressure must preserve the destination's sequence"
        );
        assert_eq!(
            budget.admit(0_u32.to_be_bytes(), later, true),
            InnerFragmentAdmission::RateLimited
        );
        assert_eq!(budget.buckets.tracked(), 4_096);
    }

    #[test]
    fn rate_budget_replacement_packet_too_big_tightening_restarts_the_smaller_burst() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let mut limiter = PacketTooBigLimiter::new(
            GtpuPacketTooBigRateLimit::new(2, Duration::from_secs(3_600)).unwrap(),
        );
        for _ in 0..2 {
            assert_eq!(
                limiter.admit(UE.octets(), start),
                PacketTooBigAdmission::Admitted
            );
        }
        assert_eq!(
            limiter.admit(UE.octets(), start),
            PacketTooBigAdmission::RateLimited
        );
        limiter.set_limit(
            GtpuPacketTooBigRateLimit::new(1, Duration::from_secs(3_600)).unwrap(),
            start,
        );
        assert_eq!(
            limiter.admit(UE.octets(), start),
            PacketTooBigAdmission::Admitted
        );
        assert_eq!(
            limiter.admit(UE.octets(), start),
            PacketTooBigAdmission::RateLimited
        );
    }

    #[test]
    fn rate_budget_replacement_packet_too_big_keeps_earned_refill() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let mut limiter = PacketTooBigLimiter::default();
        for _ in 0..16 {
            assert_eq!(
                limiter.admit(UE.octets(), start),
                PacketTooBigAdmission::Admitted
            );
        }
        assert_eq!(
            limiter.admit(UE.octets(), start),
            PacketTooBigAdmission::RateLimited
        );
        let replacement = start + Duration::from_secs(60);
        limiter.set_limit(
            GtpuPacketTooBigRateLimit::new(32, Duration::from_millis(10)).unwrap(),
            replacement,
        );
        for _ in 0..16 {
            assert_eq!(
                limiter.admit(UE.octets(), replacement),
                PacketTooBigAdmission::Admitted,
                "admissions allowed by both limits must survive the replacement"
            );
        }
    }

    #[test]
    fn rate_budget_replacement_fragmentation_keeps_earned_refill_and_sequence() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let mut budget = InnerFragmentBudget::default();
        let mut last = None;
        for _ in 0..64 {
            last = require_fragmentation(budget.admit(UE.octets(), start, true));
        }
        assert_eq!(
            budget.admit(UE.octets(), start, true),
            InnerFragmentAdmission::RateLimited
        );
        let replacement = start + Duration::from_secs(10);
        assert!(budget.set_limit(
            GtpuInnerFragmentRateLimit::new(128, Duration::from_millis(4)).unwrap(),
            replacement,
        ));
        for _ in 0..64 {
            let next = require_fragmentation(budget.admit(UE.octets(), replacement, true));
            assert_eq!(next, Some(last.unwrap().checked_add(1).unwrap_or(1)));
            last = next;
        }
        assert_eq!(
            budget.admit(UE.octets(), replacement, true),
            InnerFragmentAdmission::RateLimited,
            "a larger burst must not create tokens beyond the old limit's earned refill"
        );
    }

    #[test]
    fn rate_budget_replacement_does_not_freeze_refilled_packet_too_big_capacity() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let mut limiter = PacketTooBigLimiter::new(
            GtpuPacketTooBigRateLimit::new(1, Duration::from_secs(3_600)).unwrap(),
        );
        for key in 0..4_096_u32 {
            assert_eq!(
                limiter.admit(key.to_be_bytes(), start),
                PacketTooBigAdmission::Admitted
            );
        }
        let replacement = start + Duration::from_secs(7_200);
        limiter.set_limit(
            GtpuPacketTooBigRateLimit::new(1, Duration::from_secs(1_800)).unwrap(),
            replacement,
        );
        assert_eq!(
            limiter.admit(4_096_u32.to_be_bytes(), replacement),
            PacketTooBigAdmission::Admitted,
            "an idle fully refilled key must remain evictable across replacement"
        );
        assert_eq!(limiter.0.tracked(), 4_096);
    }

    #[test]
    fn rate_budget_replacement_does_not_freeze_refilled_fragment_capacity() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let mut budget = InnerFragmentBudget::new(
            GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap(),
        );
        for key in 0..4_096_u32 {
            require_fragmentation(budget.admit(key.to_be_bytes(), start, true));
        }
        let replacement = start + Duration::from_secs(7_200);
        assert!(budget.set_limit(
            GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(1_800)).unwrap(),
            replacement,
        ));
        require_fragmentation(budget.admit(4_096_u32.to_be_bytes(), replacement, true));
        assert_eq!(budget.buckets.tracked(), 4_096);
    }

    #[test]
    fn rate_budget_retention_replacement_does_not_reprice_elapsed_time() {
        use std::time::{Duration, Instant};
        let mut budget = InnerFragmentBudget::new(
            GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap(),
        );
        let start = Instant::now();
        require_fragmentation(budget.admit(UE.octets(), start, true));
        let replacement = start + Duration::from_secs(254);
        assert!(budget.set_limit(
            GtpuInnerFragmentRateLimit::new(254, Duration::from_secs(1)).unwrap(),
            replacement
        ));
        assert_eq!(
            budget.admit(UE.octets(), replacement, true),
            InnerFragmentAdmission::RateLimited
        );
        require_fragmentation(budget.admit(
            UE.octets(),
            replacement + Duration::from_secs(1),
            true,
        ));
        assert_eq!(
            budget.admit(UE.octets(), replacement + Duration::from_secs(1), true),
            InnerFragmentAdmission::RateLimited
        );
    }

    #[test]
    fn rate_budget_retention_accepts_live_tightening_and_restore() {
        use std::time::{Duration, Instant};
        let mut budget = InnerFragmentBudget::default();
        let start = Instant::now();
        let first = require_fragmentation(budget.admit(UE.octets(), start, true)).unwrap();
        let replacement = start + Duration::from_millis(1);
        assert!(budget.set_limit(
            GtpuInnerFragmentRateLimit::new(64, Duration::from_millis(10)).unwrap(),
            replacement
        ));
        assert!(budget.set_limit(GtpuInnerFragmentRateLimit::default(), replacement));
        assert_eq!(
            require_fragmentation(budget.admit(UE.octets(), replacement, true)),
            Some(first.checked_add(1).unwrap_or(1))
        );
    }

    #[test]
    fn rate_budget_retention_preserves_lifetime_bound_across_limit_replacement() {
        use std::time::{Duration, Instant};
        let mut budget = InnerFragmentBudget::new(
            GtpuInnerFragmentRateLimit::new(65_534, Duration::from_secs(3_600)).unwrap(),
        );
        let start = Instant::now();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..65_534 {
            assert!(
                seen.insert(require_fragmentation(budget.admit(UE.octets(), start, true)).unwrap())
            );
        }
        assert!(budget.set_limit(
            GtpuInnerFragmentRateLimit::new(1, Duration::from_millis(4)).unwrap(),
            start
        ));
        for step in 1..=1_000 {
            match budget.admit(UE.octets(), start + Duration::from_millis(step * 4), true) {
                InnerFragmentAdmission::Admitted(Some(id)) => {
                    assert!(
                        seen.insert(id),
                        "replacement repeated an Identification within 255 s"
                    );
                }
                InnerFragmentAdmission::RateLimited => {}
                other => panic!("unexpected lifetime admission: {other:?}"),
            }
        }
        assert_eq!(seen.len(), 65_535);
        assert_eq!(
            budget.admit(UE.octets(), start + Duration::from_secs(254), true),
            InnerFragmentAdmission::RateLimited
        );
        require_fragmentation(budget.admit(UE.octets(), start + Duration::from_secs(256), true));
    }

    /// RFC 6864 section 4.3: a destination's 65,535 non-zero Identifications
    /// must not wrap within the 255-second maximum datagram lifetime, so an
    /// accepted limit may admit at most 65,535 packets in any such window.
    #[test]
    fn inner_fragment_rate_limit_never_admits_65_536_in_one_lifetime() {
        use std::time::Duration;
        for (burst, nanos) in [
            (1, 3_891_000),
            (1, 3_892_000),
            (16, 3_892_000),
            (1_785, 4_000_000),
            (1_786, 4_000_000),
        ] {
            let Some(limit) = GtpuInnerFragmentRateLimit::new(burst, Duration::from_nanos(nanos))
            else {
                continue;
            };
            let admitted = worst_case_lifetime_admissions(limit);
            assert!(
                admitted <= u32::from(u16::MAX),
                "burst {burst}, interval {nanos} ns admits {admitted} in 255 s"
            );
        }
        // burst + ceil(255 s / interval): 16 + 65,520 > 65,535.
        assert_eq!(
            GtpuInnerFragmentRateLimit::new(16, Duration::from_nanos(3_892_000)),
            None
        );
        // The bound is exact, not merely safe: 1,785 + 63,750 = 65,535 is
        // accepted, and its worst case uses every Identification once.
        let exact = GtpuInnerFragmentRateLimit::new(1_785, Duration::from_millis(4));
        assert!(exact.is_some(), "the largest safe burst must be accepted");
        assert_eq!(exact.map(worst_case_lifetime_admissions), Some(65_535));
        // The default is accepted, and its bound is tight: 64 + 63,750.
        let default = GtpuInnerFragmentRateLimit::default();
        assert_eq!(
            GtpuInnerFragmentRateLimit::new(64, Duration::from_millis(4)),
            Some(default)
        );
        assert_eq!(worst_case_lifetime_admissions(default), 63_814);
    }

    /// Pressure from new destinations never evicts a destination used within
    /// the last 255 seconds: the table fails closed and another destination's
    /// budget is not reset.
    #[test]
    fn session_buckets_refuse_new_keys_inside_the_eviction_grace() {
        use std::time::{Duration, Instant};
        let limit = GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap();
        let mut budget = InnerFragmentBudget::new(limit);
        let start = Instant::now();
        let at = |step: u32| start + Duration::from_micros(u64::from(step));
        // Fill the table; every bucket is then empty.
        for key in 0..4_096_u32 {
            require_fragmentation(budget.admit(key.to_be_bytes(), at(key), true));
        }
        // Key 0's bucket is empty but it stays tracked and rate-limited.
        assert_eq!(
            budget.admit(0_u32.to_be_bytes(), at(4_096), true),
            InnerFragmentAdmission::RateLimited
        );
        // A new destination inside the grace is refused, and the refusal does
        // not evict or reset a tracked destination.
        assert_eq!(
            budget.admit(4_096_u32.to_be_bytes(), at(4_097), true),
            InnerFragmentAdmission::CapacityExhausted
        );
        assert_eq!(
            budget.admit(0_u32.to_be_bytes(), at(4_098), true),
            InnerFragmentAdmission::RateLimited,
            "capacity pressure must not reset key 0's exhausted bucket"
        );
        assert!(format!("{budget:?}").contains("tracked: 4096"));
    }

    /// The oldest key must pass both the idle grace and its full refill.
    #[test]
    fn session_buckets_evict_the_least_recently_used_key_after_the_grace() {
        use std::time::{Duration, Instant};
        let limit = GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap();
        let mut budget = InnerFragmentBudget::new(limit);
        let start = Instant::now();
        let at = |step: u32| start + Duration::from_micros(u64::from(step));
        for key in 0..4_096_u32 {
            require_fragmentation(budget.admit(key.to_be_bytes(), at(key), true));
        }
        let after_grace = start + Duration::from_secs(256);
        assert_eq!(
            budget.admit(4_096_u32.to_be_bytes(), after_grace, true),
            InnerFragmentAdmission::CapacityExhausted
        );
        let after_grace = start + Duration::from_secs(3_601);
        // Key 0 is now idle and fully refilled, so only that LRU tail is replaced.
        require_fragmentation(budget.admit(4_096_u32.to_be_bytes(), after_grace, true));
        assert!(!budget.buckets.index.contains_key(&0_u32.to_be_bytes()));
        assert!(budget.buckets.index.contains_key(&1_u32.to_be_bytes()));
        require_fragmentation(budget.admit(1_u32.to_be_bytes(), after_grace, true));
        // Key 1 stays tracked and rate-limited after consuming its refill.
        assert_eq!(
            budget.admit(1_u32.to_be_bytes(), after_grace, true),
            InnerFragmentAdmission::RateLimited
        );
        // Re-creating key 0 evicts the next LRU tail (key 2) and starts a
        // fresh full bucket.
        require_fragmentation(budget.admit(0_u32.to_be_bytes(), after_grace, true));
        assert!(format!("{budget:?}").contains("tracked: 4096"));
    }

    /// Admission work stays bounded at capacity, for both the fail-closed and
    /// the eviction paths; no full-table scan is performed.
    #[test]
    fn session_buckets_admission_work_is_bounded() {
        use std::time::{Duration, Instant};
        let limit = GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap();
        let mut budget = InnerFragmentBudget::new(limit);
        let start = Instant::now();
        let at = |step: u32| start + Duration::from_micros(u64::from(step));
        for key in 0..4_096_u32 {
            require_fragmentation(budget.admit(key.to_be_bytes(), at(key), true));
        }
        let before = budget.buckets.work();
        for key in 0..1_000_u32 {
            assert_eq!(
                budget.admit((0x0200_0000 + key).to_be_bytes(), at(4_096), true),
                InnerFragmentAdmission::CapacityExhausted
            );
        }
        let refusal_steps = budget.buckets.work() - before;
        assert!(
            refusal_steps <= 2_000,
            "a refused new key must take O(1) work, took {refusal_steps}"
        );
        // The eviction path (idle past the grace and full refill) is bounded too.
        let after_grace = start + Duration::from_secs(3_601);
        let before = budget.buckets.work();
        for key in 0..200_u32 {
            let now = after_grace + Duration::from_micros(u64::from(key));
            require_fragmentation(budget.admit((0x0300_0000 + key).to_be_bytes(), now, true));
        }
        let eviction_steps = budget.buckets.work() - before;
        assert!(
            eviction_steps <= 200 * 16,
            "an eviction admission must take bounded work, took {eviction_steps}"
        );
    }

    /// A destination saturating its own budget cannot starve or reset another
    /// destination's budget: the shared table protects every key in use.
    #[test]
    fn one_saturating_destination_does_not_reset_another_fragment_budget() {
        use std::time::{Duration, Instant};
        let limit = GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap();
        let mut budget = InnerFragmentBudget::new(limit);
        let start = Instant::now();
        let (a, b) = ([10, 45, 0, 2], [10, 45, 0, 3]);
        require_fragmentation(budget.admit(a, start, true));
        assert_eq!(
            budget.admit(a, start, true),
            InnerFragmentAdmission::RateLimited
        );
        require_fragmentation(budget.admit(b, start, true));
        // Fill the rest of the table with other destinations inside the grace.
        for index in 0..4_094_u32 {
            let key = (0x0200_0000 + index).to_be_bytes();
            require_fragmentation(budget.admit(
                key,
                start + Duration::from_micros(u64::from(index) + 1),
                true,
            ));
        }
        // A new destination is refused; A and B keep their exact state.
        assert_eq!(
            budget.admit(
                0x0300_0000_u32.to_be_bytes(),
                start + Duration::from_millis(2),
                true
            ),
            InnerFragmentAdmission::CapacityExhausted
        );
        assert_eq!(
            budget.admit(a, start + Duration::from_millis(3), true),
            InnerFragmentAdmission::RateLimited,
            "the saturating destination stays rate-limited, not reset"
        );
        assert_eq!(
            budget.admit(b, start + Duration::from_millis(4), true),
            InnerFragmentAdmission::RateLimited,
            "another destination's exhausted bucket is not reset by pressure"
        );
    }

    /// The same isolation for the in-tunnel Packet Too Big error budgets.
    #[test]
    fn one_saturating_session_does_not_reset_another_packet_too_big_budget() {
        use std::time::{Duration, Instant};
        let limit = GtpuPacketTooBigRateLimit::new(1, Duration::from_secs(3_600)).unwrap();
        let mut limiter = PacketTooBigLimiter::new(limit);
        let start = Instant::now();
        let (a, b) = ([0, 0, 0, 1], [0, 0, 0, 2]);
        assert_eq!(limiter.admit(a, start), PacketTooBigAdmission::Admitted);
        assert_eq!(limiter.admit(a, start), PacketTooBigAdmission::RateLimited);
        assert_eq!(limiter.admit(b, start), PacketTooBigAdmission::Admitted);
        for index in 0..4_094_u32 {
            let key = (0x0200_0000 + index).to_be_bytes();
            let now = start + Duration::from_micros(u64::from(index) + 1);
            assert_eq!(limiter.admit(key, now), PacketTooBigAdmission::Admitted);
        }
        assert_eq!(
            limiter.admit(
                0x0300_0000_u32.to_be_bytes(),
                start + Duration::from_millis(2)
            ),
            PacketTooBigAdmission::CapacityExhausted
        );
        assert_eq!(
            limiter.admit(a, start + Duration::from_millis(3)),
            PacketTooBigAdmission::RateLimited,
            "the saturating session stays rate-limited, not reset"
        );
        assert_eq!(
            limiter.admit(b, start + Duration::from_millis(4)),
            PacketTooBigAdmission::RateLimited,
            "another session's exhausted bucket is not reset by pressure"
        );
    }

    /// Fail-closed capacity refusals have their own typed drop reason and
    /// counter, and the new signal is distinct from a rate-limit refusal.
    #[test]
    fn capacity_exhaustion_is_counted_by_its_typed_reason() {
        let mut counters = GtpuDownlinkCounters::default();
        counters.record_drop(GtpuDownlinkDrop::InnerFragmentCapacityExhausted);
        assert_eq!(
            counters,
            GtpuDownlinkCounters {
                inner_fragment_capacity_exhausted: 1,
                ..GtpuDownlinkCounters::default()
            }
        );
        assert_eq!(counters.inner_fragment_rate_limited, 0);
        assert_ne!(
            GtpuPacketTooBigSignal::CapacityExhausted,
            GtpuPacketTooBigSignal::RateLimited
        );
        assert_ne!(
            GtpuPacketTooBigSignal::CapacityExhausted,
            GtpuPacketTooBigSignal::Unsendable
        );
    }

    /// Repeated valid replacements preserve budgets without blocking live
    /// configuration changes or requiring a new registration.
    #[test]
    fn limit_replacement_preserves_the_lifetime_bound() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let destination = UE.octets();
        let default = GtpuInnerFragmentRateLimit::default();
        // Before any admission, any limit is accepted.
        let mut budget = InnerFragmentBudget::new(default);
        assert!(budget.set_limit(
            GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap(),
            start
        ));
        // Equal replacement is a no-op success.
        assert!(budget.set_limit(
            GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap(),
            start
        ));
        // A valid increase succeeds but cannot restore the depleted bucket.
        require_fragmentation(budget.admit(destination, start, true));
        let largest_limit = GtpuInnerFragmentRateLimit::new(65_534, Duration::from_secs(255))
            .expect("bound 65,535 is accepted");
        assert!(budget.set_limit(largest_limit, start + Duration::from_millis(1)));
        assert_eq!(budget.current_limit(), largest_limit);
        assert_eq!(
            budget.admit(destination, start + Duration::from_millis(1), true),
            InnerFragmentAdmission::RateLimited
        );
        // Tightening and restoring the default preserve the same live state.
        assert!(budget.set_limit(
            GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(7_200)).unwrap(),
            start + Duration::from_millis(2)
        ));
        // After a quiet 255 seconds the window is empty and any limit is safe.
        assert!(budget.set_limit(
            default,
            start + Duration::from_millis(2) + Duration::from_secs(255)
        ));

        // Repeated replacements never block valid configuration or restore a
        // token; the first tightening retains just one token from the default.
        let mut budget = InnerFragmentBudget::new(default);
        require_fragmentation(budget.admit(destination, start, true));
        let first = GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap();
        let second = GtpuInnerFragmentRateLimit::new(2, Duration::from_secs(3_600)).unwrap();
        let mut accepted = 0;
        let mut refused = false;
        for round in 0..4_000_u32 {
            let limit = if round % 2 == 0 { first } else { second };
            if !budget.set_limit(limit, start + Duration::from_millis(1)) {
                refused = true;
                break;
            }
            accepted += 1;
            if round == 0 {
                require_fragmentation(budget.admit(
                    destination,
                    start + Duration::from_millis(1),
                    true,
                ));
            } else {
                assert_eq!(
                    budget.admit(destination, start + Duration::from_millis(1), true),
                    InnerFragmentAdmission::RateLimited
                );
            }
        }
        assert!(!refused, "valid live replacements must remain available");
        assert_eq!(accepted, 4_000, "every replacement must be applied");
        assert!(budget.set_limit(default, start + Duration::from_secs(256)));
    }

    /// A destination re-created after the grace restarts from a fresh keyed
    /// seed; the grace makes that safe because no 255-second window can then
    /// hold both lives' Identifications.
    #[test]
    fn a_retracked_destination_after_the_grace_restarts_from_a_fresh_seed() {
        use std::time::{Duration, Instant};
        let limit = GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap();
        let mut budget = InnerFragmentBudget::new(limit);
        let start = Instant::now();
        // Seed a full table of destinations, all at the same instant.
        for index in 0..4_096_u32 {
            require_fragmentation(budget.admit((0x0100_0000 + index).to_be_bytes(), start, true));
        }
        let mut starts = std::collections::HashSet::new();
        for round in 0..3_u32 {
            let now = start + Duration::from_secs(7_202 * u64::from(round + 1));
            // The marker replaces the current least recently used entry: the
            // oldest key in round 0, the previous round's UE afterwards. Its
            // admission time is 3,601 s before this round, so it stays evictable
            // when it becomes the tail at the end of the round.
            require_fragmentation(budget.admit(
                (0x0400_0000 + round).to_be_bytes(),
                now - Duration::from_secs(3_601),
                true,
            ));
            // Replace every other tracked entry (including a previous round's
            // UE) with a fresh destination admitted this round.
            for index in 0..4_095_u32 {
                let key = (0x0500_0000 + round * 0x2000 + index).to_be_bytes();
                require_fragmentation(budget.admit(
                    key,
                    now + Duration::from_micros(u64::from(index) + 1),
                    true,
                ));
            }
            // Admit the UE last: the table is full and its least recently used
            // entry is the evictable marker, so the UE starts a new sequence.
            starts.insert(require_fragmentation(budget.admit(UE.octets(), now, true)).unwrap());
        }
        // Equal starts in all three rounds have probability 65,535^-2.
        assert!(starts.len() > 1, "a re-tracked destination reused its seed");
    }

    #[test]
    fn rate_budget_retention_lifetime_bins_keep_the_end_of_each_second() {
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let mut lifetime = FragmentLifetimeBudget::new(start);
        let end_of_second = start + Duration::from_millis(999);
        for _ in 0..u16::MAX {
            assert!(lifetime.admit(end_of_second));
        }
        assert!(!lifetime.admit(start + Duration::from_secs(255)));
        assert!(!lifetime.admit(end_of_second + Duration::from_secs(255)));
        assert!(lifetime.admit(start + Duration::from_secs(256)));
        assert_eq!(lifetime.total, 1);
        assert!(lifetime.admit(start + Duration::from_secs(1_000)));
        assert_eq!(lifetime.total, 1);
    }

    /// A new attachment registration builds a new budget with a full bucket
    /// and a fresh random sequence. This reset is the documented residual for
    /// #1018: the host-side budget keeps no durable state across registrations.
    #[test]
    fn new_registration_resets_budgets_as_the_documented_residual() {
        use std::time::{Duration, Instant};
        let limit = GtpuInnerFragmentRateLimit::new(1, Duration::from_secs(3_600)).unwrap();
        let start = Instant::now();
        let mut first = InnerFragmentBudget::new(limit);
        require_fragmentation(first.admit(UE.octets(), start, true));
        assert_eq!(
            first.admit(UE.octets(), start, true),
            InnerFragmentAdmission::RateLimited
        );
        // A re-created attachment registration starts a fresh budget.
        let mut second = InnerFragmentBudget::new(limit);
        require_fragmentation(second.admit(UE.octets(), start + Duration::from_millis(1), true));
    }
}
