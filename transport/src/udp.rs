//! Data-channel UDP socket.
//!
//! Wraps a non-blocking socket driven by [`quinn_udp`], which provides segmentation offload
//! (GSO on Linux, USO on Windows) for sending many equally sized datagrams in one system call,
//! and batched/coalesced receives where the platform supports them. Sends are synchronous so
//! they can be issued from dedicated sender threads; receives are asynchronous and must be
//! awaited on the runtime that created the socket.

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;

use crate::util::format_bytes;

/// Maximum number of bytes handed to the kernel in one segmented send.
pub const MAX_SEND_BATCH_BYTES: usize = 64_000;
/// Default socket send/receive buffer size requested from the OS.
pub const DEFAULT_SOCKET_BUFFER: usize = 8 << 20;
/// Largest socket buffer requested. Sizes are C `int`s (a 3 GiB request wrapped to a negative
/// value that Windows accepted and reported back as garbage), and Linux doubles requests
/// internally.
pub const MAX_SOCKET_BUFFER: usize = 1 << 30;

pub struct DataSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    gso_segments: AtomicUsize,
    local_addr: SocketAddr,
    recv_buffer: usize,
}

/// Usable bytes of a socket buffer as reported by the OS: Linux doubles requests to account
/// for bookkeeping and reports the doubled value; other systems report the usable size.
fn usable_buffer(reported: usize) -> usize {
    if cfg!(any(target_os = "linux", target_os = "android")) {
        reported / 2
    } else {
        reported
    }
}

/// Warns when the OS granted less socket buffer than requested. Linux caps requests at
/// `net.core.rmem_max` / `wmem_max` (often 208 KiB) without failing the request.
fn warn_if_limited(kind: &str, granted: usize, requested: usize, sysctl: &str) {
    if granted >= requested {
        return;
    }
    if cfg!(any(target_os = "linux", target_os = "android")) {
        tracing::warn!(
            "UDP {kind} buffer limited to {} instead of the requested {}; at Gbit/s rates \
             packets are dropped whenever a thread is briefly busy. Raise the limit: \
             sudo sysctl -w net.core.{sysctl}={requested}",
            format_bytes(granted as u64),
            format_bytes(requested as u64),
        );
    } else {
        tracing::warn!(
            "UDP {kind} buffer limited to {} instead of the requested {}",
            format_bytes(granted as u64),
            format_bytes(requested as u64),
        );
    }
}

impl DataSocket {
    /// Binds a socket with send and receive buffers of `buffer_bytes` (as far as the OS
    /// allows; see [`recv_buffer_size`](Self::recv_buffer_size)). Must be called within the
    /// context of the tokio runtime that will drive [`recv`](Self::recv).
    pub fn bind(addr: SocketAddr, buffer_bytes: usize, enable_gso: bool) -> io::Result<DataSocket> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            let _ = socket.set_only_v6(false);
        }
        let buffer_bytes = buffer_bytes.min(MAX_SOCKET_BUFFER);
        let _ = socket.set_recv_buffer_size(buffer_bytes);
        let _ = socket.set_send_buffer_size(buffer_bytes);
        // A size that is not a valid C `int` was misreported; fall back to the request.
        let granted = |reported: io::Result<usize>| {
            reported
                .ok()
                .filter(|&size| size <= i32::MAX as usize)
                .map_or(buffer_bytes, usable_buffer)
        };
        let recv_buffer = granted(socket.recv_buffer_size());
        let send_buffer = granted(socket.send_buffer_size());
        tracing::debug!(
            requested = buffer_bytes,
            receive = recv_buffer,
            send = send_buffer,
            "data socket buffers"
        );
        warn_if_limited("receive", recv_buffer, buffer_bytes, "rmem_max");
        warn_if_limited("send", send_buffer, buffer_bytes, "wmem_max");
        socket.bind(&addr.into())?;
        let socket: std::net::UdpSocket = socket.into();
        let state = UdpSocketState::new((&socket).into())?;
        let io = tokio::net::UdpSocket::from_std(socket)?;
        let local_addr = io.local_addr()?;
        let gso_segments = if enable_gso {
            state.max_gso_segments().max(1)
        } else {
            1
        };
        Ok(DataSocket {
            io,
            state,
            gso_segments: AtomicUsize::new(gso_segments),
            local_addr,
            recv_buffer,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Usable receive buffer the OS granted, in bytes (may be less than requested).
    pub fn recv_buffer_size(&self) -> usize {
        self.recv_buffer
    }

    /// Maximum number of datagrams per [`send`](Self::send) call.
    pub fn max_segments(&self) -> usize {
        self.gso_segments.load(Ordering::Relaxed)
    }

    /// Number of datagrams the OS may coalesce into one receive buffer.
    pub fn gro_segments(&self) -> usize {
        self.state.gro_segments().max(1)
    }

    /// Sends `contents`, consisting of consecutive datagrams of `segment_size` bytes (the last
    /// one may be shorter), blocking the calling thread while the socket buffer is full.
    pub fn send(
        &self,
        destination: SocketAddr,
        contents: &[u8],
        segment_size: usize,
    ) -> io::Result<()> {
        if contents.len() > segment_size && self.max_segments() <= 1 {
            for datagram in contents.chunks(segment_size) {
                self.send(destination, datagram, segment_size)?;
            }
            return Ok(());
        }
        let transmit = Transmit {
            destination,
            ecn: None,
            contents,
            segment_size: (contents.len() > segment_size).then_some(segment_size),
            src_ip: None,
        };
        let mut backoff = Duration::from_micros(20);
        loop {
            match self.state.try_send((&self.io).into(), &transmit) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_millis(1));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if transmit.segment_size.is_some() => {
                    tracing::warn!(
                        "segmented UDP send failed ({e}); disabling segmentation offload"
                    );
                    self.gso_segments.store(1, Ordering::Relaxed);
                    return self.send(destination, contents, segment_size);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// How long the datagram read last waited in the receive buffer, from the kernel's receive
    /// timestamp (Linux; `None` elsewhere). The first call turns timestamps on, so datagrams
    /// that were already queued report no wait.
    pub fn last_receive_delay(&self) -> Option<Duration> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            use std::time::{SystemTime, UNIX_EPOCH};
            // Receive time (CLOCK_REALTIME) of the last datagram read; it also enables
            // timestamping, which records it for every datagram from then on.
            const SIOCGSTAMPNS: u64 = 0x8907;
            let mut stamp = std::mem::MaybeUninit::<libc::timespec>::zeroed();
            // SAFETY: the ioctl writes one `timespec` through the pointer, which is valid for
            // that; the value is only read when the call succeeded.
            let stamp = unsafe {
                let result =
                    libc::ioctl(self.io.as_raw_fd(), SIOCGSTAMPNS as _, stamp.as_mut_ptr());
                if result != 0 {
                    return None;
                }
                stamp.assume_init()
            };
            let received = UNIX_EPOCH.checked_add(Duration::new(
                u64::try_from(stamp.tv_sec).ok()?,
                u32::try_from(stamp.tv_nsec).ok()?,
            ))?;
            // Anything longer is a stamp in another clock base (some virtual devices pass the
            // sender's departure time through), not a wait.
            SystemTime::now()
                .duration_since(received)
                .map_or(Some(Duration::ZERO), Some)
                .filter(|&delay| delay < Duration::from_secs(1))
        }
        #[cfg(not(target_os = "linux"))]
        None
    }

    /// Receives one batch of datagrams. Each `meta[i]` describes `bufs[i]`, which may contain
    /// several datagrams of `meta[i].stride` bytes.
    pub async fn recv(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        loop {
            self.io.readable().await?;
            match self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), bufs, meta)
            }) {
                Ok(count) => return Ok(count),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

/// Reusable receive buffers sized for the platform's batching and coalescing limits.
pub struct RecvBuffers {
    storage: Vec<Vec<u8>>,
    pub meta: Vec<RecvMeta>,
}

impl RecvBuffers {
    pub fn new(socket: &DataSocket, max_datagram: usize) -> RecvBuffers {
        let count = quinn_udp::BATCH_SIZE.max(1);
        let size = (max_datagram * socket.gro_segments()).clamp(max_datagram, 1 << 20);
        RecvBuffers {
            storage: (0..count).map(|_| vec![0u8; size]).collect(),
            meta: vec![RecvMeta::default(); count],
        }
    }

    /// Receives a batch and calls `handle(source, datagram)` for each datagram.
    pub async fn recv_with<F>(&mut self, socket: &DataSocket, mut handle: F) -> io::Result<()>
    where
        F: FnMut(SocketAddr, &mut [u8]),
    {
        let count = {
            let mut slices: Vec<IoSliceMut<'_>> = self
                .storage
                .iter_mut()
                .map(|b| IoSliceMut::new(b))
                .collect();
            socket.recv(&mut slices, &mut self.meta).await?
        };
        for (meta, buf) in self.meta.iter().zip(self.storage.iter_mut()).take(count) {
            let stride = meta.stride.max(1);
            for datagram in buf[..meta.len].chunks_mut(stride) {
                handle(meta.addr, datagram);
            }
        }
        Ok(())
    }
}

/// Whether a receive error should simply be ignored (e.g. ICMP port unreachable reported as
/// `ConnectionReset` on Windows).
pub fn is_transient_recv_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}
