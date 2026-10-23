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

/// Maximum number of bytes handed to the kernel in one segmented send.
pub const MAX_SEND_BATCH_BYTES: usize = 64_000;
/// Default socket send/receive buffer size requested from the OS.
pub const DEFAULT_SOCKET_BUFFER: usize = 8 << 20;

pub struct DataSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    gso_segments: AtomicUsize,
    local_addr: SocketAddr,
}

impl DataSocket {
    /// Binds a socket. Must be called within the context of the tokio runtime that will drive
    /// [`recv`](Self::recv).
    pub fn bind(addr: SocketAddr, buffer_bytes: usize, enable_gso: bool) -> io::Result<DataSocket> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            let _ = socket.set_only_v6(false);
        }
        let _ = socket.set_recv_buffer_size(buffer_bytes);
        let _ = socket.set_send_buffer_size(buffer_bytes);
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
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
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
