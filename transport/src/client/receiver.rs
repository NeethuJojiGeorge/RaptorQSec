//! Client data-channel receive path.
//!
//! A dedicated thread receives datagrams, checks the replay window, authenticates and decrypts
//! them and hands symbols to the [`TransferRx`] of their transfer. Symbols are inserted into
//! per-block RaptorQ decoders; as soon as a block has K symbols its decoder is moved to the
//! rayon pool for decoding, while later symbols of that block are queued. Decoded blocks are
//! verified, written to the sink and hashed in order.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::iter;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use raptorq::{EncodingPacket, ObjectTransmissionInformation, PayloadId, SourceBlockDecoder};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio::sync::mpsc::UnboundedSender;

use crate::client::sink::BlockSink;
use crate::crypto::{Direction, ESI_SPACE, KeyRing, SessionSecrets};
use crate::layout::BlockLayout;
use crate::netem::{DelayLine, Link};
use crate::object::RandomObject;
use crate::replay::ReplayWindow;
use crate::udp::{DataSocket, RecvBuffers, is_transient_recv_error};
use crate::wire::control::{BlockProgress, SessionStats, TransferFeedback};
use crate::wire::packet::{
    CHALLENGE_LEN, DATA_PREFIX_LEN, DataPrefix, Header, PacketType, open_packet,
};

/// Extra early-buffer room beyond the advertised `early_packets`, for a second transfer
/// starting at the same time.
const EARLY_PACKET_MARGIN: usize = 4096;
const EARLY_PACKET_LIFETIME: Duration = Duration::from_secs(5);

/// Transfers remembered as finished, so their late packets are dropped instead of buffered.
const FINISHED_TRANSFERS: usize = 64;

/// Overload protection. A client whose receive buffer overflows loses symbols of most blocks in
/// flight; each such block then needs a full RaptorQ decode instead of none (all source symbols
/// arrived), and the decoding takes CPU from the receive path: on Linux a client that took
/// 5.0–5.3 Gbit/s fell to 3.0–3.9 once its buffer overflowed, whatever the sender did next. So
/// the client chooses what to drop, before the buffer does, and says so (`overload_drops`,
/// `receive_limit_bps` in `SessionStats`): it must not depend on the sender slowing down, nor
/// on its reports arriving.
///
/// Above this backlog (time a datagram waited in the receive buffer) the client starts no new
/// blocks: their symbols are discarded after decryption, and blocks in progress keep all
/// theirs. This is for a sender that does not slow down; the limit (`BEHIND_BACKLOG`) warns
/// one that does earlier. An adaptive sender's probes pass 2 ms routinely and the buffer
/// absorbs them: refusing at 2 ms (with the limit) turned away 1,300–3,300 symbols per warm
/// transfer for nothing, each refused block then needing a decode and top-ups (Windows
/// testbed, design.md). At 5 ms more datagrams go stale against a sender that ignores the
/// client (~19,000 against ~10,000 per 256 MiB at 4 Gbit/s), with the same goodput and
/// fewer extra symbols. Normal delivery stays below it (tested with ±5 ms jitter).
///
/// Against a sender that ignores the client, nearly every block still loses symbols (to the
/// refusal itself when a refused block restarts, or to the stale bound) and needs a full
/// decode; keeping blocks whole would need admission by rate (start about capacity/arrivals
/// of the new blocks and never pause a started one). Pausing the newest block in progress past
/// 5 ms (refusal then at 2 ms) was tried: the stale discards nearly vanished, but whole blocks
/// did not get more common and goodput did not improve.
const REFUSE_BACKLOG: Duration = Duration::from_millis(5);
/// Datagrams that waited longer than this are discarded unprocessed, before decryption: a hard
/// bound on the backlog, below what an 8 MiB buffer holds at 5 Gbit/s (13 ms).
const STALE_BACKLOG: Duration = Duration::from_millis(10);
/// Above this backlog the client is falling behind: the announced limit drops to a share of
/// what it processes, so a sender that follows it backs off before blocks are refused.
const BEHIND_BACKLOG: Duration = Duration::from_millis(2);
/// The announced limit only grows while every datagram waited at most this long (the client
/// has room); between this and `BEHIND_BACKLOG` it holds.
const ROOM_BACKLOG: Duration = Duration::from_millis(1);
/// Symbols kept, beyond the K that started a decoding attempt, for a block whose attempt
/// includes repair symbols (it can fail; the next attempt uses them). A block with all its
/// source symbols decodes without failing and keeps none.
const MAX_PENDING_SYMBOLS: usize = 8;

/// The rate the client announces it can take (`SessionStats::receive_limit_bps`), measured all
/// the time, since its load and CPU speed change: when it falls behind, the limit drops to a
/// share of the most it processed recently; while it has room, the limit rises step by step;
/// once the arrivals stay far below it, there is none.
struct ReceiveLimiter {
    last: Instant,
    last_processed: u64,
    /// Processing rates (bits/s) of the last `LIMIT_WINDOW`, oldest first, behind or not:
    /// each is at most what the client can process.
    samples: VecDeque<(Instant, f64)>,
    /// 0: no limit.
    limit_bps: f64,
    overloaded_at: Option<Instant>,
}

/// Share of the client's capacity the limit allows (room for bursts and for decoding).
const LIMIT_HEADROOM: f64 = 0.9;
/// The capacity is the highest processing rate of this window. A single rate is low when its
/// interval holds a stall (the thread descheduled, a lock held by a coding thread) or only
/// discarded datagrams: a 5 ms stall would have cut the limit to half the capacity, and an
/// interval without any processed datagram to nothing. A client that became slower is
/// followed one window later.
const LIMIT_WINDOW: Duration = Duration::from_millis(100);
/// Bound of `samples` (rates are measured at least `LIMIT_MIN_INTERVAL` apart).
const LIMIT_SAMPLES: usize = 32;
/// Growth of the limit per 10 ms with room.
const LIMIT_GROWTH: f64 = 0.02;
/// The limit is lifted once the client has not fallen behind for this long and receives less
/// than half of it.
const LIMIT_RELEASE: Duration = Duration::from_millis(500);
/// Rates are measured over at least this long.
const LIMIT_MIN_INTERVAL: Duration = Duration::from_millis(5);

impl ReceiveLimiter {
    fn new(now: Instant) -> ReceiveLimiter {
        ReceiveLimiter {
            last: now,
            last_processed: 0,
            samples: VecDeque::with_capacity(LIMIT_SAMPLES),
            limit_bps: 0.0,
            overloaded_at: None,
        }
    }

    /// Updates the limit from the bytes processed so far and the largest backlog seen since
    /// the previous call; returns it in bits/s (0: none).
    fn update(&mut self, now: Instant, processed_bytes: u64, max_backlog: Duration) -> u64 {
        let elapsed = now.saturating_duration_since(self.last);
        if elapsed < LIMIT_MIN_INTERVAL {
            return self.limit_bps as u64;
        }
        let rate = processed_bytes.saturating_sub(self.last_processed) as f64 * 8.0
            / elapsed.as_secs_f64();
        self.last = now;
        self.last_processed = processed_bytes;
        while self
            .samples
            .front()
            .is_some_and(|&(at, _)| now.duration_since(at) > LIMIT_WINDOW)
            || self.samples.len() >= LIMIT_SAMPLES
        {
            self.samples.pop_front();
        }
        self.samples.push_back((now, rate));
        if max_backlog > BEHIND_BACKLOG {
            // Fell behind: what it can take now is at most the most it processed recently.
            let capacity = self
                .samples
                .iter()
                .map(|&(_, rate)| rate)
                .fold(0.0, f64::max);
            if capacity > 0.0 {
                self.limit_bps = LIMIT_HEADROOM * capacity;
            }
            self.overloaded_at = Some(now);
        } else if self.limit_bps > 0.0 && max_backlog <= ROOM_BACKLOG {
            self.limit_bps *= (1.0 + LIMIT_GROWTH).powf(elapsed.as_secs_f64() / 0.01);
            if self
                .overloaded_at
                .is_none_or(|at| now.duration_since(at) >= LIMIT_RELEASE)
                && rate < 0.5 * self.limit_bps
            {
                self.limit_bps = 0.0;
            }
        }
        self.limit_bps as u64
    }
}

struct EarlyPacket {
    received: Instant,
    prefix: DataPrefix,
    symbol: Vec<u8>,
}

/// Packets of transfers not registered yet (their `Accept` is still on the way).
#[derive(Default)]
struct EarlyBuffer {
    packets: VecDeque<EarlyPacket>,
    /// Recently finished transfers: packets still in flight when a transfer ended would
    /// otherwise wait here (up to ~98 MB at the default size) until newer ones pushed them out.
    finished: VecDeque<u32>,
}

impl EarlyBuffer {
    /// Drops packets older than `EARLY_PACKET_LIFETIME`, and the allocation once empty (it
    /// can have grown to tens of thousands of entries).
    fn expire(&mut self, now: Instant) {
        self.packets
            .retain(|packet| now.duration_since(packet.received) <= EARLY_PACKET_LIFETIME);
        if self.packets.is_empty() {
            self.packets = VecDeque::new();
        }
    }
}

/// State shared between the receive thread and the client's control tasks.
pub struct RxShared {
    session_id: u64,
    start: Instant,
    highest_pn: AtomicU64,
    packets: AtomicU64,
    bytes: AtomicU64,
    reorder_distance: AtomicU64,
    /// Decaying maximum of the reordering distance (decays by 2% per `Stats` interval), sent
    /// with every feedback snapshot.
    reorder_recent: AtomicU64,
    /// (`settled_pn`, `settled_packets`), see [`SessionStats`].
    settled: Mutex<(u64, u64)>,
    transfers: Mutex<HashMap<u32, Arc<TransferRx>>>,
    generation: AtomicU64,
    early: Mutex<EarlyBuffer>,
    /// Capacity of `early`: the advertised `early_packets` plus a margin.
    early_capacity: usize,
    bind_acks: UnboundedSender<[u8; CHALLENGE_LEN]>,
    /// Memory budget of the blocks being received, shared by all transfers of the client.
    budget: Arc<ActiveBudget>,
    /// Data packets discarded unprocessed because the client was overloaded (stale, or
    /// symbols of new blocks it did not start).
    overload_drops: AtomicU64,
    /// Bytes of the packets processed (not discarded for overload), for the limiter.
    processed_bytes: AtomicU64,
    /// Largest backlog (µs) a datagram waited since the previous `Stats` message.
    max_backlog_us: AtomicU64,
    limiter: Mutex<ReceiveLimiter>,
}

impl RxShared {
    pub fn new(
        session_id: u64,
        bind_acks: UnboundedSender<[u8; CHALLENGE_LEN]>,
        early_packets: u32,
        max_active_bytes: u64,
    ) -> RxShared {
        RxShared {
            early_capacity: early_packets as usize + EARLY_PACKET_MARGIN,
            session_id,
            start: Instant::now(),
            highest_pn: AtomicU64::new(0),
            packets: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            reorder_distance: AtomicU64::new(0),
            reorder_recent: AtomicU64::new(0),
            settled: Mutex::new((0, 0)),
            transfers: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
            early: Mutex::new(EarlyBuffer::default()),
            bind_acks,
            budget: Arc::new(ActiveBudget::new(max_active_bytes)),
            overload_drops: AtomicU64::new(0),
            processed_bytes: AtomicU64::new(0),
            max_backlog_us: AtomicU64::new(0),
            limiter: Mutex::new(ReceiveLimiter::new(Instant::now())),
        }
    }

    /// Data packets discarded unprocessed because the client was overloaded, so far.
    pub fn overload_drops(&self) -> u64 {
        self.overload_drops.load(Ordering::Relaxed)
    }

    /// The memory budget for `TransferRx::new`.
    pub fn budget(&self) -> Arc<ActiveBudget> {
        self.budget.clone()
    }

    /// Highest authenticated packet number whose symbol has been delivered.
    pub fn highest_pn(&self) -> u64 {
        self.highest_pn.load(Ordering::Acquire)
    }

    /// Recent reordering distance in packets, for feedback snapshots.
    pub fn reorder_recent(&self) -> u64 {
        self.reorder_recent.load(Ordering::Relaxed)
    }

    /// Statistics for the next `Stats` message. Resets the reordering maximum, so call it once
    /// per message.
    pub fn take_stats(&self) -> SessionStats {
        let recent = self.reorder_recent.load(Ordering::Relaxed);
        // A concurrent `fetch_max` may be overwritten; the next late packet restores it.
        self.reorder_recent
            .store(recent - recent / 50, Ordering::Relaxed);
        let (settled_pn, settled_packets) = *self.settled.lock().unwrap();
        let max_backlog = Duration::from_micros(self.max_backlog_us.swap(0, Ordering::Relaxed));
        let receive_limit_bps = self.limiter.lock().unwrap().update(
            Instant::now(),
            self.processed_bytes.load(Ordering::Relaxed),
            max_backlog,
        );
        SessionStats {
            settled_pn,
            settled_packets,
            highest_pn: self.highest_pn(),
            packets: self.packets.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            timestamp_us: self.start.elapsed().as_micros() as u64,
            reorder_distance: self.reorder_distance.swap(0, Ordering::Relaxed),
            receive_limit_bps,
            overload_drops: self.overload_drops(),
        }
    }

    /// Starts routing symbols of `transfer` to it, including symbols that arrived before the
    /// transfer was registered.
    pub fn register(&self, transfer: Arc<TransferRx>) {
        let early_packets = {
            let mut early = self.early.lock().unwrap();
            self.transfers
                .lock()
                .unwrap()
                .insert(transfer.transfer_id, transfer.clone());
            self.generation.fetch_add(1, Ordering::Release);
            let (matching, rest): (VecDeque<_>, VecDeque<_>) = early
                .packets
                .drain(..)
                .partition(|packet| packet.prefix.transfer_id == transfer.transfer_id);
            early.packets = rest;
            early.expire(Instant::now());
            matching
        };
        if let Some(oldest) = early_packets.front() {
            tracing::debug!(
                transfer_id = transfer.transfer_id,
                packets = early_packets.len(),
                oldest_age_ms = oldest.received.elapsed().as_secs_f64() * 1e3,
                "delivering packets that arrived before the transfer was registered"
            );
        }
        for packet in early_packets {
            transfer.on_symbol(
                packet.prefix.block_id,
                packet.prefix.esi,
                &packet.symbol,
                Load::Normal,
            );
        }
    }

    pub fn unregister(&self, transfer_id: u32) {
        let mut early = self.early.lock().unwrap();
        self.transfers.lock().unwrap().remove(&transfer_id);
        self.generation.fetch_add(1, Ordering::Release);
        if early.finished.len() >= FINISHED_TRANSFERS {
            early.finished.pop_front();
        }
        early.finished.push_back(transfer_id);
        early
            .packets
            .retain(|packet| packet.prefix.transfer_id != transfer_id);
        early.expire(Instant::now());
    }

    fn push_early(&self, prefix: DataPrefix, symbol: &[u8]) {
        let mut early = self.early.lock().unwrap();
        // The transfer may have been registered since the caller's lookup.
        let registered = self
            .transfers
            .lock()
            .unwrap()
            .get(&prefix.transfer_id)
            .cloned();
        if let Some(transfer) = registered {
            drop(early);
            transfer.on_symbol(prefix.block_id, prefix.esi, symbol, Load::Normal);
            return;
        }
        // A late packet of a finished transfer: nobody will claim it.
        if early.finished.contains(&prefix.transfer_id) {
            return;
        }
        let now = Instant::now();
        while early
            .packets
            .front()
            .is_some_and(|packet| now.duration_since(packet.received) > EARLY_PACKET_LIFETIME)
            || early.packets.len() >= self.early_capacity
        {
            if let Some(dropped) = early.packets.pop_front()
                && now.duration_since(dropped.received) <= EARLY_PACKET_LIFETIME
            {
                tracing::debug!(
                    transfer_id = dropped.prefix.transfer_id,
                    "early packet buffer full, dropping"
                );
            }
        }
        early.packets.push_back(EarlyPacket {
            received: now,
            prefix,
            symbol: symbol.to_vec(),
        });
    }
}

/// Per-thread receive state.
struct RxLoop {
    shared: Arc<RxShared>,
    keys: KeyRing,
    replay: ReplayWindow,
    cache: HashMap<u32, Arc<TransferRx>>,
    cache_generation: u64,
    settled_pn: u64,
    since_settle: u32,
    last_settle: Instant,
    /// How long the datagram being handled waited in the receive buffer (set by the caller).
    backlog: Duration,
    /// Extra work per stored symbol (`Impairment::client_cost`, testing aid).
    client_cost: Duration,
}

impl RxLoop {
    fn handle(&mut self, datagram: &mut [u8]) {
        let shared = &self.shared;
        let Some(header) = Header::decode(datagram) else {
            return;
        };
        if header.session_id != shared.session_id || !self.replay.check(header.packet_number) {
            return;
        }
        let datagram_len = datagram.len() as u64;
        if self.backlog > ROOM_BACKLOG / 2 {
            shared
                .max_backlog_us
                .fetch_max(self.backlog.as_micros() as u64, Ordering::Relaxed);
        }
        if self.backlog > STALE_BACKLOG && header.packet_type == PacketType::Data {
            // Discarded unprocessed (and unauthenticated, so the replay window and
            // `highest_pn` stay untouched). It arrived: counted as received, so the sender's
            // loss measurement sees the path alone, and as an overload drop.
            shared.overload_drops.fetch_add(1, Ordering::Relaxed);
            shared.packets.fetch_add(1, Ordering::Relaxed);
            shared.bytes.fetch_add(datagram_len, Ordering::Relaxed);
            return;
        }
        let load = Load::of(self.backlog);
        let Some(plaintext) = open_packet(&mut self.keys, &header, datagram) else {
            return;
        };
        if let Some(highest) = self.replay.highest()
            && header.packet_number < highest
        {
            let distance = highest - header.packet_number;
            if distance > LARGE_REORDER_LOG {
                tracing::debug!(
                    pn = header.packet_number,
                    highest,
                    distance,
                    packet_type = ?header.packet_type,
                    "large reordering"
                );
            }
            shared
                .reorder_distance
                .fetch_max(distance, Ordering::Relaxed);
            shared.reorder_recent.fetch_max(distance, Ordering::Relaxed);
        }
        self.replay.accept(header.packet_number);

        let mut fate = SymbolFate::Unused;
        match header.packet_type {
            PacketType::Data => {
                if let Some(prefix) = DataPrefix::decode(plaintext) {
                    let symbol = &plaintext[DATA_PREFIX_LEN..];
                    let generation = shared.generation.load(Ordering::Acquire);
                    if generation != self.cache_generation {
                        self.cache = shared.transfers.lock().unwrap().clone();
                        self.cache_generation = generation;
                    }
                    match self.cache.get(&prefix.transfer_id) {
                        Some(transfer) => {
                            fate = transfer.on_symbol(prefix.block_id, prefix.esi, symbol, load);
                        }
                        None => shared.push_early(prefix, symbol),
                    }
                }
            }
            PacketType::BindAck => {
                if plaintext.len() >= CHALLENGE_LEN {
                    let mut challenge = [0u8; CHALLENGE_LEN];
                    challenge.copy_from_slice(&plaintext[..CHALLENGE_LEN]);
                    let _ = shared.bind_acks.send(challenge);
                }
            }
            PacketType::Bind => {}
        }
        match fate {
            SymbolFate::Refused => {
                shared.overload_drops.fetch_add(1, Ordering::Relaxed);
            }
            SymbolFate::Stored | SymbolFate::Unused => {
                if fate == SymbolFate::Stored && !self.client_cost.is_zero() {
                    let until = Instant::now() + self.client_cost;
                    while Instant::now() < until {
                        std::hint::spin_loop();
                    }
                }
                shared
                    .processed_bytes
                    .fetch_add(datagram_len, Ordering::Relaxed);
            }
        }
        // Statistics are updated after delivery, so a feedback snapshot taken after reading
        // `highest_pn` reflects every packet up to it.
        shared.packets.fetch_add(1, Ordering::Relaxed);
        shared.bytes.fetch_add(datagram_len, Ordering::Relaxed);
        shared
            .highest_pn
            .fetch_max(header.packet_number, Ordering::Release);
        self.since_settle += 1;
        // Every SETTLE_EVERY packets, and at least every SETTLE_INTERVAL at low rates (checked
        // every 16 packets): the sender measures loss per probe phase from these counters.
        if self.since_settle >= SETTLE_EVERY
            || (self.since_settle.is_multiple_of(16)
                && self.last_settle.elapsed() >= SETTLE_INTERVAL)
        {
            self.since_settle = 0;
            self.last_settle = Instant::now();
            self.update_settled();
        }
    }

    /// Recomputes the settled counters: packets up to `settled_pn` are behind the reordering
    /// depth (with margin), so their arrival is final and loss can be measured exactly.
    fn update_settled(&mut self) {
        let shared = &self.shared;
        let Some(highest) = self.replay.highest() else {
            return;
        };
        let reorder = shared.reorder_recent.load(Ordering::Relaxed);
        let lag = (reorder + reorder / 4 + SETTLE_MIN_LAG).min(ReplayWindow::window() / 2);
        let settled_pn = highest.saturating_sub(lag).max(self.settled_pn);
        if highest - settled_pn >= ReplayWindow::window() {
            return;
        }
        self.settled_pn = settled_pn;
        let above = self.replay.count_from(settled_pn + 1);
        let total = shared.packets.load(Ordering::Relaxed);
        *shared.settled.lock().unwrap() = (settled_pn, total.saturating_sub(above));
    }
}

/// Reordering distances above this are logged at debug level (diagnostics).
const LARGE_REORDER_LOG: u64 = 10_000;

/// Settled counters are recomputed every this many packets...
const SETTLE_EVERY: u32 = 512;
/// ...and at least this often while packets arrive.
const SETTLE_INTERVAL: Duration = Duration::from_millis(5);
/// Minimum lag of `settled_pn` behind `highest_pn`, in packets.
const SETTLE_MIN_LAG: u64 = 64;

/// Starts the receive thread; it stops when `shutdown` is notified. With a `downlink`, every
/// received datagram passes through that emulated link before it is processed, behind an
/// emulated receive buffer of `receive_buffer` bytes (the socket buffer size), and costs the
/// delivery thread `client_cost` of extra work (`Impairment::client_cost`).
#[allow(clippy::too_many_arguments)]
pub fn spawn_rx_thread(
    runtime: tokio::runtime::Runtime,
    socket: Arc<DataSocket>,
    shared: Arc<RxShared>,
    secrets: Arc<SessionSecrets>,
    max_datagram: usize,
    shutdown: Arc<Notify>,
    downlink: Option<Arc<Mutex<Link>>>,
    receive_buffer: usize,
    client_cost: Duration,
) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("rqt-client-rx".into())
        .spawn(move || {
            runtime.block_on(async move {
                let mut buffers = RecvBuffers::new(&socket, max_datagram);
                let mut state = RxLoop {
                    shared,
                    keys: KeyRing::new(secrets, Direction::ServerToClient),
                    replay: ReplayWindow::new(),
                    cache: HashMap::new(),
                    cache_generation: u64::MAX,
                    settled_pn: 0,
                    since_settle: 0,
                    last_settle: Instant::now(),
                    backlog: Duration::ZERO,
                    client_cost,
                };
                match downlink {
                    None => {
                        receive_loop(
                            &socket,
                            &mut buffers,
                            &shutdown,
                            true,
                            |datagram, backlog| {
                                state.backlog = backlog;
                                state.handle(datagram)
                            },
                        )
                        .await
                    }
                    Some(link) => {
                        // The emulator timestamps datagrams when they enter the link, so this
                        // thread only reads the socket and admits datagrams; decryption and
                        // decoding run on a separate delivery thread. Otherwise a slow
                        // delivery path left datagrams waiting in the socket buffer, and the
                        // emulator admitted whole backlogs at once and reordered them across
                        // their entire span with the configured jitter.
                        let Some(line) = spawn_delivery_thread(link, receive_buffer, state) else {
                            tracing::error!("cannot start the emulated delivery thread");
                            return;
                        };
                        receive_loop(&socket, &mut buffers, &shutdown, false, |datagram, _| {
                            line.push(datagram.len(), datagram.to_vec());
                        })
                        .await
                    }
                }
            })
        })
}

/// Runs the emulated downlink's delay line on its own thread, delivering into `state`. The
/// thread ends once the returned handle is dropped and the queued datagrams are delivered.
///
/// The delay line models a receive buffer of `receive_buffer` bytes: when decryption and
/// decoding fall behind, arrivals beyond it are dropped as the kernel would drop them. This
/// thread does the receiving application's work while the reader thread only fills the delay
/// line; on Linux the reader takes many datagrams per system call (GRO) and kept up with any
/// sender, so without the bound an overloaded client turned into an ever-growing queue
/// (hundreds of milliseconds of delayed feedback) instead of loss.
fn spawn_delivery_thread(
    link: Arc<Mutex<Link>>,
    receive_buffer: usize,
    mut state: RxLoop,
) -> Option<DelayLine<Vec<u8>>> {
    let (line_tx, line_rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("rqt-client-deliver".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    tracing::error!("cannot build the delivery runtime: {error}");
                    return;
                }
            };
            runtime.block_on(async move {
                let (line, task) = DelayLine::spawn_with_task(
                    link,
                    Some(receive_buffer),
                    move |mut datagram: Vec<u8>, waited: Duration| {
                        // The delay line knows how long the datagram waited in the emulated
                        // receive buffer, as kernel receive timestamps would tell.
                        state.backlog = waited;
                        state.handle(&mut datagram)
                    },
                );
                if line_tx.send(line).is_ok() {
                    let _ = task.await;
                }
            });
        })
        .ok()?;
    line_rx.recv().ok()
}

/// A receive call that yields its first datagram this soon found data already waiting.
const WAITING_DATA: Duration = Duration::from_micros(50);

/// Reads the socket and calls `handle(datagram, backlog)`. With `measure`, `backlog` is how
/// long the newest datagram of each receive batch waited in the socket buffer (so the batch's
/// others waited at least that long), from the kernel's receive timestamp; zero otherwise.
/// Without timestamps (other than Linux) it is the time since the thread last had to wait for
/// data, an upper bound: a client that keeps up under high load can go milliseconds without
/// finding its socket empty while each datagram waits far less (on Windows, sender-limited
/// at ~2.6 Gbit/s, it refused 82 symbols in 6 transfers of 256 MiB for that while refusing
/// at 2 ms).
async fn receive_loop(
    socket: &DataSocket,
    buffers: &mut RecvBuffers,
    shutdown: &Notify,
    measure: bool,
    mut handle: impl FnMut(&mut [u8], Duration),
) {
    let mut behind_since: Option<Instant> = None;
    loop {
        let started = Instant::now();
        let mut first: Option<(Instant, Duration)> = None;
        let result = tokio::select! {
            result = buffers.recv_with(socket, |_, datagram| {
                let (_, backlog) = *first.get_or_insert_with(|| {
                    let now = Instant::now();
                    let backlog = if measure {
                        socket.last_receive_delay().unwrap_or_else(|| {
                            match behind_since {
                                // A batch that had to wait for its first datagram waited for
                                // nothing (the wait itself is idle time, not backlog).
                                Some(since) if now.duration_since(started) < WAITING_DATA => {
                                    now.duration_since(since)
                                }
                                _ => Duration::ZERO,
                            }
                        })
                    } else {
                        Duration::ZERO
                    };
                    (now, backlog)
                });
                handle(datagram, backlog)
            }) => result,
            _ = shutdown.notified() => break,
        };
        match first {
            Some((first, _)) if first.duration_since(started) < WAITING_DATA => {
                behind_since.get_or_insert(started);
            }
            _ => behind_since = None,
        }
        if let Err(error) = result
            && !is_transient_recv_error(&error)
        {
            tracing::warn!("data channel receive failed: {error}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// Default of `ClientConfig::max_active_bytes`: about four times the sender's default window
/// (128 blocks of ~1.4 MB) of blocks being collected or decoded.
pub const DEFAULT_MAX_ACTIVE_BYTES: u64 = 768 << 20;

/// Bytes of the blocks being collected or decoded, across the transfers of a client, against
/// a limit. The sender keeps at most its window of blocks in flight (and starts at most two
/// windows past the oldest incomplete one), so a well-behaved server stays far below; the
/// limit keeps a misconfigured or misbehaving one from making the client hold unbounded data.
pub struct ActiveBudget {
    used: AtomicU64,
    limit: u64,
}

impl ActiveBudget {
    pub fn new(limit: u64) -> ActiveBudget {
        ActiveBudget {
            used: AtomicU64::new(0),
            limit,
        }
    }

    /// Bytes currently held.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    fn try_acquire(&self, bytes: u64) -> bool {
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                (used + bytes <= self.limit).then_some(used + bytes)
            })
            .is_ok()
    }

    fn release(&self, bytes: u64) {
        self.used.fetch_sub(bytes, Ordering::AcqRel);
    }
}

/// Whether the client keeps up (from the backlog of the symbol's datagram).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Load {
    /// Keeping up.
    Normal,
    /// Behind (`REFUSE_BACKLOG`): no new blocks start.
    Refuse,
}

impl Load {
    fn of(backlog: Duration) -> Load {
        if backlog > REFUSE_BACKLOG {
            Load::Refuse
        } else {
            Load::Normal
        }
    }
}

/// What became of a received symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolFate {
    /// Stored for decoding.
    Stored,
    /// Not stored: its block needs no more (decoded, or decoding with enough symbols), or it
    /// was invalid, or over the memory budget.
    Unused,
    /// Its block was not started because the client was overloaded.
    Refused,
}

enum BlockSlot {
    Idle,
    /// Not started because the client was overloaded; started by a later symbol that arrives
    /// while it is not.
    Refused,
    Collecting(Box<SourceBlockDecoder>),
    /// The decoder is on a worker thread; symbols arriving meanwhile are queued, unless
    /// `all_source` (the attempt has every source symbol and cannot fail), and at most
    /// `MAX_PENDING_SYMBOLS`.
    Decoding {
        pending: Vec<EncodingPacket>,
        received: u32,
        all_source: bool,
    },
    Done,
}

struct RxState {
    blocks: Vec<BlockSlot>,
    active: BTreeSet<u32>,
    completed_count: u32,
    completed_prefix: u32,
    completed_beyond: BTreeSet<u32>,
    decode_attempts: u64,
    decode_failures: u64,
    error: Option<String>,
    done: bool,
    /// Symbols received per block, including those arriving after the block was decoded.
    received: Vec<u32>,
    /// Source symbols (ESI below K) stored per block, to know whether a decoding attempt has
    /// all of them.
    sources: Vec<u32>,
    /// Symbols of blocks not started because the client was overloaded.
    refused: u64,
    /// Decoding attempts with every source symbol (no RaptorQ decoding needed).
    source_only: u64,
    /// Symbols received per block when its decoding succeeded.
    received_at_decode: Vec<u32>,
    /// Budget held by this transfer's active blocks.
    active_bytes: u64,
    /// Symbols of new blocks dropped because the budget was exhausted.
    over_budget: u64,
}

/// Per-block receive record, for diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRecord {
    pub block: u32,
    pub source_symbols: u32,
    pub received: u32,
    pub received_at_decode: u32,
}

/// Hashes decoded blocks in object order. A block decoded before an earlier one waits for its
/// turn and is then read back from the sink (memory or file); only a sink that keeps nothing
/// (`Output::Discard`) makes it wait as a copy, and the sender's run-ahead limit bounds those.
/// Before, every block decoded past an incomplete one was copied (~1.4 MB each), without bound
/// while the oldest block waited for top-ups.
struct InOrderHasher {
    hasher: Sha256,
    next: u32,
    /// Blocks done out of order, with their data if the sink cannot give it back.
    pending: BTreeMap<u32, Option<Vec<u8>>>,
    /// Read-back buffer (one block).
    buffer: Vec<u8>,
}

impl InOrderHasher {
    fn new() -> InOrderHasher {
        InOrderHasher {
            hasher: Sha256::new(),
            next: 0,
            pending: BTreeMap::new(),
            buffer: Vec::new(),
        }
    }

    /// Adds decoded `block` (already written to `sink`).
    fn push(
        &mut self,
        block: u32,
        data: Vec<u8>,
        sink: &dyn BlockSink,
        layout: &BlockLayout,
    ) -> std::io::Result<()> {
        if block != self.next {
            self.pending
                .insert(block, (!sink.can_read_back()).then_some(data));
            return Ok(());
        }
        self.hasher.update(&data);
        drop(data);
        self.next += 1;
        while let Some(entry) = self.pending.remove(&self.next) {
            match entry {
                Some(data) => self.hasher.update(&data),
                None => {
                    self.buffer.resize(layout.block_data_len(self.next), 0);
                    sink.read_back(layout.block_offset(self.next), &mut self.buffer)?;
                    self.hasher.update(&self.buffer);
                }
            }
            self.next += 1;
        }
        Ok(())
    }
}

/// Counters reported at the end of a transfer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxCounters {
    pub symbols_received: u64,
    pub decode_attempts: u64,
    pub decode_failures: u64,
    /// Symbols dropped because the client's memory budget for blocks in progress was full.
    pub over_budget: u64,
    /// Symbols of blocks not started because the client was overloaded.
    pub refused: u64,
    /// Blocks decoded from their source symbols alone (no RaptorQ decoding: none was lost).
    pub source_only: u64,
}

/// Receive state of one transfer.
pub struct TransferRx {
    pub transfer_id: u32,
    layout: BlockLayout,
    oti: ObjectTransmissionInformation,
    state: Mutex<RxState>,
    sink: Arc<dyn BlockSink>,
    verifier: Option<RandomObject>,
    hasher: Option<Mutex<InOrderHasher>>,
    symbols: AtomicU64,
    budget: Arc<ActiveBudget>,
    /// Signalled when the receiver state changed in a way the sender should learn about soon.
    pub progress: Notify,
    /// Signalled when the transfer finished or failed.
    pub finished: Notify,
}

impl TransferRx {
    pub fn new(
        transfer_id: u32,
        layout: BlockLayout,
        sink: Arc<dyn BlockSink>,
        verifier: Option<RandomObject>,
        hash: bool,
        budget: Arc<ActiveBudget>,
    ) -> TransferRx {
        let num_blocks = layout.num_blocks;
        TransferRx {
            transfer_id,
            layout,
            oti: layout.block_oti(),
            state: Mutex::new(RxState {
                blocks: (0..num_blocks).map(|_| BlockSlot::Idle).collect(),
                active: BTreeSet::new(),
                completed_count: 0,
                completed_prefix: 0,
                completed_beyond: BTreeSet::new(),
                decode_attempts: 0,
                decode_failures: 0,
                error: None,
                done: num_blocks == 0,
                received: vec![0; num_blocks as usize],
                sources: vec![0; num_blocks as usize],
                refused: 0,
                source_only: 0,
                received_at_decode: vec![0; num_blocks as usize],
                active_bytes: 0,
                over_budget: 0,
            }),
            sink,
            verifier,
            hasher: hash.then(|| Mutex::new(InOrderHasher::new())),
            symbols: AtomicU64::new(0),
            budget,
            progress: Notify::new(),
            finished: Notify::new(),
        }
    }

    /// Adds a received symbol. When the client is behind (`load`), a block not started yet is
    /// not started: its symbols are dropped, so the blocks in progress keep theirs.
    pub fn on_symbol(
        self: &Arc<Self>,
        block: u32,
        esi: u32,
        symbol: &[u8],
        load: Load,
    ) -> SymbolFate {
        if block >= self.layout.num_blocks
            || esi >= ESI_SPACE
            || symbol.len() != usize::from(self.layout.symbol_size)
        {
            return SymbolFate::Unused;
        }
        self.symbols.fetch_add(1, Ordering::Relaxed);
        let packet = || EncodingPacket::new(PayloadId::new(0, esi), symbol.to_vec());
        let source_symbols = self.layout.block_symbols(block);

        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        state.received[block as usize] += 1;
        if state.done {
            return SymbolFate::Unused;
        }
        let slot = &mut state.blocks[block as usize];
        match slot {
            BlockSlot::Done => return SymbolFate::Unused,
            BlockSlot::Decoding {
                pending,
                all_source,
                ..
            } => {
                // An attempt with every source symbol cannot fail; one with repair symbols can,
                // and the next attempt takes what is pending.
                if *all_source || pending.len() >= MAX_PENDING_SYMBOLS {
                    return SymbolFate::Unused;
                }
                pending.push(packet());
                return SymbolFate::Stored;
            }
            BlockSlot::Idle | BlockSlot::Refused if load >= Load::Refuse => {
                *slot = BlockSlot::Refused;
                state.refused += 1;
                return SymbolFate::Refused;
            }
            BlockSlot::Idle | BlockSlot::Refused => {
                let block_len = self.layout.padded_block_len(block) as u64;
                // Dropped like a lost packet: the sender tops the block up later.
                if !self.budget.try_acquire(block_len) {
                    if state.over_budget == 0 {
                        tracing::warn!(
                            transfer_id = self.transfer_id,
                            block,
                            held_mib = self.budget.used() >> 20,
                            "memory budget for blocks in progress exhausted: dropping symbols \
                             of new blocks until blocks complete (the server's window exceeds \
                             max_active_bytes)"
                        );
                    }
                    state.over_budget += 1;
                    return SymbolFate::Unused;
                }
                state.active_bytes += block_len;
                *slot = BlockSlot::Collecting(Box::new(SourceBlockDecoder::new(
                    0, &self.oti, block_len,
                )));
                state.active.insert(block);
            }
            BlockSlot::Collecting(_) => {}
        }
        if esi < source_symbols {
            state.sources[block as usize] += 1;
        }
        let slot = &mut state.blocks[block as usize];
        let BlockSlot::Collecting(decoder) = slot else {
            unreachable!("slot is collecting");
        };
        let received = decoder.received_symbol_count();
        if received + 1 < source_symbols {
            // Below K symbols `decode` only stores the symbol.
            let _ = decoder.decode(iter::once(packet()));
            return SymbolFate::Stored;
        }
        let all_source = state.sources[block as usize] >= source_symbols;
        let BlockSlot::Collecting(decoder) = std::mem::replace(
            slot,
            BlockSlot::Decoding {
                pending: Vec::new(),
                received: received + 1,
                all_source,
            },
        ) else {
            unreachable!("slot is collecting");
        };
        state.decode_attempts += 1;
        state.source_only += u64::from(all_source);
        drop(guard);
        let this = self.clone();
        let batch = vec![packet()];
        crate::coding::spawn(move || this.decode(block, decoder, batch));
        SymbolFate::Stored
    }

    fn decode(
        self: Arc<Self>,
        block: u32,
        mut decoder: Box<SourceBlockDecoder>,
        batch: Vec<EncodingPacket>,
    ) {
        if let Some(data) = decoder.decode(batch) {
            drop(decoder);
            self.finish_block(block, data);
            return;
        }
        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        let slot = &mut state.blocks[block as usize];
        let BlockSlot::Decoding {
            pending, received, ..
        } = slot
        else {
            return;
        };
        if pending.is_empty() {
            *slot = BlockSlot::Collecting(decoder);
            state.decode_failures += 1;
            drop(guard);
            self.progress.notify_one();
            return;
        }
        let batch = std::mem::take(pending);
        *received += batch.len() as u32;
        state.decode_attempts += 1;
        drop(guard);
        crate::coding::spawn(move || self.decode(block, decoder, batch));
    }

    fn finish_block(&self, block: u32, mut data: Vec<u8>) {
        data.truncate(self.layout.block_data_len(block));
        let offset = self.layout.block_offset(block);
        let mut error = None;
        if let Some(verifier) = &self.verifier
            && !verifier.verify(offset, &data)
        {
            error = Some(format!(
                "block {block} does not match the expected random stream"
            ));
        }
        if error.is_none()
            && let Err(e) = self.sink.write_block(offset, &data)
        {
            error = Some(format!("writing block {block} failed: {e}"));
        }
        if error.is_none()
            && let Some(hasher) = &self.hasher
            && let Err(e) =
                hasher
                    .lock()
                    .unwrap()
                    .push(block, data, self.sink.as_ref(), &self.layout)
        {
            error = Some(format!("hashing the object in order failed: {e}"));
        }

        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        state.blocks[block as usize] = BlockSlot::Done;
        state.received_at_decode[block as usize] = state.received[block as usize];
        if state.active.remove(&block) {
            let block_len = self.layout.padded_block_len(block) as u64;
            state.active_bytes -= block_len;
            self.budget.release(block_len);
        }
        state.completed_count += 1;
        if block == state.completed_prefix {
            state.completed_prefix += 1;
            while state.completed_beyond.remove(&state.completed_prefix) {
                state.completed_prefix += 1;
            }
        } else {
            state.completed_beyond.insert(block);
        }
        if let Some(error) = error {
            state.error.get_or_insert(error);
            state.done = true;
        }
        if state.completed_count == self.layout.num_blocks {
            state.done = true;
        }
        let done = state.done;
        drop(guard);
        self.progress.notify_one();
        if done {
            self.finished.notify_one();
        }
    }

    /// Records a fatal error and finishes the transfer.
    pub fn fail(&self, message: String) {
        let mut state = self.state.lock().unwrap();
        state.error.get_or_insert(message);
        state.done = true;
        drop(state);
        self.finished.notify_one();
    }

    /// Symbols received so far (including duplicates and symbols of decoded blocks).
    pub fn symbols_received(&self) -> u64 {
        self.symbols.load(Ordering::Relaxed)
    }

    /// `None` while running, then `Ok` or the first error.
    pub fn outcome(&self) -> Option<Result<(), String>> {
        let state = self.state.lock().unwrap();
        if !state.done {
            return None;
        }
        Some(match &state.error {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        })
    }

    /// Snapshot of the receive state for the sender. `highest_pn` must be read before calling.
    pub fn feedback(&self, highest_pn: u64) -> TransferFeedback {
        let state = self.state.lock().unwrap();
        let progress = state
            .active
            .iter()
            .filter_map(|&block| {
                let source_symbols = self.layout.block_symbols(block);
                match &state.blocks[block as usize] {
                    BlockSlot::Collecting(decoder) => {
                        let received = decoder.received_symbol_count();
                        Some(BlockProgress {
                            block,
                            received,
                            // At or above K symbols a decoding attempt failed: ask for one more.
                            need: source_symbols.saturating_sub(received).max(1),
                        })
                    }
                    BlockSlot::Decoding {
                        pending, received, ..
                    } => Some(BlockProgress {
                        block,
                        received: received + pending.len() as u32,
                        need: 0,
                    }),
                    BlockSlot::Idle | BlockSlot::Refused | BlockSlot::Done => None,
                }
            })
            .collect();
        TransferFeedback {
            // Assigned by the caller.
            sequence: 0,
            highest_pn,
            reorder_distance: 0,
            completed_prefix: state.completed_prefix,
            completed: state.completed_beyond.iter().copied().collect(),
            progress,
        }
    }

    /// SHA-256 of the object, once every block has been hashed.
    pub fn digest(&self) -> Option<[u8; 32]> {
        let hasher = self.hasher.as_ref()?.lock().unwrap();
        (hasher.next == self.layout.num_blocks).then(|| hasher.hasher.clone().finalize().into())
    }

    /// Per-block receive records (symbols received in total and when decoding succeeded).
    pub fn block_records(&self) -> Vec<BlockRecord> {
        let state = self.state.lock().unwrap();
        (0..self.layout.num_blocks)
            .map(|block| BlockRecord {
                block,
                source_symbols: self.layout.block_symbols(block),
                received: state.received[block as usize],
                received_at_decode: state.received_at_decode[block as usize],
            })
            .collect()
    }

    pub fn counters(&self) -> RxCounters {
        let state = self.state.lock().unwrap();
        RxCounters {
            symbols_received: self.symbols.load(Ordering::Relaxed),
            decode_attempts: state.decode_attempts,
            decode_failures: state.decode_failures,
            over_budget: state.over_budget,
            refused: state.refused,
            source_only: state.source_only,
        }
    }
}

impl Drop for TransferRx {
    /// Returns the budget of blocks still in progress (a failed or cancelled transfer).
    fn drop(&mut self) {
        let held = self.state.get_mut().map_or_else(
            |poisoned| poisoned.into_inner().active_bytes,
            |state| state.active_bytes,
        );
        self.budget.release(held);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::sink::MemorySink;
    use raptorq::SourceBlockEncoder;

    #[test]
    fn decodes_blocks_from_mixed_symbols_out_of_order() {
        let data: Vec<u8> = (0..50_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let layout = BlockLayout::compute(data.len() as u64, 64, 100).unwrap();
        let sink = Arc::new(MemorySink::new(data.len() as u64).unwrap());
        let budget = Arc::new(ActiveBudget::new(DEFAULT_MAX_ACTIVE_BYTES));
        let transfer = Arc::new(TransferRx::new(
            1,
            layout,
            sink.clone(),
            None,
            true,
            budget.clone(),
        ));

        let mut symbol = vec![0u8; 64];
        for block in (0..layout.num_blocks).rev() {
            let mut padded = vec![0u8; layout.padded_block_len(block)];
            let offset = layout.block_offset(block) as usize;
            let len = layout.block_data_len(block);
            padded[..len].copy_from_slice(&data[offset..offset + len]);
            let encoder = SourceBlockEncoder::new(0, &layout.block_oti(), &padded);
            let k = layout.block_symbols(block);
            // Drop every third source symbol and replace it with repair symbols.
            let esis = (0..k)
                .filter(|esi| esi % 3 != 0)
                .chain(k + 10..k + 10 + k / 3 + 3);
            for esi in esis {
                encoder.encode_symbol_into(esi, &mut symbol);
                transfer.on_symbol(block, esi, &symbol, Load::Normal);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while transfer.outcome().is_none() {
            assert!(Instant::now() < deadline, "decoding timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(transfer.outcome(), Some(Ok(())));
        assert_eq!(sink.take_data().unwrap(), data);
        let expected: [u8; 32] = Sha256::digest(&data).into();
        assert_eq!(transfer.digest(), Some(expected));
        let feedback = transfer.feedback(0);
        assert_eq!(feedback.completed_prefix, layout.num_blocks);
        assert!(feedback.progress.is_empty());
        // Blocks completed in reverse order, all hashed from the sink: no copies kept.
        assert!(
            transfer
                .hasher
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .pending
                .is_empty()
        );
        assert_eq!(budget.used(), 0);
    }

    /// Two-block object for direct hasher tests: (layout, data).
    fn two_blocks() -> (BlockLayout, Vec<u8>) {
        let data: Vec<u8> = (0..2_000u32).map(|i| (i % 253) as u8).collect();
        let layout = BlockLayout::compute(data.len() as u64, 64, 16).unwrap();
        assert!(layout.num_blocks >= 2);
        (layout, data)
    }

    fn block_data(layout: &BlockLayout, data: &[u8], block: u32) -> Vec<u8> {
        let offset = layout.block_offset(block) as usize;
        data[offset..offset + layout.block_data_len(block)].to_vec()
    }

    #[test]
    fn hasher_reads_out_of_order_blocks_back_instead_of_copying() {
        let (layout, data) = two_blocks();
        let sink = MemorySink::new(data.len() as u64).unwrap();
        let mut hasher = InOrderHasher::new();
        for block in (0..layout.num_blocks).rev() {
            let bytes = block_data(&layout, &data, block);
            sink.write_block(layout.block_offset(block), &bytes)
                .unwrap();
            hasher.push(block, bytes, &sink, &layout).unwrap();
            if block > 0 {
                // Waiting for block 0, without a copy.
                assert!(hasher.pending.values().all(Option::is_none));
            }
        }
        assert!(hasher.pending.is_empty());
        let expected: [u8; 32] = Sha256::digest(&data).into();
        assert_eq!(<[u8; 32]>::from(hasher.hasher.finalize()), expected);
    }

    #[test]
    fn hasher_copies_only_for_a_sink_that_keeps_nothing() {
        let (layout, data) = two_blocks();
        let sink = super::super::sink::DiscardSink;
        let mut hasher = InOrderHasher::new();
        let last = layout.num_blocks - 1;
        hasher
            .push(last, block_data(&layout, &data, last), &sink, &layout)
            .unwrap();
        assert!(hasher.pending[&last].is_some());
        for block in 0..last {
            hasher
                .push(block, block_data(&layout, &data, block), &sink, &layout)
                .unwrap();
        }
        assert!(hasher.pending.is_empty());
        let expected: [u8; 32] = Sha256::digest(&data).into();
        assert_eq!(<[u8; 32]>::from(hasher.hasher.finalize()), expected);
    }

    #[test]
    fn late_packets_of_finished_transfers_are_not_buffered() {
        let (bind_acks, _bind_rx) = tokio::sync::mpsc::unbounded_channel();
        let shared = RxShared::new(1, bind_acks, 16, DEFAULT_MAX_ACTIVE_BYTES);
        let prefix = |transfer_id| DataPrefix {
            transfer_id,
            block_id: 0,
            esi: 0,
        };
        // Transfer 7 is not registered yet: its packets wait for it.
        shared.push_early(prefix(7), &[0u8; 64]);
        shared.push_early(prefix(8), &[0u8; 64]);
        assert_eq!(shared.early.lock().unwrap().packets.len(), 2);
        // Transfer 8 finished (registered elsewhere, now gone): its late packets are dropped.
        shared.unregister(8);
        assert_eq!(shared.early.lock().unwrap().packets.len(), 1);
        shared.push_early(prefix(8), &[0u8; 64]);
        assert_eq!(shared.early.lock().unwrap().packets.len(), 1);
        // Claiming the last packets releases the buffer's allocation.
        let (layout, _) = two_blocks();
        let transfer = Arc::new(TransferRx::new(
            7,
            layout,
            Arc::new(super::super::sink::DiscardSink),
            None,
            false,
            shared.budget(),
        ));
        shared.register(transfer);
        let early = shared.early.lock().unwrap();
        assert!(early.packets.is_empty());
        assert_eq!(early.packets.capacity(), 0);
    }

    #[test]
    fn budget_limits_blocks_in_progress_and_is_returned() {
        let (layout, data) = two_blocks();
        let block_len = layout.padded_block_len(0) as u64;
        // Room for one block in progress at a time.
        let budget = Arc::new(ActiveBudget::new(block_len + block_len / 2));
        let sink = Arc::new(MemorySink::new(data.len() as u64).unwrap());
        let transfer = Arc::new(TransferRx::new(
            1,
            layout,
            sink.clone(),
            None,
            false,
            budget.clone(),
        ));
        let encode = |block: u32| {
            let mut padded = vec![0u8; layout.padded_block_len(block)];
            let bytes = block_data(&layout, &data, block);
            padded[..bytes.len()].copy_from_slice(&bytes);
            SourceBlockEncoder::new(0, &layout.block_oti(), &padded)
        };
        let mut symbol = vec![0u8; 64];
        // Block 0 holds the budget; a symbol of block 1 is dropped.
        let encoder0 = encode(0);
        encoder0.encode_symbol_into(0, &mut symbol);
        transfer.on_symbol(0, 0, &symbol, Load::Normal);
        assert_eq!(budget.used(), block_len);
        encode(1).encode_symbol_into(0, &mut symbol);
        transfer.on_symbol(1, 0, &symbol, Load::Normal);
        assert_eq!(transfer.counters().over_budget, 1);
        assert!(transfer.feedback(0).progress.iter().all(|p| p.block == 0));
        // Block 0 completes and returns its budget; block 1 is accepted then.
        for esi in 1..layout.block_symbols(0) {
            encoder0.encode_symbol_into(esi, &mut symbol);
            transfer.on_symbol(0, esi, &symbol, Load::Normal);
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while transfer.feedback(0).completed_prefix < 1 {
            assert!(Instant::now() < deadline, "decoding timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(budget.used(), 0);
        transfer.on_symbol(1, 0, &symbol, Load::Normal);
        assert_eq!(budget.used(), layout.padded_block_len(1) as u64);
        // A transfer dropped with blocks in progress returns their budget.
        drop(transfer);
        assert_eq!(budget.used(), 0);
    }

    /// A receive loop of session 1 and the server's key ring for its data packets.
    fn session_loop(shared: Arc<RxShared>) -> (RxLoop, KeyRing) {
        let secrets = Arc::new(crate::crypto::SessionSecrets::new(
            &[5u8; 32],
            crate::crypto::AeadAlgorithm::Aes128Gcm,
        ));
        let rx = RxLoop {
            shared,
            keys: KeyRing::new(secrets.clone(), Direction::ServerToClient),
            replay: ReplayWindow::new(),
            cache: HashMap::new(),
            cache_generation: u64::MAX,
            settled_pn: 0,
            since_settle: 0,
            last_settle: Instant::now(),
            backlog: Duration::ZERO,
            client_cost: Duration::ZERO,
        };
        (rx, KeyRing::new(secrets, Direction::ServerToClient))
    }

    fn sealed(keys: &mut KeyRing, pn: u64, block: u32, esi: u32, symbol: &[u8]) -> Vec<u8> {
        use crate::crypto::TAG_LEN;
        use crate::wire::packet::{HEADER_LEN, data_packet_len, seal_packet};
        let mut packet = vec![0u8; data_packet_len(symbol.len() as u16)];
        DataPrefix {
            transfer_id: 1,
            block_id: block,
            esi,
        }
        .encode(&mut packet[HEADER_LEN..]);
        let end = packet.len() - TAG_LEN;
        packet[HEADER_LEN + DATA_PREFIX_LEN..end].copy_from_slice(symbol);
        let header = Header {
            packet_type: PacketType::Data,
            session_id: 1,
            packet_number: pn,
        };
        seal_packet(keys, &header, &mut packet);
        packet
    }

    #[test]
    fn overloaded_client_refuses_new_blocks_and_discards_stale_packets() {
        let (layout, data) = two_blocks();
        let (bind_acks, _bind_rx) = tokio::sync::mpsc::unbounded_channel();
        let shared = Arc::new(RxShared::new(1, bind_acks, 16, DEFAULT_MAX_ACTIVE_BYTES));
        let transfer = Arc::new(TransferRx::new(
            1,
            layout,
            Arc::new(MemorySink::new(data.len() as u64).unwrap()),
            None,
            false,
            shared.budget(),
        ));
        shared.register(transfer.clone());
        let (mut rx, mut server) = session_loop(shared.clone());
        let encoders: Vec<_> = (0..2)
            .map(|block| {
                let mut padded = vec![0u8; layout.padded_block_len(block)];
                let bytes = block_data(&layout, &data, block);
                padded[..bytes.len()].copy_from_slice(&bytes);
                SourceBlockEncoder::new(0, &layout.block_oti(), &padded)
            })
            .collect();
        let pn = std::cell::Cell::new(0);
        let mut deliver = |rx: &mut RxLoop, block: u32, esi: u32, backlog: Duration| {
            let mut symbol = vec![0u8; 64];
            encoders[block as usize].encode_symbol_into(esi, &mut symbol);
            pn.set(pn.get() + 1);
            let mut packet = sealed(&mut server, pn.get(), block, esi, &symbol);
            rx.backlog = backlog;
            rx.handle(&mut packet);
            packet
        };
        // Block 0 starts while the client keeps up.
        deliver(&mut rx, 0, 0, Duration::ZERO);
        // Behind (but not stale): block 0 still takes its symbols, block 1 is not started.
        let behind = REFUSE_BACKLOG + Duration::from_millis(1);
        deliver(&mut rx, 0, 1, behind);
        deliver(&mut rx, 1, 0, behind);
        assert_eq!(transfer.counters().refused, 1);
        assert_eq!(shared.overload_drops(), 1);
        assert!(transfer.feedback(0).progress.iter().all(|p| p.block == 0));
        // Stale: discarded before decryption, counted as arrived, and left out of the replay
        // window and `highest_pn` (it is not authenticated).
        let highest = shared.highest_pn();
        let mut stale = deliver(&mut rx, 0, 2, STALE_BACKLOG + Duration::from_millis(1));
        assert_eq!(shared.overload_drops(), 2);
        assert_eq!(shared.take_stats().packets, 4);
        assert_eq!(shared.highest_pn(), highest);
        // The same datagram is still accepted later (assumes the packet was not decrypted in
        // place: it was not touched).
        rx.backlog = Duration::ZERO;
        rx.handle(&mut stale);
        assert_eq!(shared.highest_pn(), pn.get());
        // Block 0 completes from its source symbols; block 1 starts once the client keeps up.
        for esi in 3..layout.block_symbols(0) {
            deliver(&mut rx, 0, esi, Duration::ZERO);
        }
        deliver(&mut rx, 1, 1, Duration::ZERO);
        let deadline = Instant::now() + Duration::from_secs(20);
        while transfer.feedback(0).completed_prefix < 1 {
            assert!(Instant::now() < deadline, "decoding timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(transfer.feedback(0).progress.iter().any(|p| p.block == 1));
        assert_eq!(transfer.counters().refused, 1);
    }

    #[test]
    fn extra_symbols_are_kept_only_while_a_decoding_attempt_can_fail() {
        let (layout, data) = two_blocks();
        let sink = Arc::new(MemorySink::new(data.len() as u64).unwrap());
        let transfer = Arc::new(TransferRx::new(
            1,
            layout,
            sink.clone(),
            None,
            false,
            Arc::new(ActiveBudget::new(DEFAULT_MAX_ACTIVE_BYTES)),
        ));
        let encode = |block: u32| {
            let mut padded = vec![0u8; layout.padded_block_len(block)];
            let bytes = block_data(&layout, &data, block);
            padded[..bytes.len()].copy_from_slice(&bytes);
            SourceBlockEncoder::new(0, &layout.block_oti(), &padded)
        };
        // Hold every coding thread, so the attempts started below stay in progress.
        let threads = crate::coding::threads();
        let (release, held) = crossbeam_channel::unbounded::<()>();
        for _ in 0..threads {
            let held = held.clone();
            crate::coding::spawn(move || {
                let _ = held.recv();
            });
        }
        let mut symbol = vec![0u8; 64];
        let mut send = |block: u32, esi: u32| {
            encode(block).encode_symbol_into(esi, &mut symbol);
            transfer.on_symbol(block, esi, &symbol, Load::Normal)
        };
        // Block 0: an attempt with all its source symbols cannot fail; nothing more is kept.
        let k0 = layout.block_symbols(0);
        for esi in 0..k0 {
            assert_eq!(send(0, esi), SymbolFate::Stored);
        }
        assert_eq!(send(0, k0 + 1), SymbolFate::Unused);
        // Block 1: one source symbol missing, a repair symbol instead: the attempt can fail,
        // so up to MAX_PENDING_SYMBOLS more are kept for the next one.
        let k1 = layout.block_symbols(1);
        for esi in 1..=k1 {
            assert_eq!(send(1, esi), SymbolFate::Stored);
        }
        for i in 0..MAX_PENDING_SYMBOLS as u32 {
            assert_eq!(send(1, k1 + 1 + i), SymbolFate::Stored);
        }
        assert_eq!(
            send(1, k1 + 1 + MAX_PENDING_SYMBOLS as u32),
            SymbolFate::Unused
        );
        for _ in 0..threads {
            release.send(()).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while transfer.outcome().is_none() {
            assert!(Instant::now() < deadline, "decoding timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(transfer.outcome(), Some(Ok(())));
        assert_eq!(sink.take_data().unwrap(), data);
    }

    #[test]
    fn limiter_follows_the_clients_capacity_both_ways() {
        let start = Instant::now();
        let mut limiter = ReceiveLimiter::new(start);
        let (mut at, mut processed) = (start, 0u64);
        let mut step = |limiter: &mut ReceiveLimiter, bps: f64, backlog: Duration| {
            at += Duration::from_millis(10);
            processed += (bps / 8.0 * 0.01) as u64;
            limiter.update(at, processed, backlog) as f64
        };
        let (behind, between) = (STALE_BACKLOG, (ROOM_BACKLOG + BEHIND_BACKLOG) / 2);
        // Keeping up: no limit.
        assert_eq!(step(&mut limiter, 1e9, Duration::ZERO), 0.0);
        // Falling behind while processing 2 Gbit/s: 90% of that.
        let mut limit = 0.0;
        for _ in 0..8 {
            limit = step(&mut limiter, 2e9, behind);
        }
        assert!((limit - 1.8e9).abs() < 0.02e9, "{limit}");
        // In between: it holds.
        assert_eq!(step(&mut limiter, 1.8e9, between), limit);
        // With room (more CPU, or less other load): it grows, ~22% per 100 ms.
        for _ in 0..10 {
            limit = step(&mut limiter, limit, Duration::ZERO);
        }
        assert!(limit > 1.8e9 * 1.2, "{limit}");
        // Slower again: it falls to what is processed now, once the faster rates have left
        // the window.
        for _ in 0..12 {
            limit = step(&mut limiter, 1e9, behind);
        }
        assert!((limit - 0.9e9).abs() < 0.02e9, "{limit}");
        // Lifted once the arrivals stay far below it long enough.
        for _ in 0..60 {
            limit = step(&mut limiter, 0.1e9, Duration::ZERO);
        }
        assert_eq!(limit, 0.0);
    }

    #[test]
    fn limiter_is_not_cut_by_a_stall() {
        let start = Instant::now();
        let mut limiter = ReceiveLimiter::new(start);
        let (mut at, mut processed) = (start, 0u64);
        let mut step = |limiter: &mut ReceiveLimiter, bps: f64, backlog: Duration| {
            at += Duration::from_millis(10);
            processed += (bps / 8.0 * 0.01) as u64;
            limiter.update(at, processed, backlog) as f64
        };
        // Keeping up with 2 Gbit/s, then a stall: half an interval without processing, and
        // the backlog it left behind. The limit follows what the client showed it can take.
        for _ in 0..5 {
            assert_eq!(step(&mut limiter, 2e9, Duration::ZERO), 0.0);
        }
        let limit = step(&mut limiter, 1e9, STALE_BACKLOG);
        assert!((limit - 1.8e9).abs() < 0.02e9, "{limit}");
        // An interval in which every datagram was discarded (nothing processed).
        let limit = step(&mut limiter, 0.0, STALE_BACKLOG);
        assert!((limit - 1.8e9).abs() < 0.02e9, "{limit}");
        // Nothing processed yet: no limit (one near zero would stop the sender for seconds).
        let mut idle = ReceiveLimiter::new(start);
        assert_eq!(
            idle.update(start + Duration::from_millis(10), 0, STALE_BACKLOG),
            0
        );
    }
}
