//! Client data-channel receive path.
//!
//! A dedicated thread receives datagrams, checks the replay window, authenticates and decrypts
//! them and hands symbols to the [`TransferRx`] of their transfer. Symbols are appended to a
//! per-block `SymbolStore`; as soon as a block has K symbols the store goes to a coding
//! thread for decoding, while later symbols of that block are queued. Decoded blocks are
//! verified, written to the sink and hashed in order.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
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
use crate::util::ThreadUsage;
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

/// Symbols kept, beyond the K that started a decoding attempt, for a block whose attempt
/// includes repair symbols (it can fail; the next attempt uses them). A block with all its
/// source symbols decodes without failing and keeps none.
const MAX_PENDING_SYMBOLS: usize = 8;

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
    /// Data-channel datagrams dropped before acceptance: malformed header, another session,
    /// replayed packet number, or failed authentication (corrupted or forged).
    rejected: AtomicU64,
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
            rejected: AtomicU64::new(0),
            reorder_distance: AtomicU64::new(0),
            reorder_recent: AtomicU64::new(0),
            settled: Mutex::new((0, 0)),
            transfers: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
            early: Mutex::new(EarlyBuffer::default()),
            bind_acks,
            budget: Arc::new(ActiveBudget::new(max_active_bytes)),
        }
    }

    /// The memory budget for `TransferRx::new`.
    pub fn budget(&self) -> Arc<ActiveBudget> {
        self.budget.clone()
    }

    /// Highest authenticated packet number whose symbol has been delivered.
    pub fn highest_pn(&self) -> u64 {
        self.highest_pn.load(Ordering::Acquire)
    }

    /// Data-channel datagrams rejected so far (see the field).
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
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
        SessionStats {
            settled_pn,
            settled_packets,
            highest_pn: self.highest_pn(),
            packets: self.packets.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            timestamp_us: self.start.elapsed().as_micros() as u64,
            reorder_distance: self.reorder_distance.swap(0, Ordering::Relaxed),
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
            transfer.on_symbol(packet.prefix.block_id, packet.prefix.esi, &packet.symbol);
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
            transfer.on_symbol(prefix.block_id, prefix.esi, symbol);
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
    /// Extra work per stored symbol (`ClientConfig::client_cost`, testing aid).
    client_cost: Duration,
}

impl RxLoop {
    /// Processes one datagram; `true` if it stored a symbol for decoding.
    fn handle(&mut self, datagram: &mut [u8]) -> bool {
        let shared = &self.shared;
        // Nothing of a datagram is used before it authenticates: the header is the AEAD's
        // associated data and the rest is ciphertext, so a corrupted datagram changes no state
        // (the replay window is only checked here and updated after `open_packet`).
        let Some(header) = Header::decode(datagram) else {
            shared.rejected.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        if header.session_id != shared.session_id || !self.replay.check(header.packet_number) {
            shared.rejected.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let datagram_len = datagram.len() as u64;
        let Some(plaintext) = open_packet(&mut self.keys, &header, datagram) else {
            shared.rejected.fetch_add(1, Ordering::Relaxed);
            return false;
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
                            fate = transfer.on_symbol(prefix.block_id, prefix.esi, symbol);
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
        if fate == SymbolFate::Stored && !self.client_cost.is_zero() {
            let until = Instant::now() + self.client_cost;
            while Instant::now() < until {
                std::hint::spin_loop();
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
        fate == SymbolFate::Stored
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
/// emulated receive buffer of `receive_buffer` bytes (the socket buffer size). Every stored
/// symbol costs the processing thread `client_cost` of extra work (`ClientConfig::client_cost`).
/// Each receive call takes up to `recv_batch` messages (0: the platform's maximum).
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
    recv_batch: usize,
) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("rqt-client-rx".into())
        .spawn(move || {
            runtime.block_on(async move {
                let mut buffers = RecvBuffers::with_batch(&socket, max_datagram, recv_batch);
                let mut state = RxLoop {
                    shared,
                    keys: KeyRing::new(secrets, Direction::ServerToClient),
                    replay: ReplayWindow::new(),
                    cache: HashMap::new(),
                    cache_generation: u64::MAX,
                    settled_pn: 0,
                    since_settle: 0,
                    last_settle: Instant::now(),
                    client_cost,
                };
                match downlink {
                    None => {
                        receive_loop(&socket, &mut buffers, &shutdown, "receive", |datagram| {
                            state.handle(datagram)
                        })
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
                        receive_loop(
                            &socket,
                            &mut buffers,
                            &shutdown,
                            "emulator reader",
                            |datagram| {
                                line.push_bytes(datagram.to_vec());
                                false
                            },
                        )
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
                    move |mut datagram: Vec<u8>, _| {
                        state.handle(&mut datagram);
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

/// Reads the data socket until `shutdown`, passing each datagram to `handle`, which returns
/// whether it stored a symbol. Logs the thread's load as `thread` ([`ReceiveMeter`]).
async fn receive_loop(
    socket: &DataSocket,
    buffers: &mut RecvBuffers,
    shutdown: &Notify,
    thread: &'static str,
    mut handle: impl FnMut(&mut [u8]) -> bool,
) {
    let mut meter = ReceiveMeter::new(thread, Instant::now());
    loop {
        let mut handling_since = None;
        let mut datagrams = 0;
        let mut stored = 0;
        let result = tokio::select! {
            result = buffers.recv_with(socket, |_, datagram| {
                handling_since.get_or_insert_with(Instant::now);
                datagrams += 1;
                stored += u64::from(handle(datagram));
            }) => result,
            _ = shutdown.notified() => break,
        };
        let now = Instant::now();
        let handling = handling_since.map_or(Duration::ZERO, |since| now - since);
        meter.add(handling, datagrams, stored, now);
        if let Err(error) = result
            && !is_transient_recv_error(&error)
        {
            tracing::warn!("data channel receive failed: {error}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// The receive thread's load is logged this often (debug level).
const LOAD_LOG_INTERVAL: Duration = Duration::from_millis(200);

/// Load of a thread that reads the data socket (`receive thread load`, debug level): the share
/// of wall time spent handling received datagrams (the rest is the receive call itself and
/// waiting for data), datagrams, symbols stored, and datagrams per receive call (a reader that
/// falls behind gets full batches). On Linux also the thread's CPU share, context switches
/// and page faults. With emulation the reader only fills the delay line (nothing stored); the
/// delivery thread logs its own load (`delivery thread load`, netem).
struct ReceiveMeter {
    thread: &'static str,
    since: Instant,
    handling: Duration,
    datagrams: u64,
    stored: u64,
    calls: u64,
    largest_call: u64,
    usage: Option<ThreadUsage>,
}

impl ReceiveMeter {
    fn new(thread: &'static str, now: Instant) -> ReceiveMeter {
        ReceiveMeter {
            thread,
            since: now,
            handling: Duration::ZERO,
            datagrams: 0,
            stored: 0,
            calls: 0,
            largest_call: 0,
            usage: ThreadUsage::now(),
        }
    }

    fn add(&mut self, handling: Duration, datagrams: u64, stored: u64, now: Instant) {
        if datagrams > 0 {
            self.handling += handling;
            self.datagrams += datagrams;
            self.stored += stored;
            self.calls += 1;
            self.largest_call = self.largest_call.max(datagrams);
        }
        let elapsed = now.duration_since(self.since);
        if elapsed < LOAD_LOG_INTERVAL {
            return;
        }
        if self.datagrams > 0 {
            let percent = |part: Duration| part.as_secs_f64() * 100.0 / elapsed.as_secs_f64();
            let per_call = self.datagrams as f64 / self.calls as f64;
            let usage = ThreadUsage::now()
                .zip(self.usage)
                .map(|(now, then)| now.since(&then));
            match usage {
                Some(usage) => tracing::debug!(
                    thread = self.thread,
                    busy_pct = format_args!("{:.0}", percent(self.handling)),
                    datagrams = self.datagrams,
                    stored = self.stored,
                    per_call = format_args!("{per_call:.1}"),
                    largest_call = self.largest_call,
                    cpu_pct = format_args!("{:.0}", percent(usage.cpu)),
                    voluntary_switches = usage.voluntary_switches,
                    involuntary_switches = usage.involuntary_switches,
                    minor_faults = usage.minor_faults,
                    "receive thread load"
                ),
                None => tracing::debug!(
                    thread = self.thread,
                    busy_pct = format_args!("{:.0}", percent(self.handling)),
                    datagrams = self.datagrams,
                    stored = self.stored,
                    per_call = format_args!("{per_call:.1}"),
                    largest_call = self.largest_call,
                    "receive thread load"
                ),
            }
        }
        *self = ReceiveMeter::new(self.thread, now);
    }
}

/// Default of `ClientConfig::max_active_bytes`: about four times the sender's default window
/// (512 blocks of ~350 KB) of blocks being collected or decoded.
pub const DEFAULT_MAX_ACTIVE_BYTES: u64 = 768 << 20;

/// Bytes of the blocks being collected or decoded, across the transfers of a client, against
/// a limit. The sender keeps at most its window of blocks in flight (and starts at most two
/// windows past the oldest incomplete one), so a well-behaved server stays far below; the
/// limit keeps a misconfigured or misbehaving one from making the client hold unbounded data.
pub struct ActiveBudget {
    used: AtomicU64,
    limit: u64,
    /// Symbol buffers of blocks whose first decoding attempt has run, for blocks starting
    /// later (`SymbolStore`): one per block, ~350 KB each at the default size.
    spare: Mutex<Vec<Vec<u8>>>,
}

/// Spare symbol buffers kept for reuse, across the transfers of a client (~11 MB at the
/// default block size). Allocating one per block and freeing it on a coding thread doubled
/// the receive thread's page faults (the allocator returns large free areas to the OS).
const SPARE_BUFFERS: usize = 32;

impl ActiveBudget {
    pub fn new(limit: u64) -> ActiveBudget {
        ActiveBudget {
            used: AtomicU64::new(0),
            limit,
            spare: Mutex::new(Vec::new()),
        }
    }

    /// An empty buffer for at least `capacity` bytes, reused if a spare one is large enough.
    fn take_buffer(&self, capacity: usize) -> Vec<u8> {
        let spare = self.spare.lock().unwrap().pop();
        match spare {
            Some(mut buffer) if buffer.capacity() >= capacity => {
                buffer.clear();
                buffer
            }
            _ => Vec::with_capacity(capacity),
        }
    }

    fn put_buffer(&self, buffer: Vec<u8>) {
        let mut spare = self.spare.lock().unwrap();
        if spare.len() < SPARE_BUFFERS {
            spare.push(buffer);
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

/// What became of a received symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolFate {
    /// Stored for decoding.
    Stored,
    /// Not stored: its block needs no more (decoded, or decoding with enough symbols), or it
    /// was invalid, or over the memory budget.
    Unused,
}

/// Symbols of a block as received: their ESIs, and their bytes back to back. The receive
/// thread only appends (one copy per symbol, no allocation once the block has started); the
/// decoding attempt on a coding thread turns them into raptorq packets, or assembles the block
/// directly when they are its source symbols. Before, each symbol went into raptorq's decoder
/// on the receive thread (an allocation, a hash-set insert, per-block bookkeeping): with the
/// kernel's copy those were the receive thread's main cache-miss sites, and an overloaded
/// client, with many blocks in progress at once, had ~3.5 times the store misses per datagram
/// of one that kept up (design.md, "Overload").
#[derive(Default)]
struct SymbolStore {
    esis: Vec<u32>,
    data: Vec<u8>,
}

impl SymbolStore {
    #[cfg(test)]
    fn with_capacity(symbols: usize, symbol_size: usize) -> SymbolStore {
        SymbolStore::with_buffer(symbols, Vec::with_capacity(symbols * symbol_size))
    }

    /// A store for `symbols` symbols whose bytes go into `data` (empty, with room for them).
    fn with_buffer(symbols: usize, data: Vec<u8>) -> SymbolStore {
        SymbolStore {
            esis: Vec::with_capacity(symbols),
            data,
        }
    }

    fn len(&self) -> u32 {
        self.esis.len() as u32
    }

    fn is_empty(&self) -> bool {
        self.esis.is_empty()
    }

    fn push(&mut self, esi: u32, symbol: &[u8]) {
        self.esis.push(esi);
        self.data.extend_from_slice(symbol);
    }

    /// The block's data if the store holds each of its `source_symbols` source symbols once
    /// (blocks have a single sub-block, so the data is the source symbols in ESI order).
    fn assemble_sources(&self, source_symbols: u32, symbol_size: usize) -> Option<Vec<u8>> {
        if self.len() != source_symbols || symbol_size == 0 {
            return None;
        }
        let mut block = vec![0u8; source_symbols as usize * symbol_size];
        let mut seen = vec![false; source_symbols as usize];
        for (&esi, symbol) in self.esis.iter().zip(self.data.chunks_exact(symbol_size)) {
            let seen = seen.get_mut(esi as usize)?;
            if std::mem::replace(seen, true) {
                return None;
            }
            block[esi as usize * symbol_size..][..symbol_size].copy_from_slice(symbol);
        }
        Some(block)
    }

    fn packets(&self, symbol_size: usize) -> impl Iterator<Item = EncodingPacket> + '_ {
        self.esis
            .iter()
            .zip(self.data.chunks_exact(symbol_size))
            .map(|(&esi, symbol)| EncodingPacket::new(PayloadId::new(0, esi), symbol.to_vec()))
    }

    fn into_buffer(self) -> Vec<u8> {
        self.data
    }
}

enum BlockSlot {
    Idle,
    /// Symbols collected so far. After a failed decoding attempt `decoder` holds that
    /// attempt's symbols (raptorq keeps them), and every further symbol starts another one.
    Collecting {
        store: SymbolStore,
        decoder: Option<Box<SourceBlockDecoder>>,
    },
    /// An attempt is on a coding thread; symbols arriving meanwhile are queued, unless
    /// `all_source` (the attempt has every source symbol and cannot fail), and at most
    /// `MAX_PENDING_SYMBOLS`.
    Decoding {
        pending: SymbolStore,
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

    /// Adds a received symbol.
    pub fn on_symbol(self: &Arc<Self>, block: u32, esi: u32, symbol: &[u8]) -> SymbolFate {
        if block >= self.layout.num_blocks
            || esi >= ESI_SPACE
            || symbol.len() != usize::from(self.layout.symbol_size)
        {
            return SymbolFate::Unused;
        }
        self.symbols.fetch_add(1, Ordering::Relaxed);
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
                if *all_source || pending.len() as usize >= MAX_PENDING_SYMBOLS {
                    return SymbolFate::Unused;
                }
                pending.push(esi, symbol);
                return SymbolFate::Stored;
            }
            BlockSlot::Idle => {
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
                *slot = BlockSlot::Collecting {
                    store: SymbolStore::with_buffer(
                        source_symbols as usize,
                        self.budget.take_buffer(block_len as usize),
                    ),
                    decoder: None,
                };
                state.active.insert(block);
            }
            BlockSlot::Collecting { .. } => {}
        }
        if esi < source_symbols {
            state.sources[block as usize] += 1;
        }
        let slot = &mut state.blocks[block as usize];
        let BlockSlot::Collecting { store, decoder } = slot else {
            unreachable!("slot is collecting");
        };
        store.push(esi, symbol);
        let received = store.len() + decoder.as_ref().map_or(0, |d| d.received_symbol_count());
        if received < source_symbols {
            return SymbolFate::Stored;
        }
        let all_source = state.sources[block as usize] >= source_symbols;
        let BlockSlot::Collecting { store, decoder } = std::mem::replace(
            slot,
            BlockSlot::Decoding {
                pending: SymbolStore::default(),
                received,
                all_source,
            },
        ) else {
            unreachable!("slot is collecting");
        };
        state.decode_attempts += 1;
        state.source_only += u64::from(all_source);
        drop(guard);
        let this = self.clone();
        crate::coding::spawn(move || this.decode(block, decoder, store, all_source));
        SymbolFate::Stored
    }

    /// A decoding attempt on a coding thread: with `decoder` from a failed earlier attempt, or
    /// a new one; a first attempt with every source symbol only assembles them.
    fn decode(
        self: Arc<Self>,
        block: u32,
        decoder: Option<Box<SourceBlockDecoder>>,
        store: SymbolStore,
        all_source: bool,
    ) {
        let symbol_size = usize::from(self.layout.symbol_size);
        let block_len = self.layout.padded_block_len(block);
        // The block's own buffer (not a small one of queued symbols) goes back for reuse.
        let recycle = |store: SymbolStore| {
            let buffer = store.into_buffer();
            if buffer.capacity() >= block_len {
                self.budget.put_buffer(buffer);
            }
        };
        if all_source
            && decoder.is_none()
            && let Some(data) =
                store.assemble_sources(self.layout.block_symbols(block), symbol_size)
        {
            recycle(store);
            self.finish_block(block, data);
            return;
        }
        let mut decoder = decoder
            .unwrap_or_else(|| Box::new(SourceBlockDecoder::new(0, &self.oti, block_len as u64)));
        let decoded = decoder.decode(store.packets(symbol_size));
        recycle(store);
        if let Some(data) = decoded {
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
            *slot = BlockSlot::Collecting {
                store: SymbolStore::default(),
                decoder: Some(decoder),
            };
            state.decode_failures += 1;
            drop(guard);
            self.progress.notify_one();
            return;
        }
        let batch = std::mem::take(pending);
        *received += batch.len();
        state.decode_attempts += 1;
        drop(guard);
        crate::coding::spawn(move || self.decode(block, Some(decoder), batch, false));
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
                    BlockSlot::Collecting { store, decoder } => {
                        let received =
                            store.len() + decoder.as_ref().map_or(0, |d| d.received_symbol_count());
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
                        received: received + pending.len(),
                        need: 0,
                    }),
                    BlockSlot::Idle | BlockSlot::Done => None,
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
                transfer.on_symbol(block, esi, &symbol);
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
        transfer.on_symbol(0, 0, &symbol);
        assert_eq!(budget.used(), block_len);
        encode(1).encode_symbol_into(0, &mut symbol);
        transfer.on_symbol(1, 0, &symbol);
        assert_eq!(transfer.counters().over_budget, 1);
        assert!(transfer.feedback(0).progress.iter().all(|p| p.block == 0));
        // Block 0 completes and returns its budget; block 1 is accepted then.
        for esi in 1..layout.block_symbols(0) {
            encoder0.encode_symbol_into(esi, &mut symbol);
            transfer.on_symbol(0, esi, &symbol);
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while transfer.feedback(0).completed_prefix < 1 {
            assert!(Instant::now() < deadline, "decoding timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(budget.used(), 0);
        transfer.on_symbol(1, 0, &symbol);
        assert_eq!(budget.used(), layout.padded_block_len(1) as u64);
        // A transfer dropped with blocks in progress returns their budget.
        drop(transfer);
        assert_eq!(budget.used(), 0);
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
            transfer.on_symbol(block, esi, &symbol)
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
    fn source_symbols_are_assembled_in_esi_order_only_when_each_is_there_once() {
        let mut store = SymbolStore::with_capacity(3, 2);
        store.push(2, &[5, 6]);
        store.push(0, &[1, 2]);
        store.push(1, &[3, 4]);
        assert_eq!(store.assemble_sources(3, 2), Some(vec![1, 2, 3, 4, 5, 6]));
        assert_eq!(store.assemble_sources(4, 2), None);
        let mut duplicate = SymbolStore::default();
        for esi in [0, 1, 1] {
            duplicate.push(esi, &[0, 0]);
        }
        assert_eq!(duplicate.assemble_sources(3, 2), None);
        let mut repair = SymbolStore::default();
        for esi in [0, 1, 7] {
            repair.push(esi, &[0, 0]);
        }
        assert_eq!(repair.assemble_sources(3, 2), None);
        let packets: Vec<_> = store.packets(2).collect();
        assert_eq!(packets.len(), 3);
        assert_eq!(packets[1].payload_id().encoding_symbol_id(), 0);
        assert_eq!(packets[1].data(), &[1, 2]);
    }

    #[test]
    fn a_corrupted_symbol_decodes_to_a_wrong_block_without_panicking() {
        // Why packets must authenticate before their symbol is stored: raptorq takes a
        // corrupted symbol like any other and returns wrong data (no panic, no error). The
        // receive path drops such packets in `open_packet`; this shows what would happen
        // otherwise (e.g. with the insecure benchmark switch that disables the AEAD).
        let (layout, data) = two_blocks();
        for corrupt_esi in [0, layout.block_symbols(0) + 3] {
            let sink = Arc::new(MemorySink::new(data.len() as u64).unwrap());
            let transfer = Arc::new(TransferRx::new(
                1,
                layout,
                sink.clone(),
                None,
                false,
                Arc::new(ActiveBudget::new(DEFAULT_MAX_ACTIVE_BYTES)),
            ));
            let mut symbol = vec![0u8; usize::from(layout.symbol_size)];
            for block in 0..layout.num_blocks {
                let mut padded = vec![0u8; layout.padded_block_len(block)];
                let bytes = block_data(&layout, &data, block);
                padded[..bytes.len()].copy_from_slice(&bytes);
                let encoder = SourceBlockEncoder::new(0, &layout.block_oti(), &padded);
                let k = layout.block_symbols(block);
                // Block 0 loses source symbol 1 and gets repair symbols instead.
                let esis: Vec<u32> = if block == 0 {
                    (0..k).filter(|&esi| esi != 1).chain(k + 3..k + 5).collect()
                } else {
                    (0..k).collect()
                };
                for esi in esis {
                    encoder.encode_symbol_into(esi, &mut symbol);
                    if block == 0 && esi == corrupt_esi {
                        symbol[5] ^= 0x10;
                    }
                    transfer.on_symbol(block, esi, &symbol);
                }
            }
            let deadline = Instant::now() + Duration::from_secs(20);
            while transfer.outcome().is_none() {
                assert!(Instant::now() < deadline, "decoding timed out");
                std::thread::sleep(Duration::from_millis(5));
            }
            // Decoding "succeeded" with a wrong block 0: only a digest would notice.
            assert_eq!(transfer.outcome(), Some(Ok(())));
            assert_ne!(
                sink.take_data().unwrap(),
                data,
                "corrupted ESI {corrupt_esi}"
            );
        }
    }

    #[test]
    fn symbol_buffers_are_reused_up_to_a_bound() {
        let budget = ActiveBudget::new(DEFAULT_MAX_ACTIVE_BYTES);
        let buffer = budget.take_buffer(1000);
        let address = buffer.as_ptr();
        budget.put_buffer(buffer);
        let reused = budget.take_buffer(1000);
        assert_eq!(reused.as_ptr(), address);
        assert!(reused.is_empty());
        // Too small for the request: a new one instead.
        budget.put_buffer(reused);
        assert!(budget.take_buffer(2000).capacity() >= 2000);
        for _ in 0..SPARE_BUFFERS + 5 {
            budget.put_buffer(Vec::with_capacity(10));
        }
        assert_eq!(budget.spare.lock().unwrap().len(), SPARE_BUFFERS);
    }

    #[test]
    fn a_failed_attempt_keeps_its_symbols_and_the_next_symbol_retries() {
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
        let mut symbol = vec![0u8; usize::from(layout.symbol_size)];
        let mut send = |block: u32, esi: u32| {
            encode(block).encode_symbol_into(esi, &mut symbol);
            transfer.on_symbol(block, esi, &symbol)
        };
        let wait = |done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done() {
                assert!(Instant::now() < deadline, "decoding timed out");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        // K symbols of block 0, but source symbol 0 twice and the last one missing: the
        // attempt cannot succeed (K - 1 distinct symbols).
        let k0 = layout.block_symbols(0);
        send(0, 0);
        for esi in 0..k0 - 1 {
            send(0, esi);
        }
        wait(&|| transfer.counters().decode_failures == 1);
        let progress = transfer.feedback(0).progress;
        assert_eq!(progress.len(), 1);
        assert_eq!(progress[0].need, 1);
        // The missing symbol starts another attempt with the kept ones.
        assert_eq!(send(0, k0 - 1), SymbolFate::Stored);
        wait(&|| transfer.feedback(0).completed_prefix >= 1);
        for esi in 0..layout.block_symbols(1) {
            send(1, esi);
        }
        wait(&|| transfer.outcome().is_some());
        assert_eq!(transfer.outcome(), Some(Ok(())));
        assert_eq!(sink.take_data().unwrap(), data);
        assert_eq!(transfer.counters().decode_attempts, 3);
    }
}
