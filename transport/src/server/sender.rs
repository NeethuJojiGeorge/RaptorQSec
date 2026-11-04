//! Per-session sender thread.
//!
//! The sender keeps a window of encoded source blocks per transfer. Packets are produced one at
//! a time: a block is chosen uniformly at random (CSPRNG) among the blocks that still have
//! symbol budget, its next ESI is taken from the keyed [`SymbolOrder`], the symbol is generated
//! directly into the packet buffer, sealed with AES-GCM and appended to a segmentation-offload
//! batch. Pacing follows the [`RateController`].
//!
//! Each block is given a *budget*: the number of symbols the receiver is expected to need,
//! inflated for the estimated loss rate. When a block has used its budget it waits for
//! feedback; once feedback covers its last packet (or a tail-loss timeout expires) the budget is
//! topped up by the receiver-reported shortfall. Blocks leave the window when the receiver
//! reports them decoded, and new blocks are encoded on the rayon pool to refill the window.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, select};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use raptorq::SourceBlockEncoder;
use tokio::sync::mpsc::UnboundedSender;

use crate::crypto::{Direction, FeistelPrp, KeyRing, SessionSecrets, SymbolOrder, TAG_LEN};
use crate::layout::BlockLayout;
use crate::object::ObjectSource;
use crate::rate::{Pacer, RateConfig, RateController};
use crate::udp::{DataSocket, MAX_SEND_BATCH_BYTES};
use crate::wire::control::{DEFAULT_EARLY_PACKETS, SessionStats, TransferFeedback};
use crate::wire::packet::{
    DATA_PREFIX_LEN, DataPrefix, HEADER_LEN, Header, PacketType, data_packet_len, seal_packet,
};

const ESI_BATCH: usize = 32;
const IDLE_WAIT: Duration = Duration::from_millis(20);
const MIN_TAIL_TIMEOUT: Duration = Duration::from_millis(50);
/// Minimum time without progress of the receiver's `highest_pn` before tail-loss timeouts
/// may fire.
const RECEIVER_STALL: Duration = Duration::from_millis(20);
/// Per-`Stats` decay of the reordering estimate (half-life ≈ 35 messages ≈ 350 ms).
const REORDER_DECAY: f64 = 0.98;
/// Safety factor applied to the reordering estimate.
const REORDER_MARGIN: f64 = 1.25;

/// Tunables of the sender.
#[derive(Clone, Debug)]
pub struct SenderConfig {
    /// Maximum number of blocks of a transfer in flight (sent or being sent, not yet reported
    /// decoded). Blocks waiting for feedback need no encoder, so this is cheap; it should cover
    /// the bandwidth-delay product.
    pub window_blocks: usize,
    /// Maximum number of RaptorQ block encoders held in memory per session (each about
    /// `2·K·T` bytes). Encoders of blocks waiting for feedback are evicted when memory is
    /// needed and rebuilt if the block needs a top-up.
    pub max_encoded_blocks: usize,
    /// Each packet is drawn at random from the this many oldest blocks that still have symbol
    /// budget (0 = from all of them). Smaller values stagger block completions, so fewer
    /// blocks wait for feedback at the same time; larger values spread loss bursts over more
    /// blocks.
    pub interleave_blocks: usize,
    pub rate: RateConfig,
    /// Rounds of the ESI permutation.
    pub prp_rounds: u8,
    /// Extra symbols beyond K in a block's first budget.
    pub initial_extra_symbols: u32,
    /// Safety margin in standard deviations of the binomial loss model.
    pub budget_sigma: f64,
    /// Safety margin used once every block of a transfer has been scheduled: at the tail, a
    /// missing symbol delays completion by a round trip instead of being hidden by the window.
    pub tail_budget_sigma: f64,
    /// Fraction of the estimated loss rate added to the first budget of blocks in the bulk of
    /// a transfer (tail blocks and top-ups always use the full estimate).
    pub bulk_loss_factor: f64,
    /// Target probability that any block of a transfer's tail falls short and delays
    /// completion by a round trip; sets the tail margin (at least `tail_budget_sigma`).
    pub tail_miss_probability: f64,
    /// Most data packets of a transfer sent before the receiver's first feedback for it. Each
    /// session uses the smaller of this and the client's advertised `early_packets`.
    pub pre_feedback_packets: u64,
}

impl Default for SenderConfig {
    fn default() -> Self {
        SenderConfig {
            window_blocks: 128,
            max_encoded_blocks: 24,
            interleave_blocks: 8,
            rate: RateConfig::default(),
            prp_rounds: crate::crypto::DEFAULT_ROUNDS,
            // Decoding at exactly K symbols fails with probability ~1/256; the failed blocks
            // get a one-symbol top-up, which the window hides.
            initial_extra_symbols: 0,
            // No margin in the bulk: about half of the blocks need a small top-up, hidden by
            // the window. The tail, where a top-up round costs a round trip of completion
            // time, uses `tail_budget_sigma`.
            budget_sigma: 0.0,
            tail_budget_sigma: 2.0,
            bulk_loss_factor: 1.0,
            tail_miss_probability: 0.2,
            pre_feedback_packets: u64::from(DEFAULT_EARLY_PACKETS),
        }
    }
}

pub enum SenderCommand {
    /// The client's validated data-channel address.
    SetPeer(SocketAddr),
    AddTransfer(NewTransfer),
    Feedback {
        transfer_id: u32,
        feedback: TransferFeedback,
    },
    RemoveTransfer {
        transfer_id: u32,
    },
    Stats {
        stats: SessionStats,
        rtt: Duration,
    },
}

pub struct NewTransfer {
    pub transfer_id: u32,
    pub layout: BlockLayout,
    pub source: Arc<dyn ObjectSource>,
    pub max_rate_bps: Option<u64>,
    pub events: UnboundedSender<TransferEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferEvent {
    /// The receiver reported every block decoded; sending stopped.
    Completed { packets_sent: u64 },
    /// The transfer was removed on request before completion.
    Removed { packets_sent: u64 },
    /// The transfer failed (e.g. the object could not be read).
    Failed { message: String },
}

/// Handle to a session's sender thread; the thread exits when all handles are dropped.
pub struct SenderHandle {
    commands: Sender<SenderCommand>,
    _thread: JoinHandle<()>,
}

impl SenderHandle {
    pub fn spawn(
        session_id: u64,
        socket: Arc<DataSocket>,
        secrets: Arc<SessionSecrets>,
        next_pn: Arc<AtomicU64>,
        config: SenderConfig,
    ) -> std::io::Result<SenderHandle> {
        let (commands, command_rx) = crossbeam_channel::unbounded();
        let thread = std::thread::Builder::new()
            .name(format!("rqt-sender-{session_id:016x}"))
            .spawn(move || {
                SessionSender::new(session_id, socket, secrets, next_pn, config, command_rx).run();
            })?;
        Ok(SenderHandle {
            commands,
            _thread: thread,
        })
    }

    pub fn send(&self, command: SenderCommand) {
        let _ = self.commands.send(command);
    }
}

struct PreparedBlock {
    transfer_id: u32,
    block_id: u32,
    /// `true` if the encoder is rebuilt for a block already in the window.
    reencode: bool,
    result: Result<SourceBlockEncoder, String>,
}

struct ActiveBlock {
    transfer_id: u32,
    block_id: u32,
    source_symbols: u32,
    /// `None` while the block waits for feedback after its encoder was evicted.
    encoder: Option<SourceBlockEncoder>,
    /// A rebuilt encoder has been requested (queued or being built).
    awaiting_encoder: bool,
    order: SymbolOrder,
    /// Number of symbols sent so far (index into the symbol order).
    sequence: u64,
    /// Total number of symbols the block may send before waiting for feedback.
    budget: u64,
    /// Budget when the block entered the window (diagnostics).
    initial_budget: u64,
    /// Number of top-ups (diagnostics).
    top_ups: u32,
    /// The block is among the last of its transfer and uses the tail margins.
    tail: bool,
    last_pn: u64,
    last_send: Instant,
    /// Order in which the block entered the window; older blocks are sent first.
    admission: u64,
    sendable: bool,
    esi_buf: [u32; ESI_BATCH],
    esi_start: u64,
    esi_len: usize,
}

impl ActiveBlock {
    fn next_esi(&mut self, prp: &FeistelPrp) -> u32 {
        let offset = self.sequence.wrapping_sub(self.esi_start);
        if self.sequence < self.esi_start || offset >= self.esi_len as u64 {
            self.esi_start = self.sequence;
            self.order.fill(prp, self.sequence, &mut self.esi_buf);
            self.esi_len = ESI_BATCH;
            return self.esi_buf[0];
        }
        self.esi_buf[offset as usize]
    }
}

struct TransferState {
    layout: BlockLayout,
    source: Arc<dyn ObjectSource>,
    events: UnboundedSender<TransferEvent>,
    max_rate_bps: Option<u64>,
    packet_len: usize,
    next_prepare: u32,
    preparing: usize,
    slots: HashMap<u32, usize>,
    completed: Vec<u64>,
    completed_count: u32,
    acked_prefix: u32,
    /// Sequence number of the newest feedback processed (0: the receiver has not confirmed
    /// the transfer yet, so sending is limited to `pre_feedback_packets`).
    feedback_sequence: u64,
    /// Sending is paused until the first feedback arrives.
    paused: bool,
    /// Margin of tail budgets and tail top-ups (see `tail_sigma`).
    tail_sigma: f64,
    /// Highest `highest_pn` reported by feedback, and when it last increased.
    highest_seen: u64,
    highest_advanced: Instant,
    started: Instant,
    counters: TransferCounters,
    packets_sent: u64,
}

impl TransferState {
    /// `true` once every block has been scheduled, i.e. the window only drains from now on.
    fn in_tail(&self) -> bool {
        self.next_prepare >= self.layout.num_blocks
    }

    fn is_completed(&self, block: u32) -> bool {
        self.completed[(block / 64) as usize] & (1 << (block % 64)) != 0
    }

    fn mark_completed(&mut self, block: u32) -> bool {
        let word = &mut self.completed[(block / 64) as usize];
        let bit = 1u64 << (block % 64);
        if *word & bit != 0 {
            return false;
        }
        *word |= bit;
        self.completed_count += 1;
        true
    }
}

/// Extra time beyond the RTT before feedback reflects a block (feedback interval, decoding).
const FEEDBACK_SLACK: Duration = Duration::from_millis(20);

/// Number of final blocks of a transfer whose first budgets are sent within the last round
/// trip at `rate_bps` (plus the interleaved set): top-ups for these cannot overlap with other
/// blocks, so they get the tail margin.
fn tail_block_count(rate_bps: f64, rtt: Duration, block_bytes: usize, interleave: usize) -> u64 {
    let in_flight_bytes = rate_bps / 8.0 * (rtt + FEEDBACK_SLACK).as_secs_f64();
    let blocks = (in_flight_bytes / block_bytes.max(1) as f64).ceil() as u64;
    blocks + interleave.max(1) as u64
}

/// Safety margin (in standard deviations) for the tail: the transfer completes without an
/// extra round trip only if none of the `tail_blocks` falls short, so each block's shortfall
/// probability must be `miss_probability / tail_blocks` (normal approximation of the
/// binomial loss count). Never below `min_sigma`.
fn tail_sigma(tail_blocks: u64, miss_probability: f64, min_sigma: f64) -> f64 {
    let per_block = (miss_probability / tail_blocks.max(1) as f64).clamp(1e-9, 0.5);
    // Solve normal_cdf(sigma) = 1 - per_block by bisection.
    let (mut low, mut high) = (0.0f64, 8.0f64);
    for _ in 0..60 {
        let mid = (low + high) / 2.0;
        if 1.0 - crate::netem::normal_cdf(mid) > per_block {
            low = mid;
        } else {
            high = mid;
        }
    }
    high.max(min_sigma)
}

/// Number of symbols to send so that, with loss probability `loss`, at least `need + extra`
/// arrive with a margin of `sigma` standard deviations.
fn symbol_budget(need: u32, extra: u32, loss: f64, sigma: f64) -> u64 {
    let loss = loss.clamp(0.0, 0.9);
    let target = f64::from(need + extra);
    let symbols = (target + sigma * (target * loss).sqrt()) / (1.0 - loss);
    (symbols.ceil() as u64).max(u64::from(need + extra))
}

struct SessionSender {
    session_id: u64,
    socket: Arc<DataSocket>,
    keys: KeyRing,
    prp: FeistelPrp,
    next_pn: Arc<AtomicU64>,
    config: SenderConfig,
    commands: Receiver<SenderCommand>,
    prepared_tx: Sender<PreparedBlock>,
    prepared_rx: Receiver<PreparedBlock>,
    peer: Option<SocketAddr>,
    transfers: HashMap<u32, TransferState>,
    blocks: Vec<Option<ActiveBlock>>,
    free_slots: Vec<usize>,
    /// Blocks with remaining budget, ordered by admission.
    sendable: BTreeSet<(u64, usize)>,
    next_admission: u64,
    /// Blocks holding an encoder.
    encoded: usize,
    /// Encoders being built (new blocks and rebuilds).
    encoding: usize,
    /// New blocks being encoded.
    preparing_new: usize,
    /// Installed blocks that have not sent anything yet.
    unstarted: usize,
    /// Blocks that need their encoder rebuilt for a top-up, oldest first.
    reencode_queue: VecDeque<(u32, u32)>,
    rate: RateController,
    pacer: Pacer,
    rtt: Duration,
    /// Decaying maximum of the receiver-reported reordering distance, in packets.
    reorder_packets: f64,
    rng: StdRng,
    batch: Vec<u8>,
    batch_len: usize,
    batch_count: usize,
    batch_segment: usize,
    app_limited: bool,
    last_send_error: Option<Instant>,
    counters: SessionCounters,
}

impl SessionSender {
    fn new(
        session_id: u64,
        socket: Arc<DataSocket>,
        secrets: Arc<SessionSecrets>,
        next_pn: Arc<AtomicU64>,
        config: SenderConfig,
        commands: Receiver<SenderCommand>,
    ) -> SessionSender {
        let (prepared_tx, prepared_rx) = crossbeam_channel::unbounded();
        let now = Instant::now();
        SessionSender {
            session_id,
            socket,
            keys: KeyRing::new(secrets.clone(), Direction::ServerToClient),
            prp: FeistelPrp::new(
                &secrets.permutation_key(Direction::ServerToClient),
                config.prp_rounds,
            ),
            next_pn,
            rate: RateController::new(config.rate, now),
            config,
            commands,
            prepared_tx,
            prepared_rx,
            peer: None,
            transfers: HashMap::new(),
            blocks: Vec::new(),
            free_slots: Vec::new(),
            sendable: BTreeSet::new(),
            next_admission: 0,
            encoded: 0,
            encoding: 0,
            preparing_new: 0,
            unstarted: 0,
            reencode_queue: VecDeque::new(),
            pacer: Pacer::new(now),
            rtt: Duration::from_millis(100),
            reorder_packets: 0.0,
            rng: StdRng::from_os_rng(),
            batch: vec![0u8; MAX_SEND_BATCH_BYTES.max(usize::from(u16::MAX))],
            batch_len: 0,
            batch_count: 0,
            batch_segment: 0,
            app_limited: true,
            last_send_error: None,
            counters: SessionCounters::default(),
        }
    }

    fn run(mut self) {
        loop {
            if !self.drain_channels() {
                break;
            }
            self.schedule_preparation();

            if self.peer.is_none() || self.sendable.is_empty() {
                self.flush();
                self.app_limited = true;
                let started = Instant::now();
                if !self.wait(IDLE_WAIT) {
                    break;
                }
                if self.peer.is_some() && !self.transfers.is_empty() {
                    let idle = started.elapsed();
                    self.counters.idle += idle;
                    if self.transfers.values().all(TransferState::in_tail) {
                        self.counters.idle_tail += idle;
                    }
                }
                continue;
            }

            let slot = self.pick_sendable();
            let packet_len = {
                let block = self.blocks[slot].as_ref().expect("sendable slot is active");
                self.transfers[&block.transfer_id].packet_len
            };
            let rate = self.rate.rate_bps();
            self.pacer.refill(Instant::now(), rate);
            if !self.pacer.try_consume(packet_len) {
                self.flush();
                let wait = self.pacer.time_until(packet_len, rate);
                let started = Instant::now();
                if wait >= Duration::from_millis(2) {
                    if !self.wait(wait) {
                        break;
                    }
                } else {
                    std::thread::sleep(wait);
                }
                self.counters.paced += started.elapsed();
                continue;
            }
            self.emit(slot, packet_len);
        }
        self.flush();
    }

    /// Processes all queued commands and prepared blocks; returns `false` once the control
    /// side has dropped its handle.
    fn drain_channels(&mut self) -> bool {
        loop {
            match self.commands.try_recv() {
                Ok(command) => self.handle_command(command),
                Err(crossbeam_channel::TryRecvError::Empty) => break,
                Err(crossbeam_channel::TryRecvError::Disconnected) => return false,
            }
        }
        while let Ok(prepared) = self.prepared_rx.try_recv() {
            self.install_prepared(prepared);
        }
        true
    }

    /// Blocks until a command or prepared block arrives or `timeout` passes.
    fn wait(&mut self, timeout: Duration) -> bool {
        let commands = self.commands.clone();
        let prepared = self.prepared_rx.clone();
        select! {
            recv(commands) -> command => match command {
                Ok(command) => self.handle_command(command),
                Err(_) => return false,
            },
            recv(prepared) -> block => {
                if let Ok(block) = block {
                    self.install_prepared(block);
                }
            },
            default(timeout) => {},
        }
        true
    }

    fn handle_command(&mut self, command: SenderCommand) {
        match command {
            SenderCommand::SetPeer(peer) => {
                self.flush();
                self.peer = Some(peer);
            }
            SenderCommand::AddTransfer(transfer) => self.add_transfer(transfer),
            SenderCommand::Feedback {
                transfer_id,
                feedback,
            } => self.on_feedback(transfer_id, &feedback),
            SenderCommand::RemoveTransfer { transfer_id } => {
                if let Some(state) = self.remove_transfer(transfer_id) {
                    self.log_completion(transfer_id, &state);
                    let _ = state.events.send(TransferEvent::Removed {
                        packets_sent: state.packets_sent,
                    });
                }
            }
            SenderCommand::Stats { stats, rtt } => {
                self.rtt = rtt;
                self.reorder_packets =
                    (stats.reorder_distance as f64).max(self.reorder_packets * REORDER_DECAY);
                self.rate
                    .on_stats(Instant::now(), &stats, self.app_limited, rtt);
                self.app_limited = false;
            }
        }
    }

    fn add_transfer(&mut self, transfer: NewTransfer) {
        let layout = transfer.layout;
        if layout.num_blocks == 0 {
            let _ = transfer
                .events
                .send(TransferEvent::Completed { packets_sent: 0 });
            return;
        }
        self.transfers.insert(
            transfer.transfer_id,
            TransferState {
                layout,
                source: transfer.source,
                events: transfer.events,
                max_rate_bps: transfer.max_rate_bps,
                packet_len: data_packet_len(layout.symbol_size),
                next_prepare: 0,
                preparing: 0,
                slots: HashMap::new(),
                completed: vec![0; layout.num_blocks.div_ceil(64) as usize],
                completed_count: 0,
                acked_prefix: 0,
                feedback_sequence: 0,
                paused: false,
                tail_sigma: self.config.tail_budget_sigma,
                highest_seen: 0,
                highest_advanced: Instant::now(),
                started: Instant::now(),
                counters: TransferCounters {
                    session_idle_at_start: self.counters.idle,
                    session_idle_tail_at_start: self.counters.idle_tail,
                    session_paced_at_start: self.counters.paced,
                    ..TransferCounters::default()
                },
                packets_sent: 0,
            },
        );
        self.update_rate_cap();
    }

    fn remove_transfer(&mut self, transfer_id: u32) -> Option<TransferState> {
        let state = self.transfers.remove(&transfer_id)?;
        for &slot in state.slots.values() {
            self.release_slot(slot);
        }
        self.update_rate_cap();
        Some(state)
    }

    fn update_rate_cap(&mut self) {
        let cap = self
            .transfers
            .values()
            .filter_map(|transfer| transfer.max_rate_bps)
            .min();
        self.rate.set_cap(cap);
    }

    /// Number of new blocks to keep encoded ahead of sending.
    fn prefetch_blocks(&self) -> usize {
        match self.config.interleave_blocks {
            0 => (self.config.max_encoded_blocks / 2).max(1),
            interleave => interleave,
        }
    }

    /// Ensures an encoder can be built within `max_encoded_blocks`, evicting the encoder of a
    /// block that waits for feedback if necessary.
    fn make_encoder_room(&mut self) -> bool {
        if self.encoded + self.encoding < self.config.max_encoded_blocks.max(1) {
            return true;
        }
        // Evict the most recently finished waiting block: blocks still waiting long after
        // their last packet are the likeliest to need a top-up soon.
        let victim = self
            .blocks
            .iter()
            .enumerate()
            .filter_map(|(slot, block)| block.as_ref().map(|block| (slot, block)))
            .filter(|(_, block)| {
                block.encoder.is_some() && !block.sendable && block.sequence >= block.budget
            })
            .max_by_key(|(_, block)| block.last_send)
            .map(|(slot, _)| slot);
        let Some(slot) = victim else {
            return false;
        };
        self.blocks[slot]
            .as_mut()
            .expect("victim is active")
            .encoder = None;
        self.encoded -= 1;
        true
    }

    fn spawn_encode(&mut self, transfer_id: u32, block_id: u32, reencode: bool) {
        let transfer = &self.transfers[&transfer_id];
        let source = transfer.source.clone();
        let layout = transfer.layout;
        let done = self.prepared_tx.clone();
        self.encoding += 1;
        rayon::spawn(move || {
            let result = encode_block(source.as_ref(), &layout, block_id);
            let _ = done.send(PreparedBlock {
                transfer_id,
                block_id,
                reencode,
                result,
            });
        });
    }

    fn schedule_preparation(&mut self) {
        // Rebuild encoders for top-ups first: those blocks are the oldest in the window.
        while let Some(&(transfer_id, block_id)) = self.reencode_queue.front() {
            let still_needed = self
                .transfers
                .get(&transfer_id)
                .and_then(|transfer| transfer.slots.get(&block_id))
                .is_some();
            if still_needed {
                if !self.make_encoder_room() {
                    return;
                }
                self.spawn_encode(transfer_id, block_id, true);
            }
            self.reencode_queue.pop_front();
        }

        let window = self.config.window_blocks.max(1);
        let prefetch = self.prefetch_blocks();
        let transfer_ids: Vec<u32> = self.transfers.keys().copied().collect();
        for transfer_id in transfer_ids {
            loop {
                let transfer = &self.transfers[&transfer_id];
                if transfer.slots.len() + transfer.preparing >= window
                    || transfer.next_prepare >= transfer.layout.num_blocks
                    || self.unstarted + self.preparing_new >= prefetch
                {
                    break;
                }
                let block_id = transfer.next_prepare;
                if transfer.is_completed(block_id) {
                    self.transfers
                        .get_mut(&transfer_id)
                        .expect("transfer exists")
                        .next_prepare += 1;
                    continue;
                }
                if !self.make_encoder_room() {
                    return;
                }
                let transfer = self
                    .transfers
                    .get_mut(&transfer_id)
                    .expect("transfer exists");
                transfer.next_prepare += 1;
                transfer.preparing += 1;
                self.preparing_new += 1;
                self.spawn_encode(transfer_id, block_id, false);
            }
        }
    }

    fn install_prepared(&mut self, prepared: PreparedBlock) {
        self.encoding -= 1;
        if !prepared.reencode {
            self.preparing_new -= 1;
        }
        let Some(transfer) = self.transfers.get_mut(&prepared.transfer_id) else {
            return;
        };
        if !prepared.reencode {
            transfer.preparing -= 1;
        }
        let encoder = match prepared.result {
            Ok(encoder) => encoder,
            Err(message) => {
                tracing::warn!(transfer = prepared.transfer_id, "{message}");
                if let Some(state) = self.remove_transfer(prepared.transfer_id) {
                    let _ = state.events.send(TransferEvent::Failed { message });
                }
                return;
            }
        };
        if transfer.is_completed(prepared.block_id) {
            return;
        }
        if prepared.reencode {
            let Some(&slot) = transfer.slots.get(&prepared.block_id) else {
                return;
            };
            let block = self.blocks[slot].as_mut().expect("active slot");
            block.awaiting_encoder = false;
            if block.encoder.is_none() {
                block.encoder = Some(encoder);
                self.encoded += 1;
            }
            if block.sequence < block.budget {
                self.add_sendable(slot);
            }
            return;
        }
        let source_symbols = transfer.layout.block_symbols(prepared.block_id);
        // Blocks sent in the last round trip of a transfer cannot have their top-ups hidden by
        // later blocks: a shortfall there delays completion by a round trip. They get the tail
        // margin; blocks before them rely on top-ups.
        let tail_blocks = tail_block_count(
            self.rate.rate_bps(),
            self.rtt,
            transfer.layout.padded_block_len(prepared.block_id),
            self.config.interleave_blocks,
        );
        let tail = transfer.in_tail()
            || u64::from(prepared.block_id) + tail_blocks >= u64::from(transfer.layout.num_blocks);
        transfer.tail_sigma = tail_sigma(
            tail_blocks.min(u64::from(transfer.layout.num_blocks)),
            self.config.tail_miss_probability,
            self.config.tail_budget_sigma,
        );
        let (sigma, loss) = if tail {
            (transfer.tail_sigma, self.rate.loss_estimate())
        } else {
            (
                self.config.budget_sigma,
                self.rate.loss_estimate() * self.config.bulk_loss_factor,
            )
        };
        let budget = symbol_budget(
            source_symbols,
            self.config.initial_extra_symbols,
            loss,
            sigma,
        );
        let block = ActiveBlock {
            transfer_id: prepared.transfer_id,
            block_id: prepared.block_id,
            source_symbols,
            encoder: Some(encoder),
            awaiting_encoder: false,
            order: SymbolOrder::new(prepared.transfer_id, prepared.block_id, source_symbols),
            sequence: 0,
            budget,
            initial_budget: budget,
            top_ups: 0,
            tail,
            last_pn: 0,
            last_send: Instant::now(),
            admission: self.next_admission,
            sendable: false,
            esi_buf: [0; ESI_BATCH],
            esi_start: 0,
            esi_len: 0,
        };
        let slot = match self.free_slots.pop() {
            Some(slot) => {
                self.blocks[slot] = Some(block);
                slot
            }
            None => {
                self.blocks.push(Some(block));
                self.blocks.len() - 1
            }
        };
        transfer.slots.insert(prepared.block_id, slot);
        self.next_admission += 1;
        self.encoded += 1;
        self.unstarted += 1;
        self.add_sendable(slot);
    }

    /// Picks the block of the next packet: uniformly at random (CSPRNG) among the
    /// `interleave_blocks` oldest blocks with remaining budget.
    fn pick_sendable(&mut self) -> usize {
        let candidates = match self.config.interleave_blocks {
            0 => self.sendable.len(),
            limit => limit.min(self.sendable.len()),
        };
        let index = self.rng.random_range(0..candidates);
        self.sendable
            .iter()
            .nth(index)
            .map(|&(_, slot)| slot)
            .expect("index below the number of sendable blocks")
    }

    fn add_sendable(&mut self, slot: usize) {
        let block = self.blocks[slot].as_mut().expect("active slot");
        if self
            .transfers
            .get(&block.transfer_id)
            .is_some_and(|transfer| transfer.paused)
        {
            return;
        }
        if !block.sendable {
            block.sendable = true;
            self.sendable.insert((block.admission, slot));
        }
    }

    fn remove_sendable(&mut self, slot: usize) {
        let Some(block) = self.blocks[slot].as_mut() else {
            return;
        };
        if block.sendable {
            block.sendable = false;
            self.sendable.remove(&(block.admission, slot));
        }
    }

    fn release_slot(&mut self, slot: usize) {
        self.remove_sendable(slot);
        if let Some(block) = self.blocks[slot].take()
            && block.encoder.is_some()
        {
            self.encoded -= 1;
            if block.sequence == 0 {
                self.unstarted -= 1;
            }
        }
        self.free_slots.push(slot);
    }

    fn on_feedback(&mut self, transfer_id: u32, feedback: &TransferFeedback) {
        let Some(transfer) = self.transfers.get_mut(&transfer_id) else {
            return;
        };
        // Datagrams may arrive reordered or duplicated: only act on newer snapshots.
        if feedback.sequence <= transfer.feedback_sequence {
            return;
        }
        transfer.feedback_sequence = feedback.sequence;
        if feedback.highest_pn > transfer.highest_seen {
            transfer.highest_seen = feedback.highest_pn;
            transfer.highest_advanced = Instant::now();
        }
        if transfer.paused {
            transfer.paused = false;
            tracing::debug!(
                transfer_id,
                after_ms = transfer.started.elapsed().as_millis() as u64,
                "first feedback, resuming"
            );
            let slots: Vec<usize> = transfer.slots.values().copied().collect();
            for slot in slots {
                let block = self.blocks[slot].as_ref().expect("active slot");
                if block.encoder.is_some() && block.sequence < block.budget {
                    self.add_sendable(slot);
                }
            }
        }
        let Some(transfer) = self.transfers.get_mut(&transfer_id) else {
            return;
        };
        let num_blocks = transfer.layout.num_blocks;
        let mut decoded = Vec::new();
        let prefix = feedback.completed_prefix.min(num_blocks);
        while transfer.acked_prefix < prefix {
            decoded.push(transfer.acked_prefix);
            transfer.acked_prefix += 1;
        }
        decoded.extend(
            feedback
                .completed
                .iter()
                .copied()
                .filter(|&b| b < num_blocks),
        );

        for block_id in decoded {
            let Some(transfer) = self.transfers.get_mut(&transfer_id) else {
                return;
            };
            if !transfer.mark_completed(block_id) {
                continue;
            }
            if let Some(slot) = transfer.slots.remove(&block_id) {
                if let Some(block) = self.blocks[slot].as_ref() {
                    tracing::trace!(
                        transfer_id,
                        block = block_id,
                        source_symbols = block.source_symbols,
                        initial_budget = block.initial_budget,
                        sent = block.sequence,
                        top_ups = block.top_ups,
                        "block send record"
                    );
                }
                self.release_slot(slot);
            }
            let transfer = &self.transfers[&transfer_id];
            if transfer.completed_count == transfer.layout.num_blocks {
                let state = self.remove_transfer(transfer_id).expect("transfer exists");
                self.log_completion(transfer_id, &state);
                let _ = state.events.send(TransferEvent::Completed {
                    packets_sent: state.packets_sent,
                });
                return;
            }
        }

        let Some(transfer) = self.transfers.get(&transfer_id) else {
            return;
        };
        let now = Instant::now();
        let tail_timeout = (self.rtt * 2 + Duration::from_millis(20)).max(MIN_TAIL_TIMEOUT);
        // The timeout recovers blocks whose last packets were lost when nothing sent later
        // arrives to cover them. A receiver whose `highest_pn` still advances is merely behind
        // (busy, or reordering): its snapshot undercounts symbols that are about to be
        // processed, and topping up from it would resend them.
        let receiver_stalled =
            now.duration_since(transfer.highest_advanced) > (self.rtt / 4).max(RECEIVER_STALL);
        // Packets sent before `highest_pn` may still be in flight on a reordering path; only
        // trust the receiver's count once feedback is this many packets past the block's last.
        let reorder_packets = self.reorder_packets.max(feedback.reorder_distance as f64);
        let reorder_margin = (reorder_packets * REORDER_MARGIN).ceil() as u64;
        let needs: HashMap<u32, u32> = feedback
            .progress
            .iter()
            .map(|progress| (progress.block, progress.need))
            .collect();
        let mut top_ups = Vec::new();
        for (&block_id, &slot) in &transfer.slots {
            let block = self.blocks[slot].as_ref().expect("active slot");
            let waiting = block.sequence >= block.budget;
            let accounted = block.last_pn.saturating_add(reorder_margin) <= feedback.highest_pn
                || (receiver_stalled && now.duration_since(block.last_send) > tail_timeout);
            if waiting && accounted {
                let need = needs
                    .get(&block_id)
                    .copied()
                    .unwrap_or(block.source_symbols);
                if need > 0 {
                    let by_timeout =
                        block.last_pn.saturating_add(reorder_margin) > feedback.highest_pn;
                    top_ups.push((slot, need, by_timeout));
                }
            }
        }
        let loss = self.rate.loss_estimate();
        let transfer_in_tail = transfer.in_tail();
        let transfer_tail_sigma = transfer.tail_sigma;
        for (slot, need, by_timeout) in top_ups {
            let block = self.blocks[slot].as_mut().expect("active slot");
            let sigma = if block.tail || transfer_in_tail {
                transfer_tail_sigma
            } else {
                self.config.budget_sigma
            };
            let extra = symbol_budget(need, 1, loss, sigma);
            block.budget = block.sequence + extra;
            block.top_ups += 1;
            if block.encoder.is_some() {
                self.add_sendable(slot);
            } else if !block.awaiting_encoder {
                block.awaiting_encoder = true;
                self.reencode_queue
                    .push_back((block.transfer_id, block.block_id));
            }
            if let Some(transfer) = self.transfers.get_mut(&transfer_id) {
                transfer.counters.top_ups += 1;
                transfer.counters.timeout_top_ups += u32::from(by_timeout);
                transfer.counters.top_up_symbols += extra;
            }
        }
    }

    fn log_completion(&self, transfer_id: u32, state: &TransferState) {
        let counters = &state.counters;
        tracing::debug!(
            transfer_id,
            elapsed_ms = state.started.elapsed().as_millis() as u64,
            packets_sent = state.packets_sent,
            blocks = state.layout.num_blocks,
            completed_blocks = state.completed_count,
            feedback_sequence = state.feedback_sequence,
            top_ups = counters.top_ups,
            timeout_top_ups = counters.timeout_top_ups,
            top_up_symbols = counters.top_up_symbols,
            idle_ms = (self
                .counters
                .idle
                .saturating_sub(counters.session_idle_at_start))
            .as_millis() as u64,
            idle_tail_ms = (self
                .counters
                .idle_tail
                .saturating_sub(counters.session_idle_tail_at_start))
            .as_millis() as u64,
            paced_ms = (self
                .counters
                .paced
                .saturating_sub(counters.session_paced_at_start))
            .as_millis() as u64,
            rate_mbps = (self.rate.rate_bps() / 1e6) as u64,
            loss_estimate = format_args!("{:.4}", self.rate.loss_estimate()),
            rtt_ms = self.rtt.as_secs_f64() * 1e3,
            reorder_packets = self.reorder_packets,
            "transfer sender statistics"
        );
    }
}

/// Session-level time accounting of the sender loop.
#[derive(Default)]
struct SessionCounters {
    /// Time spent with data to send but every block waiting for feedback.
    idle: Duration,
    /// Part of `idle` while every transfer was in its tail (all blocks scheduled).
    idle_tail: Duration,
    /// Time spent waiting for the pacer.
    paced: Duration,
}

/// Per-transfer statistics, logged at debug level when the transfer completes.
#[derive(Default)]
struct TransferCounters {
    top_ups: u32,
    timeout_top_ups: u32,
    top_up_symbols: u64,
    session_idle_at_start: Duration,
    session_idle_tail_at_start: Duration,
    session_paced_at_start: Duration,
}

impl SessionSender {
    /// Builds one data packet for the block in `slot` and appends it to the send batch.
    fn emit(&mut self, slot: usize, packet_len: usize) {
        if self.batch_len > 0
            && (self.batch_segment != packet_len
                || self.batch_len + packet_len > MAX_SEND_BATCH_BYTES
                || self.batch_count >= self.socket.max_segments())
        {
            self.flush();
        }
        let now = Instant::now();
        let packet_number = self.next_pn.fetch_add(1, Ordering::Relaxed);
        let block = self.blocks[slot].as_mut().expect("sendable slot is active");
        let esi = block.next_esi(&self.prp);

        let packet = &mut self.batch[self.batch_len..self.batch_len + packet_len];
        DataPrefix {
            transfer_id: block.transfer_id,
            block_id: block.block_id,
            esi,
        }
        .encode(&mut packet[HEADER_LEN..]);
        block
            .encoder
            .as_ref()
            .expect("sendable blocks hold an encoder")
            .encode_symbol_into(
                esi,
                &mut packet[HEADER_LEN + DATA_PREFIX_LEN..packet_len - TAG_LEN],
            );
        let header = Header {
            packet_type: PacketType::Data,
            session_id: self.session_id,
            packet_number,
        };
        seal_packet(&mut self.keys, &header, packet);

        self.batch_len += packet_len;
        self.batch_count += 1;
        self.batch_segment = packet_len;

        block.sequence += 1;
        block.last_pn = packet_number;
        block.last_send = now;
        let exhausted = block.sequence >= block.budget;
        let first_packet = block.sequence == 1;
        let transfer_id = block.transfer_id;
        if first_packet {
            self.unstarted -= 1;
        }
        let mut pause = false;
        if let Some(transfer) = self.transfers.get_mut(&transfer_id) {
            transfer.packets_sent += 1;
            if transfer.feedback_sequence == 0
                && transfer.packets_sent >= self.config.pre_feedback_packets
                && !transfer.paused
            {
                // The receiver has not confirmed the transfer (e.g. `Accept` was delayed by
                // loss); more data could overflow its buffer for unregistered transfers.
                transfer.paused = true;
                tracing::debug!(
                    transfer_id,
                    packets_sent = transfer.packets_sent,
                    after_ms = transfer.started.elapsed().as_millis() as u64,
                    "no feedback yet, pausing"
                );
                pause = true;
            }
        }
        if exhausted {
            self.remove_sendable(slot);
        }
        if pause {
            let slots: Vec<usize> = self.transfers[&transfer_id]
                .slots
                .values()
                .copied()
                .collect();
            for slot in slots {
                self.remove_sendable(slot);
            }
        }
        if self.batch_count >= self.socket.max_segments()
            || self.batch_len + packet_len > MAX_SEND_BATCH_BYTES
        {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.batch_len == 0 {
            return;
        }
        if let Some(peer) = self.peer
            && let Err(error) =
                self.socket
                    .send(peer, &self.batch[..self.batch_len], self.batch_segment)
        {
            let now = Instant::now();
            if self
                .last_send_error
                .is_none_or(|last| now.duration_since(last) > Duration::from_secs(5))
            {
                tracing::warn!(
                    session = self.session_id,
                    "data channel send failed: {error}"
                );
                self.last_send_error = Some(now);
            }
        }
        self.batch_len = 0;
        self.batch_count = 0;
    }
}

/// Reads and RaptorQ-encodes one source block.
fn encode_block(
    source: &dyn ObjectSource,
    layout: &BlockLayout,
    block_id: u32,
) -> Result<SourceBlockEncoder, String> {
    let mut data = vec![0u8; layout.padded_block_len(block_id)];
    let len = layout.block_data_len(block_id);
    source
        .read_at(layout.block_offset(block_id), &mut data[..len])
        .map_err(|e| format!("reading block {block_id} failed: {e}"))?;
    Ok(SourceBlockEncoder::new(0, &layout.block_oti(), &data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_covers_one_round_trip_of_blocks() {
        // 3.2 Gbit/s for 120 ms is 48 MB, i.e. 35 blocks of ~1.38 MB, plus 8 interleaved.
        let blocks = tail_block_count(3.2e9, Duration::from_millis(100), 1_384_448, 8);
        assert_eq!(blocks, 35 + 8);
        assert_eq!(tail_block_count(0.0, Duration::ZERO, 1, 0), 1);
    }

    #[test]
    fn tail_margin_grows_with_the_number_of_tail_blocks() {
        // One block: 5% miss probability -> about 1.645 sigma, raised to the minimum.
        assert!((tail_sigma(1, 0.05, 0.0) - 1.645).abs() < 0.01);
        assert_eq!(tail_sigma(1, 0.05, 2.0), 2.0);
        // 43 blocks: per block 0.116% -> about 3.05 sigma.
        let sigma = tail_sigma(43, 0.05, 2.0);
        assert!((sigma - 3.05).abs() < 0.02, "sigma {sigma}");
        assert!(tail_sigma(1000, 0.05, 2.0) > sigma);
    }

    #[test]
    fn budgets_cover_loss() {
        assert_eq!(symbol_budget(1000, 2, 0.0, 1.0), 1002);
        let budget = symbol_budget(1000, 2, 0.1, 1.0);
        let expected_received = budget as f64 * 0.9;
        let sd = (budget as f64 * 0.9 * 0.1).sqrt();
        assert!(expected_received - sd >= 1001.0, "budget {budget}");
        assert!(budget < 1200);
        assert!(symbol_budget(1, 1, 0.99, 1.0) >= 2);
        assert!(symbol_budget(1000, 0, 0.5, 0.0) >= 2000);
    }
}
