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

use super::dispersion::LossDispersion;
use crate::crypto::{Direction, FeistelPrp, KeyRing, SessionSecrets, SymbolOrder, TAG_LEN};
use crate::layout::BlockLayout;
use crate::object::ObjectSource;
use crate::rate::{Pacer, RateConfig, RateController};
use crate::udp::{DataSocket, MAX_SEND_BATCH_BYTES};
use crate::util::ThreadUsage;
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
/// Consecutive tail-loss timeouts without progress of the receiver double the timeout, up to
/// this many times (as TCP backs off its retransmission timeout).
const MAX_TIMEOUT_BACKOFF: u32 = 4;
/// A transfer without any feedback for `max(this, 4 RTT)` stops sending until feedback
/// arrives again (feedback normally arrives every 10 ms).
const MIN_FEEDBACK_PAUSE: Duration = Duration::from_secs(1);
/// Interval of the liveness checks of `check_liveness`.
const LIVENESS_CHECK_INTERVAL: Duration = Duration::from_millis(50);
/// Per-`Stats` decay of the reordering estimate (half-life ≈ 35 messages ≈ 350 ms).
const REORDER_DECAY: f64 = 0.98;
/// Safety factor applied to the reordering estimate.
const REORDER_MARGIN: f64 = 1.25;

/// Tunables of the sender.
#[derive(Clone, Debug)]
pub struct SenderConfig {
    /// Maximum number of blocks of a transfer in flight (sent or being sent, not yet reported
    /// decoded). Blocks waiting for feedback need no encoder, so this is cheap; it should cover
    /// the bandwidth-delay product. New blocks also start at most two windows past the
    /// receiver's oldest incomplete block (see `within_run_ahead`).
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
    /// Scale tail margins by the measured spread of per-block losses relative to independent
    /// loss (see `dispersion.rs`), so bursty loss gets proportionally larger margins.
    pub tail_dispersion: bool,
    /// Upper bound of the tail margin added by `tail_dispersion`, as a fraction of the block's
    /// source symbols beyond the loss-compensated budget (the binomial margin is never cut).
    pub tail_max_margin: f64,
    /// Most data packets of a transfer sent before the receiver's first feedback for it. Each
    /// session uses the smaller of this and the client's advertised `early_packets`.
    pub pre_feedback_packets: u64,
    /// A transfer fails when the client has sent no feedback for it for this long, or when
    /// its feedback has shown no new data arriving for this long while the sender sends.
    pub feedback_timeout: Duration,
}

impl Default for SenderConfig {
    fn default() -> Self {
        SenderConfig {
            // ~177 MB of 256-symbol blocks in flight (the same as 128 blocks of 1024 symbols,
            // the earlier default): scale it with the block size.
            window_blocks: 512,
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
            tail_miss_probability: 0.001,
            tail_dispersion: true,
            tail_max_margin: 0.1,
            pre_feedback_packets: u64::from(DEFAULT_EARLY_PACKETS),
            feedback_timeout: Duration::from_secs(10),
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
    /// The losses of the block's first budget have been recorded in `dispersion`.
    observed: bool,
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
    /// Sending is paused until the next new feedback arrives (none received yet beyond the
    /// pre-feedback limit, or none for a while).
    paused: bool,
    /// Binomial margin of tail budgets and tail top-ups (see `tail_sigma`), and the factor
    /// scaling it for the measured loss spread (see `tail_budget`).
    tail_sigma: f64,
    tail_spread: f64,
    /// A block with the tail margin has been installed: the transfer is in its last round trip
    /// of sending, and top-ups from now on get the tail margin too (a second round for a block
    /// just before the tail would end after the transfer's last packet).
    tail_started: bool,
    /// Highest `highest_pn` reported by feedback, and when it last increased.
    highest_seen: u64,
    highest_advanced: Instant,
    /// When any feedback for the transfer last arrived (or the transfer started).
    last_heard: Instant,
    /// When the first packet was sent after feedback last showed `highest_pn` advancing
    /// (`None` if none was sent since): data the receiver has not reported since then.
    unreported_since: Option<Instant>,
    /// Consecutive tail-loss timeout rounds without progress of `highest_pn`.
    timeout_rounds: u32,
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

/// Time after a waiting block's last packet before it is topped up although feedback does not
/// cover that packet yet (the packet and everything after it may have been lost), doubled for
/// every consecutive timeout round without progress of the receiver.
fn tail_loss_timeout(rtt: Duration, timeout_rounds: u32) -> Duration {
    let base = (rtt * 2 + Duration::from_millis(20)).max(MIN_TAIL_TIMEOUT);
    base * (1u32 << timeout_rounds.min(MAX_TIMEOUT_BACKOFF))
}

#[derive(Debug, PartialEq, Eq)]
enum Liveness {
    Alive,
    /// No feedback for a while: stop sending until feedback arrives again.
    Silent,
    /// Unresponsive for `feedback_timeout`: give up the transfer.
    Dead(&'static str),
}

/// Judges a transfer from when its feedback last arrived and since when it has sent data the
/// feedback does not report. Feedback normally arrives every 10 ms, so single lost snapshots
/// are irrelevant; a pause only follows `max(1 s, 4 RTT)` of silence. Unreported data does not
/// pause the sender (tail-loss timeouts back off instead), but the transfer fails once data
/// sent `timeout` ago is still unreported while feedback keeps arriving: the data path is
/// broken while the control channel works. Time without anything to send (e.g. a slow object
/// source) does not count.
fn transfer_liveness(
    now: Instant,
    last_heard: Instant,
    unreported_since: Option<Instant>,
    rtt: Duration,
    timeout: Duration,
) -> Liveness {
    let silence = now.saturating_duration_since(last_heard);
    if silence > timeout {
        return Liveness::Dead("no feedback from the client");
    }
    // Without feedback the sender cannot tell whether data arrives: wait for the silence
    // verdict. (Data unreported since just before an uplink outage, e.g. while the client was
    // briefly busy, otherwise produced "no data arriving" for what was lost feedback.)
    if silence > (rtt * 4).max(MIN_FEEDBACK_PAUSE).min(timeout) {
        return Liveness::Silent;
    }
    if unreported_since.is_some_and(|since| now.saturating_duration_since(since) > timeout) {
        return Liveness::Dead("no data arriving at the client");
    }
    Liveness::Alive
}

/// Extra time beyond the RTT before feedback reflects a block (feedback interval, decoding).
const FEEDBACK_SLACK: Duration = Duration::from_millis(20);

/// Number of final blocks of a transfer whose first budgets are sent within the last round
/// trip at `rate_bps` (plus the interleaved set): top-ups for these cannot overlap with other
/// blocks, so they get the tail margin. `block_wire_bytes` is what sending one block's first
/// budget takes (packets, not source bytes), and `rate_bps` should be what the sender
/// achieves ([`SendSpeed`]): with the pacing rate (up to `--max-rate` while the sender's CPU is
/// the limit) and source bytes, 256-symbol blocks at 100 ms RTT got the tail margin on 37–58%
/// of each transfer instead of about a quarter, and that margin made up most of the symbols
/// beyond K (3.3–5.6% of 4.0–6.1% at 10% loss).
fn tail_block_count(rate_bps: f64, rtt: Duration, block_wire_bytes: f64, interleave: usize) -> u64 {
    let in_flight_bytes = rate_bps / 8.0 * (rtt + FEEDBACK_SLACK).as_secs_f64();
    let blocks = (in_flight_bytes / block_wire_bytes.max(1.0)).ceil() as u64;
    blocks + interleave.max(1) as u64
}

/// Minimum busy time between samples of [`SendSpeed`].
const SEND_SPEED_SLOT: Duration = Duration::from_millis(10);
/// Samples of [`SendSpeed`] kept: the speed covers at least the last ~160 ms of busy time.
const SEND_SPEED_SLOTS: usize = 16;

/// The sender's own sending speed: packets sent per second of the time it spent sending or
/// waiting for the pacer, over its last [`SEND_SPEED_SLOTS`] samples at least
/// [`SEND_SPEED_SLOT`] of such time apart. Time with nothing to send (idle) does not count, so
/// the speed carries over from one transfer to the next. It equals the pacing rate while the
/// pacer is the limit and is lower when the sender's CPU is. Samples are taken when a block's
/// budget is set ([`SendSpeed::sample`]), from the packet-number counter, so sending a packet
/// costs nothing extra (an update per packet went with ~5% more sender CPU per packet on
/// Linux, diag23, by a cause not pinned down).
struct SendSpeed {
    /// (packets sent, busy time) at samples, oldest first.
    samples: VecDeque<(u64, Duration)>,
    /// Busy time before the current busy stretch.
    busy: Duration,
    /// Start of the current busy stretch, `None` while idle.
    busy_since: Option<Instant>,
    /// The latest speed, bits per second.
    last_bps: Option<f64>,
}

impl SendSpeed {
    fn new() -> SendSpeed {
        SendSpeed {
            samples: VecDeque::with_capacity(SEND_SPEED_SLOTS + 1),
            busy: Duration::ZERO,
            busy_since: None,
            last_bps: None,
        }
    }

    /// The sender has something to send again from `now` on.
    fn resume(&mut self, now: Instant) {
        self.busy_since.get_or_insert(now);
    }

    /// The sender has nothing to send from `now` on.
    fn pause(&mut self, now: Instant) {
        if let Some(since) = self.busy_since.take() {
            self.busy += now.saturating_duration_since(since);
        }
    }

    fn busy_until(&self, now: Instant) -> Duration {
        self.busy
            + self
                .busy_since
                .map_or(Duration::ZERO, |since| now.saturating_duration_since(since))
    }

    /// Records that `packets` packets (of `packet_len` bytes) have been sent so far, and returns
    /// the speed in bits per second once two samples' worth of busy time has been measured.
    fn sample(&mut self, now: Instant, packets: u64, packet_len: usize) -> Option<f64> {
        let busy = self.busy_until(now);
        if self
            .samples
            .back()
            .is_none_or(|&(_, at)| busy >= at + SEND_SPEED_SLOT)
        {
            if self.samples.len() > SEND_SPEED_SLOTS {
                self.samples.pop_front();
            }
            self.samples.push_back((packets, busy));
        }
        let &(first_packets, first_busy) = self.samples.front()?;
        let span = busy.saturating_sub(first_busy);
        if span >= SEND_SPEED_SLOT * 2 {
            let bits = packets.saturating_sub(first_packets) as f64 * packet_len as f64 * 8.0;
            self.last_bps = Some(bits / span.as_secs_f64());
        }
        self.last_bps
    }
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

/// Budget of a tail block or tail top-up: `sigma` standard deviations of binomial loss scaled
/// by `spread` (the measured loss spread relative to binomial). The scaling adds a margin of at
/// most `max_margin × source_symbols` symbols beyond the loss-compensated budget; the binomial
/// margin itself is never cut.
fn tail_budget(
    need: u32,
    source_symbols: u32,
    extra: u32,
    loss: f64,
    sigma: f64,
    spread: f64,
    max_margin: f64,
) -> u64 {
    let binomial = symbol_budget(need, extra, loss, sigma);
    let cap = binomial.max(
        symbol_budget(need, extra, loss, 0.0)
            + (max_margin.max(0.0) * f64::from(source_symbols)).ceil() as u64,
    );
    symbol_budget(need, extra, loss, sigma * spread.max(1.0)).min(cap)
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
    next_liveness_check: Instant,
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
    /// Spread of per-block losses relative to binomial, over the session's bulk blocks.
    dispersion: LossDispersion,
    rng: StdRng,
    batch: Vec<u8>,
    batch_len: usize,
    batch_count: usize,
    batch_segment: usize,
    app_limited: bool,
    last_send_error: Option<Instant>,
    counters: SessionCounters,
    /// What the sender achieves while it has something to send (sizes the tail).
    send_speed: SendSpeed,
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
            next_liveness_check: now,
            encoded: 0,
            encoding: 0,
            preparing_new: 0,
            unstarted: 0,
            reencode_queue: VecDeque::new(),
            pacer: Pacer::new(now),
            rtt: Duration::from_millis(100),
            reorder_packets: 0.0,
            dispersion: LossDispersion::new(),
            rng: StdRng::from_os_rng(),
            batch: vec![0u8; MAX_SEND_BATCH_BYTES.max(usize::from(u16::MAX))],
            batch_len: 0,
            batch_count: 0,
            batch_segment: 0,
            app_limited: true,
            last_send_error: None,
            counters: SessionCounters::default(),
            send_speed: SendSpeed::new(),
        }
    }

    fn run(mut self) {
        loop {
            if !self.drain_channels() {
                break;
            }
            self.check_liveness();
            self.schedule_preparation();

            if self.peer.is_none() || self.sendable.is_empty() {
                self.flush();
                self.app_limited = true;
                let started = Instant::now();
                self.send_speed.pause(started);
                if !self.wait(IDLE_WAIT) {
                    break;
                }
                self.send_speed.resume(Instant::now());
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
                // Packets queued in the current send batch already carry their numbers; they
                // were paced at the previous rate but are few (one GSO batch).
                let next_pn = self.next_pn.load(Ordering::Relaxed);
                self.rate
                    .on_stats(Instant::now(), &stats, self.app_limited, rtt, next_pn);
                self.app_limited = false;
            }
        }
    }

    /// Pauses transfers whose client has gone quiet and fails those that stayed unresponsive
    /// for `feedback_timeout` (see [`transfer_liveness`]).
    fn check_liveness(&mut self) {
        let now = Instant::now();
        if now < self.next_liveness_check {
            return;
        }
        self.next_liveness_check = now + LIVENESS_CHECK_INTERVAL;
        let mut silent = Vec::new();
        let mut dead = Vec::new();
        for (&transfer_id, transfer) in &self.transfers {
            match transfer_liveness(
                now,
                transfer.last_heard,
                transfer.unreported_since,
                self.rtt,
                self.config.feedback_timeout,
            ) {
                Liveness::Alive => {}
                Liveness::Silent => {
                    if !transfer.paused {
                        silent.push(transfer_id);
                    }
                }
                Liveness::Dead(reason) => dead.push((transfer_id, reason)),
            }
        }
        for transfer_id in silent {
            tracing::debug!(
                transfer_id,
                silent_ms = now
                    .duration_since(self.transfers[&transfer_id].last_heard)
                    .as_millis() as u64,
                "no feedback, pausing"
            );
            self.pause_transfer(transfer_id);
        }
        for (transfer_id, reason) in dead {
            let message = format!("{reason} for {:?}", self.config.feedback_timeout);
            tracing::warn!(transfer_id, "{message}, giving up");
            if let Some(state) = self.remove_transfer(transfer_id) {
                self.log_completion(transfer_id, &state);
                let _ = state.events.send(TransferEvent::Failed { message });
            }
        }
    }

    /// Stops sending a transfer until its next new feedback (see `on_feedback`).
    fn pause_transfer(&mut self, transfer_id: u32) {
        let Some(transfer) = self.transfers.get_mut(&transfer_id) else {
            return;
        };
        transfer.paused = true;
        let slots: Vec<usize> = transfer.slots.values().copied().collect();
        for slot in slots {
            self.remove_sendable(slot);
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
                tail_spread: 1.0,
                tail_started: false,
                highest_seen: 0,
                highest_advanced: Instant::now(),
                last_heard: Instant::now(),
                unreported_since: None,
                timeout_rounds: 0,
                started: Instant::now(),
                counters: TransferCounters {
                    session_idle_at_start: self.counters.idle,
                    session_idle_tail_at_start: self.counters.idle_tail,
                    session_paced_at_start: self.counters.paced,
                    thread_usage_at_start: ThreadUsage::now(),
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
        crate::coding::spawn(move || {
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
                    || !within_run_ahead(transfer.next_prepare, transfer.acked_prefix, window)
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
        let pacing_bps = self.rate.rate_bps();
        let sending_bps = self
            .send_speed
            .sample(
                Instant::now(),
                self.next_pn.load(Ordering::Relaxed),
                transfer.packet_len,
            )
            .map_or(pacing_bps, |speed| speed.min(pacing_bps));
        let loss = self.rate.loss_estimate().clamp(0.0, 0.9);
        let block_wire_bytes =
            f64::from(source_symbols) / (1.0 - loss) * transfer.packet_len as f64;
        let tail_blocks = tail_block_count(
            sending_bps,
            self.rtt,
            block_wire_bytes,
            self.config.interleave_blocks,
        );
        let tail = transfer.in_tail()
            || u64::from(prepared.block_id) + tail_blocks >= u64::from(transfer.layout.num_blocks);
        transfer.counters.tail_blocks += u32::from(tail);
        transfer.tail_started |= tail;
        transfer.tail_spread = if self.config.tail_dispersion {
            self.dispersion.factor().sqrt()
        } else {
            1.0
        };
        transfer.tail_sigma = tail_sigma(
            tail_blocks.min(u64::from(transfer.layout.num_blocks)),
            self.config.tail_miss_probability,
            self.config.tail_budget_sigma,
        );
        let budget = if tail {
            tail_budget(
                source_symbols,
                source_symbols,
                self.config.initial_extra_symbols,
                self.rate.loss_estimate(),
                transfer.tail_sigma,
                transfer.tail_spread,
                self.config.tail_max_margin,
            )
        } else {
            symbol_budget(
                source_symbols,
                self.config.initial_extra_symbols,
                self.rate.loss_estimate() * self.config.bulk_loss_factor,
                self.config.budget_sigma,
            )
        };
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
            observed: false,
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
        transfer.last_heard = Instant::now();
        // Datagrams may arrive reordered or duplicated: only act on newer snapshots.
        if feedback.sequence <= transfer.feedback_sequence {
            return;
        }
        transfer.feedback_sequence = feedback.sequence;
        if feedback.highest_pn > transfer.highest_seen {
            transfer.highest_seen = feedback.highest_pn;
            transfer.highest_advanced = Instant::now();
            transfer.unreported_since = None;
            transfer.timeout_rounds = 0;
        }
        if transfer.paused {
            transfer.paused = false;
            tracing::debug!(
                transfer_id,
                after_ms = transfer.started.elapsed().as_millis() as u64,
                "feedback received, resuming"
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
                    if !block.tail && !block.observed && block.top_ups == 0 {
                        self.dispersion.observe_decoded(self.rate.loss_estimate());
                    }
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
        let tail_timeout = tail_loss_timeout(self.rtt, transfer.timeout_rounds);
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
        let progress: HashMap<u32, (u32, u32)> = feedback
            .progress
            .iter()
            .map(|progress| (progress.block, (progress.need, progress.received)))
            .collect();
        let mut top_ups = Vec::new();
        let mut observations = Vec::new();
        for (&block_id, &slot) in &transfer.slots {
            let block = self.blocks[slot].as_ref().expect("active slot");
            let waiting = block.sequence >= block.budget;
            let reported = block.last_pn.saturating_add(reorder_margin) <= feedback.highest_pn;
            let (need, received) = progress
                .get(&block_id)
                .copied()
                .unwrap_or((block.source_symbols, 0));
            if waiting && reported && !block.tail && !block.observed && block.top_ups == 0 {
                // Every symbol of the first budget has arrived or is lost.
                observations.push((slot, block.sequence, u64::from(received)));
            }
            let accounted = reported
                || (receiver_stalled && now.duration_since(block.last_send) > tail_timeout);
            if waiting && accounted && need > 0 {
                top_ups.push((slot, need, !reported));
            }
        }
        let loss = self.rate.loss_estimate();
        for (slot, sent, received) in observations {
            tracing::trace!(transfer_id, sent, received, loss, "first budget reported");
            self.dispersion.observe(sent, received, loss);
            if let Some(block) = self.blocks[slot].as_mut() {
                block.observed = true;
            }
        }
        let transfer_in_tail = transfer.in_tail();
        let tail_started = transfer.tail_started;
        let (transfer_tail_sigma, transfer_tail_spread) =
            (transfer.tail_sigma, transfer.tail_spread);
        if top_ups.iter().any(|&(_, _, by_timeout)| by_timeout)
            && let Some(transfer) = self.transfers.get_mut(&transfer_id)
        {
            // Reset once the receiver's `highest_pn` advances again (see above).
            transfer.timeout_rounds = (transfer.timeout_rounds + 1).min(MAX_TIMEOUT_BACKOFF);
        }
        for (slot, need, by_timeout) in top_ups {
            let block = self.blocks[slot].as_mut().expect("active slot");
            let in_tail = block.tail || transfer_in_tail;
            // Once the tail is being sent, a top-up that falls short would need another round
            // trip that ends after the transfer's last packet (diag21: with the tail sized
            // from the measured speed, half of the transfers at 10% loss waited ~50 ms longer
            // at the end, for second top-ups of blocks just before the tail).
            let extra = if in_tail || tail_started {
                tail_budget(
                    need,
                    block.source_symbols,
                    1,
                    loss,
                    transfer_tail_sigma,
                    transfer_tail_spread,
                    self.config.tail_max_margin,
                )
            } else {
                symbol_budget(need, 1, loss, self.config.budget_sigma)
            };
            let first_tail_top_up = in_tail && block.top_ups == 0;
            if first_tail_top_up {
                tracing::trace!(
                    transfer_id,
                    block = block.block_id,
                    initial_budget = block.initial_budget,
                    source_symbols = block.source_symbols,
                    need,
                    by_timeout,
                    tail = block.tail,
                    "tail block topped up"
                );
            }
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
                transfer.counters.tail_top_ups += u32::from(in_tail);
                transfer.counters.tail_blocks_topped_up += u32::from(first_tail_top_up);
            }
        }
    }

    fn log_completion(&self, transfer_id: u32, state: &TransferState) {
        let counters = &state.counters;
        // The sender thread's usage over the transfer (zero where it is not measured): CPU
        // time well below `elapsed_ms - idle_ms - paced_ms` means it waited while sending.
        let usage = ThreadUsage::now()
            .zip(counters.thread_usage_at_start)
            .map(|(now, then)| now.since(&then))
            .unwrap_or_default();
        tracing::debug!(
            thread_cpu_ms = usage.cpu.as_millis() as u64,
            thread_voluntary_switches = usage.voluntary_switches,
            thread_involuntary_switches = usage.involuntary_switches,
            thread_minor_faults = usage.minor_faults,
            transfer_id,
            elapsed_ms = state.started.elapsed().as_millis() as u64,
            packets_sent = state.packets_sent,
            blocks = state.layout.num_blocks,
            completed_blocks = state.completed_count,
            feedback_sequence = state.feedback_sequence,
            top_ups = counters.top_ups,
            timeout_top_ups = counters.timeout_top_ups,
            top_up_symbols = counters.top_up_symbols,
            tail_top_ups = counters.tail_top_ups,
            tail_blocks_topped_up = counters.tail_blocks_topped_up,
            tail_blocks = counters.tail_blocks,
            tail_sigma = format_args!("{:.2}", state.tail_sigma * state.tail_spread),
            loss_dispersion = format_args!("{:.2}", self.dispersion.factor()),
            dispersion_blocks = self.dispersion.observations(),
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
            send_speed_mbps = self
                .send_speed
                .last_bps
                .map_or(0, |speed| (speed / 1e6) as u64),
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
    /// Top-ups of tail blocks (each delays completion by about a round trip unless it
    /// overlaps with another one), and the number of distinct tail blocks topped up.
    tail_top_ups: u32,
    tail_blocks_topped_up: u32,
    /// Blocks whose first budget got the tail margin.
    tail_blocks: u32,
    session_idle_at_start: Duration,
    session_idle_tail_at_start: Duration,
    session_paced_at_start: Duration,
    /// The sender thread's CPU time, context switches and page faults at the start (Linux).
    thread_usage_at_start: Option<ThreadUsage>,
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
        self.rate.on_send(now, packet_number);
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
            transfer.unreported_since.get_or_insert(now);
            if transfer.feedback_sequence == 0
                && transfer.packets_sent >= self.config.pre_feedback_packets
                && !transfer.paused
            {
                // The receiver has not confirmed the transfer (e.g. `Accept` was delayed by
                // loss); more data could overflow its buffer for unregistered transfers.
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
            self.pause_transfer(transfer_id);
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

/// Whether `block` may be started while the receiver reports the blocks before `acked_prefix`
/// complete: at most two windows past the oldest incomplete block. A receiver verifying a
/// SHA-256 hashes in object order and holds blocks decoded past an incomplete one until it
/// completes (as copies when it keeps no output); the window alone counts only undecoded
/// blocks, so while the oldest block waited for top-ups that grew without bound. Two windows
/// cover the blocks in flight plus those completing while the oldest takes a top-up round or
/// two (one window would stall the sender above ~5 Gbit/s at 100 ms RTT).
fn within_run_ahead(block: u32, acked_prefix: u32, window: usize) -> bool {
    u64::from(block) < u64::from(acked_prefix) + 2 * window as u64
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
    fn run_ahead_is_two_windows_past_the_oldest_incomplete_block() {
        assert!(within_run_ahead(0, 0, 128));
        assert!(within_run_ahead(255, 0, 128));
        assert!(!within_run_ahead(256, 0, 128));
        assert!(within_run_ahead(1255, 1000, 128));
        assert!(!within_run_ahead(1256, 1000, 128));
        assert!(within_run_ahead(u32::MAX, u32::MAX, 1));
    }

    #[test]
    fn tail_covers_one_round_trip_of_blocks() {
        // 3.2 Gbit/s for 120 ms is 48 MB, i.e. 35 blocks of ~1.38 MB, plus 8 interleaved.
        let blocks = tail_block_count(3.2e9, Duration::from_millis(100), 1_384_448.0, 8);
        assert_eq!(blocks, 35 + 8);
        // 256 source symbols at 10% loss in 1400-byte packets: ~398 KB per block on the wire.
        let wire = 256.0 / 0.9 * 1400.0;
        assert_eq!(
            tail_block_count(5.2e9, Duration::from_millis(100), wire, 8),
            196 + 8
        );
        assert_eq!(tail_block_count(0.0, Duration::ZERO, 1.0, 0), 1);
    }

    #[test]
    fn send_speed_counts_busy_time_only() {
        let start = Instant::now();
        let ms = |n: u64| start + Duration::from_millis(n);
        // 1000-byte packets, 1000 per ms while busy: 8 Gbit/s.
        let mut speed = SendSpeed::new();
        speed.resume(start);
        assert_eq!(speed.sample(start, 0, 1000), None);
        for i in 1..=30 {
            speed.sample(ms(i), i * 1000, 1000);
        }
        let busy = speed.sample(ms(30), 30_000, 1000).unwrap();
        assert!((busy - 8e9).abs() < 0.05e9, "{busy}");
        // A second of idleness (sampled during it, too) changes nothing.
        speed.pause(ms(30));
        assert_eq!(speed.sample(ms(500), 30_000, 1000), Some(busy));
        speed.resume(ms(1030));
        let after_idle = speed.sample(ms(1040), 40_000, 1000).unwrap();
        assert!((after_idle - 8e9).abs() < 0.05e9, "{after_idle}");
        // At half the speed for long enough, only recent samples count.
        let mut packets = 40_000;
        for i in 1..=400 {
            packets += 500;
            speed.sample(ms(1040 + i), packets, 1000);
        }
        let slower = speed.sample(ms(1440), packets, 1000).unwrap();
        assert!((slower - 4e9).abs() < 0.05e9, "{slower}");
    }

    #[test]
    fn tail_budget_caps_only_the_dispersion_margin() {
        // 2% loss, K = 1024: binomial margin at sigma 4 is ~19 symbols.
        let binomial = symbol_budget(1024, 0, 0.02, 4.0);
        assert_eq!(tail_budget(1024, 1024, 0, 0.02, 4.0, 1.0, 0.1), binomial);
        // Spread 8 asks for ~148 symbols of margin; the cap allows 103 (0.1 x 1024, rounded up).
        let base = symbol_budget(1024, 0, 0.02, 0.0);
        assert_eq!(tail_budget(1024, 1024, 0, 0.02, 4.0, 8.0, 0.1), base + 103);
        assert!(symbol_budget(1024, 0, 0.02, 32.0) > base + 103);
        // At 40% loss the binomial margin alone (~135 symbols) exceeds the cap and is kept.
        let high = symbol_budget(1024, 0, 0.4, 4.0);
        assert!(high > symbol_budget(1024, 0, 0.4, 0.0) + 103);
        assert_eq!(tail_budget(1024, 1024, 0, 0.4, 4.0, 8.0, 0.1), high);
        // Top-ups: the cap is relative to the block, not to the shortfall.
        assert_eq!(
            tail_budget(20, 1024, 1, 0.02, 4.0, 8.0, 0.1),
            symbol_budget(20, 1, 0.02, 32.0)
        );
    }

    #[test]
    fn tail_loss_timeout_backs_off() {
        let rtt = Duration::from_millis(100);
        assert_eq!(tail_loss_timeout(rtt, 0), Duration::from_millis(220));
        assert_eq!(tail_loss_timeout(rtt, 1), Duration::from_millis(440));
        assert_eq!(tail_loss_timeout(rtt, 4), Duration::from_millis(3520));
        assert_eq!(tail_loss_timeout(rtt, 10), Duration::from_millis(3520));
        assert_eq!(tail_loss_timeout(Duration::ZERO, 0), MIN_TAIL_TIMEOUT);
    }

    #[test]
    fn liveness_tolerates_short_silence_and_detects_dead_clients() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let rtt = Duration::from_millis(100);
        let timeout = Duration::from_secs(10);
        let sent = Some(start);
        // Lost snapshots for up to a second are tolerated.
        assert_eq!(
            transfer_liveness(at(900), start, sent, rtt, timeout),
            Liveness::Alive
        );
        // Longer silence pauses sending; on long paths only after 4 RTT.
        assert_eq!(
            transfer_liveness(at(1100), start, sent, rtt, timeout),
            Liveness::Silent
        );
        assert_eq!(
            transfer_liveness(at(1100), start, sent, Duration::from_millis(400), timeout),
            Liveness::Alive
        );
        // Silence for the whole timeout gives up.
        assert_eq!(
            transfer_liveness(at(10_100), start, None, rtt, timeout),
            Liveness::Dead("no feedback from the client")
        );
        // So does data unreported for the whole timeout although feedback keeps arriving...
        assert_eq!(
            transfer_liveness(at(10_100), at(10_090), sent, rtt, timeout),
            Liveness::Dead("no data arriving at the client")
        );
        // Without feedback, unreported data is no evidence that nothing arrives: an uplink
        // outage right after the client was briefly busy is still "no feedback".
        assert_eq!(
            transfer_liveness(at(10_100), at(8_600), sent, rtt, timeout),
            Liveness::Silent
        );
        assert_eq!(
            transfer_liveness(at(18_700), at(8_600), sent, rtt, timeout),
            Liveness::Dead("no feedback from the client")
        );
        // ...but not a sender that had nothing to send.
        assert_eq!(
            transfer_liveness(at(10_100), at(10_090), Some(at(9_000)), rtt, timeout),
            Liveness::Alive
        );
        assert_eq!(
            transfer_liveness(at(10_100), at(10_090), None, rtt, timeout),
            Liveness::Alive
        );
        // A timeout below the pause threshold applies directly.
        assert_eq!(
            transfer_liveness(at(400), start, sent, rtt, Duration::from_millis(500)),
            Liveness::Alive
        );
        assert_eq!(
            transfer_liveness(at(600), start, sent, rtt, Duration::from_millis(500)),
            Liveness::Dead("no feedback from the client")
        );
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
