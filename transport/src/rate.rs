//! Sending-rate control and pacing for the data channel.
//!
//! Fountain codes make retransmission-based congestion control unnecessary, but the sender still
//! needs to find a rate the path can carry. Two modes exist:
//!
//! * **Fixed**: pace at `max_bps`.
//! * **Adaptive**: a delivery-rate based controller in the spirit of BBR. The receiver reports
//!   cumulative byte/packet counters; the sender derives the delivery rate and the loss rate.
//!   Startup doubles the rate until the delivery rate stops growing (or loss jumps, or a queue
//!   builds), then the controller cycles pacing gains `[1.25, 0.75, 1, 1, 1, 1, 1, 1]` around
//!   the windowed-maximum delivery rate (at the configured maximum it simply paces there).
//!
//! Lost packets cost a fountain code only their bandwidth, so loss itself never slows the
//! sender down. Two kinds of loss are told apart by how they depend on the sending rate:
//!
//! * **Random loss** (lossy links) is the same at any rate. It is measured on the packets sent
//!   during the drain phases (gain 0.75), attributed exactly by packet number, and compensated:
//!   the sender paces at `delivery rate / (1 − random loss)`, filling the path despite loss.
//! * **Overflow loss** (a full bottleneck queue, an overloaded receiver) only exists while the
//!   sender exceeds the capacity, and sending faster cannot raise goodput. Before, the lowest
//!   loss over 100 ms intervals served as the random floor; overflow loss persisted in every
//!   interval, was learned as "random" and compensated, and kept the sender above capacity
//!   indefinitely (measured: 6–12% loss behind a 1 Gbit/s bottleneck without any random loss).
//!   Loss in the cruise phases (gain 1) clearly above the random floor sets a ceiling at the
//!   delivered rate; probe phases without excess loss raise it again by 25%.
//!
//! Pacing alone does not bound the data in flight: any error of the bandwidth estimate above
//! the capacity grows a queue, at a network bottleneck or in the receiver's buffer, until it
//! overflows. Deep buffers overflow late and sporadically, so the loss comparison above misses
//! it (measured: 1–14% loss behind a 2 Gbit/s bottleneck with a 15 MB queue, and on Linux 6–15%
//! at an emulated client slower than the sender). Hence:
//!
//! * **Queue delay.** The sender records when it sent which packet number (`on_send`), and
//!   every receiver report states the newest packet number and the receiver's time. Their
//!   difference is the one-way delay plus an unknown clock offset; its minimum over 10 s is the
//!   delay without a queue, and the excess, as minimum over the last 100 ms (against jitter and
//!   the backlog of brief receiver stalls), is the standing queue. A queue above `QUEUE_LIMIT`
//!   resets the bandwidth estimate to what the receiver got over the last round trip and drains
//!   the queue. In startup, a queue (20 ms filter) holds the rate, and ends startup in a round
//!   without bandwidth growth. Drain phases sent into a queue are not random-loss samples.
//! * **Bandwidth samples over windows.** Delivery samples per report (~10 ms) vary by tens of
//!   percent, and a receiver that stalls now and then delivers at its peak rate in any window
//!   without a stall: the maximum followed those peaks (2–3× the actual rate on Linux). Samples
//!   span at least 100 ms or a round trip (25 ms in startup), and probe phases last as long, so
//!   a probe is not averaged away with the drain phase after it.
//! * **Sender-limited.** With an accurate estimate, a sender whose own speed (CPU) is the limit
//!   paces at about that speed, and drain phases slowed it for nothing (Windows: 8–14% less
//!   goodput). When a probe phase sends clearly less than its pacing rate and no queue shows,
//!   every phase paces at the probe gain, which the sender does not reach. Startup's last round
//!   gives the same verdict if startup ends without overshoot.
//! * **Outages.** Brief outages (`--loss-burst 1ms`) lose packets in bursts, which a test on a
//!   round's total loss takes for overflow. Startup therefore judges a round by its slices (one
//!   per report, at least 64 packets): overflow loses packets in every slice once the queue is
//!   full, outages in a few. A probe that delivers 15% more than the phases before it, without
//!   a queue, is followed by another right away, so a too low estimate recovers within a
//!   second instead of 25% per 800 ms cycle.
//! * **Gaps.** A phase in which the sender ran out of data (a transfer's tail, the pause before
//!   the next) is not measured: it measures the gap, not the path. Such a probe is repeated if
//!   no probe was measured for a cycle, or transfers as long as a cycle can starve probing.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::wire::control::SessionStats;

/// Rate-control configuration. Rates are in bits per second.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RateConfig {
    pub adaptive: bool,
    pub initial_bps: u64,
    pub min_bps: u64,
    pub max_bps: u64,
}

impl Default for RateConfig {
    fn default() -> Self {
        RateConfig {
            adaptive: true,
            initial_bps: 50_000_000,
            min_bps: 1_000_000,
            max_bps: 10_000_000_000,
        }
    }
}

impl RateConfig {
    /// Fixed-rate pacing at `bps`.
    pub fn fixed(bps: u64) -> RateConfig {
        RateConfig {
            adaptive: false,
            initial_bps: bps,
            min_bps: bps,
            max_bps: bps,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Startup,
    ProbeBandwidth,
}

const PROBE_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const MIN_SAMPLE_PACKETS: u64 = 32;
const MIN_SAMPLE_INTERVAL: Duration = Duration::from_millis(20);
/// Minimum length of the intervals used to find the non-congestive loss floor; longer than
/// one sample so that reordering (packets counted as missing, then late) averages out.
const MIN_LOSS_INTERVAL: Duration = Duration::from_millis(100);
const LOSS_WINDOW: Duration = Duration::from_secs(5);
/// Time constant of the loss estimate used to size symbol budgets.
const LOSS_TIME_CONSTANT: Duration = Duration::from_millis(500);
const MAX_COMPENSATED_LOSS: f64 = 0.5;
/// A phase is measured only with at least this many settled packets inside it.
const MIN_PHASE_PACKETS: u64 = 64;
/// Settled-counter snapshots kept for phase measurements (bounded for safety).
const MAX_SETTLED_HISTORY: usize = 4096;
/// Loss above the random floor counts as overflow once it exceeds this plus three standard
/// errors (empirical, so bursty random loss does not trigger it).
const EXCESS_LOSS: f64 = 0.01;
/// Cruise phases averaged for the overflow test (at least 3 are needed).
const CRUISE_PHASES: usize = 6;
/// Growth of the overflow ceiling after a probe phase without excess loss.
const CEILING_GROWTH: f64 = 1.25;
/// Startup ends early when a round's loss exceeds the lowest round loss by this much plus
/// three standard errors: the rate has overshot the bottleneck.
const STARTUP_EXCESS_LOSS: f64 = 0.02;
/// Startup rounds with fewer settled packets are not judged by their loss.
const MIN_STARTUP_ROUND_PACKETS: u64 = 1000;
/// Settled packets of a startup slice (reports are merged until they reach it).
const MIN_SLICE_PACKETS: u64 = 64;
/// A startup round losing this much more than the lowest round ended startup regardless of
/// its slices: the doubled rate over a bottleneck loses ~50%, outages rarely 10%.
const STARTUP_LARGE_EXCESS: f64 = 0.10;
/// A probe phase whose packets got through this much faster than the cruise phases before it,
/// without excess loss or a queue, is followed by another probe right away.
const PROBE_PAYOFF: f64 = 1.15;
/// Send times are recorded at most this often; a packet number between two records is
/// attributed to the earlier one, so its send time is off by less than this.
const SEND_TIME_RESOLUTION: Duration = Duration::from_micros(500);
/// Send-time records kept at most: 4 s of sending at `SEND_TIME_RESOLUTION`, far more than a
/// round trip plus queue (reports prune them to that), and longer than the sender keeps
/// sending without reports (it pauses after max(1 s, 4 RTT)). 24 bytes each: 192 KiB.
const MAX_SEND_TIMES: usize = 1 << 13;
/// Upper bound of every other per-report queue (delay samples, delivery history, bandwidth
/// samples). They are pruned by time windows, which at the client's report interval (10 ms)
/// hold at most ~1000 entries; the bound only matters if a client floods reports.
const MAX_REPORT_SAMPLES: usize = 1 << 10;
/// Probe phases waiting for the receiver's settled counters (at least 100 ms each: 25 s).
const MAX_PENDING_PHASES: usize = 1 << 8;
/// The delay without a queue is the minimum over this window; the queue must have been empty
/// at some point within it (drain phases and the gaps between transfers empty it).
const BASE_DELAY_WINDOW: Duration = Duration::from_secs(10);
/// The queue delay is the minimum over at least this window (half a round trip if longer):
/// jitter, single late reports and the backlog of a receiver stall that clears again do not
/// count as a queue, a standing queue does.
const QUEUE_FILTER: Duration = Duration::from_millis(100);
/// A queue delay above this means the sender exceeds what the path or the receiver takes.
/// Above emulated jitter (±5 ms, drifting), below what default receive buffers hold at Gbit/s
/// rates (8 MiB is 13 ms at 5 Gbit/s).
const QUEUE_LIMIT: Duration = Duration::from_millis(10);
/// Pacing gain while draining a standing queue.
const QUEUE_DRAIN_GAIN: f64 = 0.75;
/// The delivery rate a queue resets the estimate to is measured over at least this long (a
/// round trip if longer), so it averages over receiver stalls and catch-up bursts.
const DELIVERY_WINDOW: Duration = Duration::from_millis(100);
/// In startup, bandwidth samples span at least this much receiver time; afterwards
/// `DELIVERY_WINDOW`.
const STARTUP_BANDWIDTH_SAMPLE: Duration = Duration::from_millis(25);
/// Queue delay filter in startup: shorter than `QUEUE_FILTER`, since the doubling rate builds
/// a queue fast (a false alarm only holds the rate for a round: the exit also needs a round
/// without bandwidth growth).
const STARTUP_QUEUE_FILTER: Duration = Duration::from_millis(20);
/// Longest drain of a standing queue (several round trips if longer).
const MAX_QUEUE_DRAIN: Duration = Duration::from_millis(500);
/// Below this queue delay there is no queue to drain.
const QUEUE_EMPTY: Duration = Duration::from_millis(2);
/// A probe phase that sent less than this share of its pacing rate was limited by the sender's
/// own speed (CPU), not by the pacer.
const SENDER_LIMITED_PROBE: f64 = 0.9;
/// Resets of the bandwidth estimate go no lower than the best of this many recent delivery
/// windows (see `reset_bandwidth`).
const DELIVERY_WINDOWS: usize = 3;
/// A probe phase in which the sender ran out of data is repeated (if no probe was measured for
/// a cycle), up to this many times in a row (a transfer's tail and the request for the next
/// take one or two phases).
const MAX_PROBE_RETRIES: u32 = 3;
/// Packet numbers seen with a queue, kept for excluding drain phases (bounded for safety).
const MAX_QUEUED_PNS: usize = 4096;

/// Packet-number range sent during one probe phase.
#[derive(Clone, Copy, Debug)]
struct PhaseRange {
    start_pn: u64,
    end_pn: u64,
    gain: f64,
}

/// Loss and delivery measured over a probe phase.
#[derive(Clone, Copy, Debug)]
struct PhaseLoss {
    loss: f64,
    packets: u64,
    /// Bytes the receiver got and the receiver time it took, between the phase's snapshots.
    delivered_bytes: u64,
    elapsed_us: u64,
}

impl PhaseLoss {
    fn delivered_bps(&self) -> f64 {
        self.delivered_bytes as f64 * 8.0 * 1e6 / self.elapsed_us.max(1) as f64
    }
}

/// Delivery rate over several phases: total bytes over total time. (A mean of per-phase
/// rates is biased upward by timing noise: short intervals inflate a rate more than long
/// ones deflate it.)
fn delivered_bps<'a>(phases: impl Iterator<Item = &'a PhaseLoss>) -> f64 {
    let (bytes, elapsed) = phases.fold((0u64, 0u64), |(bytes, elapsed), phase| {
        (bytes + phase.delivered_bytes, elapsed + phase.elapsed_us)
    });
    bytes as f64 * 8.0 * 1e6 / elapsed.max(1) as f64
}

/// Appends to a queue of at most `max` items, dropping the oldest first: the allocation never
/// grows beyond `max` (pushing first and trimming after would double it once full).
fn push_bounded<T>(queue: &mut VecDeque<T>, item: T, max: usize) {
    if queue.len() >= max {
        queue.pop_front();
    }
    queue.push_back(item);
}

/// Standard error of a loss rate `loss` measured over `packets` independent packets.
fn binomial_error(loss: f64, packets: u64) -> f64 {
    (loss.clamp(0.0, 1.0) * (1.0 - loss.clamp(0.0, 1.0)) / packets.max(1) as f64).sqrt()
}

/// Delivery-rate based rate controller. See the module documentation.
pub struct RateController {
    config: RateConfig,
    cap_bps: f64,
    rate_bps: f64,
    mode: Mode,
    bandwidth_samples: VecDeque<(Instant, f64)>,
    loss_samples: VecDeque<(Instant, f64)>,
    loss_interval_start: Instant,
    loss_interval_sent: u64,
    loss_interval_received: u64,
    full_bandwidth: f64,
    full_bandwidth_rounds: u32,
    round_start: Instant,
    /// First packet number of the current startup round (for the sender-limited verdict).
    round_start_pn: Option<u64>,
    cycle_index: usize,
    cycle_start: Instant,
    anchor: Option<SessionStats>,
    loss_estimate: f64,
    loss_estimate_samples: u32,
    /// When the state was last logged (`transport::rate=debug`).
    last_log: Option<Instant>,
    /// First packet number of the current probe phase (ProbeBandwidth only).
    phase_start_pn: Option<u64>,
    /// Finished phases waiting until the receiver's settled counters cover them.
    pending_phases: VecDeque<PhaseRange>,
    /// Receiver statistics with increasing `settled_pn`, for phase measurements.
    settled_history: VecDeque<SessionStats>,
    /// Recent drain phases: their loss is the random (rate-independent) loss.
    drain_losses: VecDeque<(Instant, PhaseLoss)>,
    /// Recent cruise-phase measurements for the overflow test.
    cruise_losses: VecDeque<PhaseLoss>,
    /// Upper bound of the pacing target after overflow loss (infinite when none).
    ceiling_bps: f64,
    /// Compensated delivery rate without the ceiling, as last computed.
    uncapped_bps: f64,
    /// Settled packets sent and received during the current startup round, and the lowest
    /// round loss seen in startup with its packet count.
    round_sent: u64,
    round_received: u64,
    startup_min_loss: (f64, u64),
    /// The current startup round's (sent, received) settled packets per slice, and the slice
    /// being filled (see `startup_overshoot`).
    round_slices: VecDeque<(u64, u64)>,
    slice: (u64, u64),
    /// A probe paid off: probe again at the next opportunity (see `on_phase_measured`).
    probe_again: bool,
    /// The probe cycle starts after startup: shortened to the first probe.
    after_startup: bool,
    /// In a chain of probes, the delivery rate of the last one (the next must beat it).
    probe_reference: Option<f64>,
    /// The sender ran out of data during the current phase or startup round (it is then not
    /// measured).
    phase_app_limited: bool,
    /// Probe phases repeated in a row because the sender ran out of data in them.
    probe_retries: u32,
    /// When the last probe phase ended without the sender running out of data.
    probe_measured_at: Option<Instant>,
    /// Bandwidth estimate when startup ended (diagnostics).
    startup_exit_bps: f64,
    /// Reference for send times in microseconds.
    epoch: Instant,
    /// (first packet number, send time), at most one per `SEND_TIME_RESOLUTION`.
    send_times: VecDeque<(u64, Instant)>,
    /// Highest packet number a delay sample was taken for.
    delay_pn: Option<u64>,
    /// Raw one-way delays (receiver µs minus sender µs; the clock offset cancels out): a
    /// sliding-window minimum over `BASE_DELAY_WINDOW` (monotonic deque) and the samples of
    /// the queue filter window.
    base_delays: VecDeque<(Instant, i64)>,
    recent_delays: VecDeque<(Instant, i64)>,
    /// Filtered queue delay from the latest sample (`QUEUE_FILTER`), and with the short startup
    /// filter (`STARTUP_QUEUE_FILTER`).
    queue_delay: Duration,
    fast_queue_delay: Duration,
    /// While draining a standing queue: pace at `QUEUE_DRAIN_GAIN` until then.
    queue_drain_until: Option<Instant>,
    /// Queue decisions wait for samples of packets sent from this number on (after the last
    /// drain), which show whether the drain worked.
    queue_holdoff_pn: u64,
    /// Packet numbers whose delay showed a queue above the limit.
    queued_pns: VecDeque<u64>,
    /// Receiver (timestamp_us, bytes) of the last round trip, for the recent delivery rate.
    delivery_history: VecDeque<(u64, u64)>,
    /// Delivery rates of the last consecutive windows of max(RTT, `DELIVERY_WINDOW`) without
    /// idle time (when each ended), the floor of resets.
    delivery_windows: VecDeque<(Instant, f64)>,
    /// Receiver (timestamp_us, bytes) where the current window began.
    window_start: Option<(u64, u64)>,
    /// The sender ran out of data in the current window.
    window_idle: bool,
    /// Whether the last probe phase (or startup's last round, if it ended without overshoot)
    /// sent clearly less than its pacing rate: the sender's own speed is the limit, not the
    /// path.
    sender_limited: bool,
    /// Sum and count of the pacing rates set during the current phase (in startup: round).
    phase_rate: (f64, u32),
    /// Average bytes per packet at the receiver (to turn packet numbers into bits).
    packet_bytes: f64,
    /// When the sender last reported running out of data (app-limited).
    last_app_limited: Option<Instant>,
}

/// Interval of the controller's debug log.
const LOG_INTERVAL: Duration = Duration::from_millis(200);

impl RateController {
    pub fn new(config: RateConfig, now: Instant) -> RateController {
        let rate_bps = if config.adaptive {
            config.initial_bps.clamp(config.min_bps, config.max_bps)
        } else {
            config.max_bps
        } as f64;
        RateController {
            config,
            cap_bps: config.max_bps as f64,
            rate_bps,
            mode: Mode::Startup,
            bandwidth_samples: VecDeque::new(),
            loss_samples: VecDeque::new(),
            loss_interval_start: now,
            loss_interval_sent: 0,
            loss_interval_received: 0,
            full_bandwidth: 0.0,
            full_bandwidth_rounds: 0,
            round_start: now,
            round_start_pn: None,
            cycle_index: 2,
            cycle_start: now,
            anchor: None,
            loss_estimate: 0.0,
            loss_estimate_samples: 0,
            last_log: None,
            phase_start_pn: None,
            pending_phases: VecDeque::new(),
            settled_history: VecDeque::new(),
            drain_losses: VecDeque::new(),
            cruise_losses: VecDeque::new(),
            ceiling_bps: f64::INFINITY,
            uncapped_bps: 0.0,
            round_sent: 0,
            round_received: 0,
            startup_min_loss: (f64::INFINITY, 0),
            round_slices: VecDeque::new(),
            slice: (0, 0),
            probe_again: false,
            after_startup: false,
            probe_reference: None,
            phase_app_limited: false,
            probe_retries: 0,
            probe_measured_at: None,
            startup_exit_bps: 0.0,
            epoch: now,
            send_times: VecDeque::new(),
            delay_pn: None,
            base_delays: VecDeque::new(),
            recent_delays: VecDeque::new(),
            queue_delay: Duration::ZERO,
            fast_queue_delay: Duration::ZERO,
            queue_drain_until: None,
            queue_holdoff_pn: 0,
            queued_pns: VecDeque::new(),
            delivery_history: VecDeque::new(),
            delivery_windows: VecDeque::new(),
            window_start: None,
            window_idle: false,
            sender_limited: false,
            phase_rate: (0.0, 0),
            packet_bytes: 0.0,
            last_app_limited: None,
        }
    }

    /// Records that packet `pn` is sent at `now` (call for every data packet, in order).
    pub fn on_send(&mut self, now: Instant, pn: u64) {
        // A record means "this packet number was first sent then": a repeated or older number
        // would date earlier packets too late (and fake a delay below the real minimum).
        if self.send_times.back().is_some_and(|&(last, at)| {
            pn <= last || now.saturating_duration_since(at) < SEND_TIME_RESOLUTION
        }) {
            return;
        }
        push_bounded(&mut self.send_times, (pn, now), MAX_SEND_TIMES);
    }

    /// Current queue delay estimate (see the module documentation).
    pub fn queue_delay(&self) -> Duration {
        self.queue_delay
    }

    /// When packet `pn` was sent (the latest send-time record at or before it).
    fn sent_at(&self, pn: u64) -> Option<Instant> {
        let index = self
            .send_times
            .partition_point(|&(recorded, _)| recorded <= pn);
        index.checked_sub(1).map(|index| self.send_times[index].1)
    }

    /// Takes a one-way delay sample from a receiver report whose newest packet is new, and
    /// updates the queue delay.
    fn sample_queue(&mut self, now: Instant, stats: &SessionStats, rtt: Duration) {
        // Only a newest packet number that advanced since the previous report was just
        // received: before the first packet arrives, reports carry 0 (or a control packet's
        // number), which may be sent only later and would fake a delay below the minimum.
        let Some(previous) = self
            .delay_pn
            .replace(stats.highest_pn.max(self.delay_pn.unwrap_or(0)))
        else {
            return;
        };
        if stats.highest_pn <= previous || stats.packets == 0 {
            return;
        }
        let Some(sent) = self.sent_at(stats.highest_pn) else {
            return;
        };
        // Records before the reported packet are no longer needed (keep the one covering it).
        while self
            .send_times
            .get(1)
            .is_some_and(|&(pn, _)| pn <= stats.highest_pn)
        {
            self.send_times.pop_front();
        }
        let sent_us = sent.saturating_duration_since(self.epoch).as_micros() as i64;
        let delay = stats.timestamp_us as i64 - sent_us;
        while self.base_delays.back().is_some_and(|&(_, d)| d >= delay) {
            self.base_delays.pop_back();
        }
        // (Dropping the oldest when full raises the minimum: a queue then reads lower.)
        push_bounded(&mut self.base_delays, (now, delay), MAX_REPORT_SAMPLES);
        while self
            .base_delays
            .front()
            .is_some_and(|&(at, _)| now.duration_since(at) > BASE_DELAY_WINDOW)
        {
            self.base_delays.pop_front();
        }
        let filter = QUEUE_FILTER.max(rtt / 2);
        push_bounded(&mut self.recent_delays, (now, delay), MAX_REPORT_SAMPLES);
        while self
            .recent_delays
            .front()
            .is_some_and(|&(at, _)| now.duration_since(at) > filter)
        {
            self.recent_delays.pop_front();
        }
        let base = self.base_delays.front().map_or(delay, |&(_, d)| d);
        let min_since = |window: Duration| {
            self.recent_delays
                .iter()
                .filter(|&&(at, _)| now.duration_since(at) <= window)
                .map(|&(_, d)| d)
                .min()
                .unwrap_or(delay)
        };
        let queue = |min: i64| Duration::from_micros((min - base).max(0) as u64);
        self.queue_delay = queue(min_since(filter));
        self.fast_queue_delay = queue(min_since(STARTUP_QUEUE_FILTER));
        if self.queue_delay > QUEUE_LIMIT {
            push_bounded(&mut self.queued_pns, stats.highest_pn, MAX_QUEUED_PNS);
        }
    }

    /// Keeps receiver (time, bytes) snapshots of about the last round trip (at least
    /// `DELIVERY_WINDOW`), and the delivery rates of the last consecutive windows of that
    /// length without idle time.
    fn record_delivery(&mut self, now: Instant, stats: &SessionStats, rtt: Duration, idle: bool) {
        let window_us = rtt.max(DELIVERY_WINDOW).as_micros() as u64;
        self.window_idle |= idle;
        match self.window_start {
            Some((start_us, start_bytes)) if stats.timestamp_us >= start_us + window_us => {
                if !self.window_idle {
                    let elapsed_us = stats.timestamp_us - start_us;
                    let rate = stats.bytes.saturating_sub(start_bytes) as f64 * 8.0 * 1e6
                        / elapsed_us as f64;
                    push_bounded(&mut self.delivery_windows, (now, rate), DELIVERY_WINDOWS);
                }
                self.window_start = Some((stats.timestamp_us, stats.bytes));
                self.window_idle = false;
            }
            Some((start_us, _)) if stats.timestamp_us < start_us => {
                self.window_start = Some((stats.timestamp_us, stats.bytes));
            }
            Some(_) => {}
            None => self.window_start = Some((stats.timestamp_us, stats.bytes)),
        }
        if self
            .delivery_history
            .back()
            .is_none_or(|&(at, _)| stats.timestamp_us > at)
        {
            push_bounded(
                &mut self.delivery_history,
                (stats.timestamp_us, stats.bytes),
                MAX_REPORT_SAMPLES,
            );
        }
        while self
            .delivery_history
            .get(1)
            .is_some_and(|&(at, _)| at + window_us <= stats.timestamp_us)
        {
            self.delivery_history.pop_front();
        }
    }

    /// Delivery rate from the newest snapshot back to one at least `window` older (or the
    /// oldest kept, if it covers half of `window`).
    fn delivery_rate(&self, window: Duration) -> Option<f64> {
        let window_us = window.as_micros() as u64;
        let &(last_us, last_bytes) = self.delivery_history.back()?;
        let index = self
            .delivery_history
            .partition_point(|&(at, _)| at + window_us <= last_us);
        let &(first_us, first_bytes) = self.delivery_history.get(index.saturating_sub(1))?;
        let elapsed = last_us.saturating_sub(first_us);
        (elapsed >= window_us / 2 && elapsed > 0)
            .then(|| last_bytes.saturating_sub(first_bytes) as f64 * 8.0 * 1e6 / elapsed as f64)
    }

    /// Whether the latest delay sample, of a packet sent after the last drain, shows a queue
    /// above the limit (`queue_delay` is `queue_delay` or `fast_queue_delay`), and the
    /// delivery rate a reset would use covers no idle time: right after a pause (between
    /// transfers) it is far below the capacity (measured: a reset to 652 Mbit/s on a 2 Gbit/s
    /// path, and the transfer ran at 0.87).
    fn queued(&self, now: Instant, queue_delay: Duration, rtt: Duration) -> bool {
        queue_delay > QUEUE_LIMIT
            && self.delay_pn.is_some_and(|pn| pn >= self.queue_holdoff_pn)
            && self
                .last_app_limited
                .is_none_or(|at| now.duration_since(at) >= rtt.max(DELIVERY_WINDOW))
    }

    /// Whether a delay sample inside `range` showed a queue above the limit.
    fn queued_in(&self, range: PhaseRange) -> bool {
        self.queued_pns
            .iter()
            .any(|&pn| (range.start_pn..range.end_pn).contains(&pn))
    }

    /// What the path or receiver demonstrably took lately: the best of the latest delivery
    /// window (`recent`, sliding) and the last `DELIVERY_WINDOWS` consecutive windows without
    /// idle time (none older than `DELIVERY_WINDOWS` + 1 windows).
    fn demonstrated_delivery(&self, now: Instant, recent: f64, rtt: Duration) -> f64 {
        let age = rtt.max(DELIVERY_WINDOW) * (DELIVERY_WINDOWS as u32 + 1);
        self.delivery_windows
            .iter()
            .filter(|&&(at, _)| now.duration_since(at) <= age)
            .fold(recent, |best, &(_, rate)| best.max(rate))
    }

    /// Lowers the bandwidth estimate to what was demonstrably delivered: after a queue built
    /// up, the maximum holds samples above the capacity (noise, catch-up bursts), while a busy
    /// bottleneck delivers its capacity. Not to the latest window alone: that caught receivers
    /// at a slow moment (Linux: resets to 2.0–2.7 Gbit/s, once for a whole session, with a
    /// client taking 3–5), and for a fountain code sending a little above the capacity costs
    /// only discarded packets, sending below it costs throughput. Not a ceiling either: a
    /// spurious reset (jitter mistaken for a queue) costs only the samples, and probing
    /// restores them.
    fn reset_bandwidth(&mut self, now: Instant, recent_bps: f64, rtt: Duration) {
        let delivered_bps = self.demonstrated_delivery(now, recent_bps, rtt);
        let current = self.max_bandwidth();
        self.bandwidth_samples.clear();
        self.bandwidth_samples
            .push_back((now, delivered_bps.min(current).max(1.0)));
    }

    /// Starts draining a standing queue: resets the bandwidth estimate to what was demonstrably
    /// delivered and paces below it for as long as the queue takes to empty.
    fn drain_queue(&mut self, now: Instant, delivered_bps: f64, rtt: Duration) {
        self.reset_bandwidth(now, delivered_bps, rtt);
        // The latest (short-filtered) queue, emptied at the drain gain's deficit.
        let queue = self.fast_queue_delay.max(self.queue_delay);
        let drain = Duration::from_secs_f64(queue.as_secs_f64() / (1.0 - QUEUE_DRAIN_GAIN));
        self.queue_drain_until = Some(now + drain.min(MAX_QUEUE_DRAIN.max(rtt * 4)));
        // The interrupted phase is not measured: its gain did not hold throughout.
        self.phase_start_pn = None;
        self.probe_again = false;
        tracing::debug!(
            queue_ms = self.queue_delay.as_secs_f64() * 1e3,
            delivered_mbps = (delivered_bps / 1e6) as u64,
            bandwidth_mbps = (self.max_bandwidth() / 1e6) as u64,
            mode = ?self.mode,
            "standing queue: rate reset to the delivered rate, draining"
        );
        self.mode = Mode::ProbeBandwidth;
    }

    /// Current pacing rate in bits per second.
    pub fn rate_bps(&self) -> f64 {
        self.rate_bps.min(self.cap_bps)
    }

    /// Smoothed packet loss probability, used to size per-block symbol budgets.
    pub fn loss_estimate(&self) -> f64 {
        self.loss_estimate.clamp(0.0, 1.0)
    }

    /// Limits the rate (e.g. to a receiver-requested maximum); `None` removes the extra cap.
    pub fn set_cap(&mut self, cap_bps: Option<u64>) {
        let cap = cap_bps.unwrap_or(u64::MAX).min(self.config.max_bps);
        self.cap_bps = cap.max(1) as f64;
    }

    /// Processes receiver statistics. `app_limited` is `true` if the sender ran out of data to
    /// send since the previous call, in which case low delivery rates are not trusted.
    /// `next_pn` is the packet number the sender uses next: packets from it on are sent at the
    /// rate set by this call, which attributes them to the current probe phase.
    pub fn on_stats(
        &mut self,
        now: Instant,
        stats: &SessionStats,
        app_limited: bool,
        rtt: Duration,
        next_pn: u64,
    ) {
        self.sample_queue(now, stats, rtt);
        self.record_settled(now, stats);
        self.record_delivery(now, stats, rtt, app_limited);
        if stats.packets > 0 {
            self.packet_bytes = stats.bytes as f64 / stats.packets as f64;
        }
        if app_limited {
            self.last_app_limited = Some(now);
        }
        let recent_delivery = self.delivery_rate(rtt.max(DELIVERY_WINDOW));
        let Some(anchor) = self.anchor else {
            self.anchor = Some(*stats);
            return;
        };
        if stats.highest_pn < anchor.highest_pn || stats.timestamp_us <= anchor.timestamp_us {
            return;
        }
        let sent = stats.highest_pn - anchor.highest_pn;
        let elapsed_us = stats.timestamp_us - anchor.timestamp_us;
        if sent < MIN_SAMPLE_PACKETS && elapsed_us < MIN_SAMPLE_INTERVAL.as_micros() as u64 {
            return;
        }
        self.anchor = Some(*stats);

        // Loss is measured on the receiver's settled counters: packets overtaken by reordering
        // would otherwise look lost until they arrive.
        let settled_sent = stats.settled_pn.saturating_sub(anchor.settled_pn);
        let settled_received = stats.settled_packets.saturating_sub(anchor.settled_packets);
        if settled_sent > 0 {
            // Not clamped: late packets beyond the settling lag can still make a sample
            // negative, and clamping would bias the estimate upwards.
            let loss = 1.0 - settled_received as f64 / settled_sent as f64;
            // Time-based moving average (time constant LOSS_TIME_CONSTANT) so single samples
            // carry little weight; the first samples are averaged arithmetically so the
            // estimate is usable right away.
            self.loss_estimate_samples += 1;
            let elapsed = elapsed_us as f64 / 1e6;
            let weight = (1.0 - (-elapsed / LOSS_TIME_CONSTANT.as_secs_f64()).exp())
                .max(1.0 / f64::from(self.loss_estimate_samples));
            self.loss_estimate += weight * (loss - self.loss_estimate);
            self.loss_estimate = self.loss_estimate.clamp(-1.0, 1.0);
        }
        self.loss_interval_sent += settled_sent;
        self.loss_interval_received += settled_received;
        self.round_sent += settled_sent;
        self.round_received += settled_received;
        self.slice.0 += settled_sent;
        self.slice.1 += settled_received;
        if self.slice.0 >= MIN_SLICE_PACKETS {
            push_bounded(&mut self.round_slices, self.slice, MAX_REPORT_SAMPLES);
            self.slice = (0, 0);
        }
        if now.duration_since(self.loss_interval_start) >= rtt.max(MIN_LOSS_INTERVAL)
            && self.loss_interval_sent >= MIN_SAMPLE_PACKETS
        {
            let loss = 1.0 - self.loss_interval_received as f64 / self.loss_interval_sent as f64;
            self.loss_samples.push_back((now, loss.clamp(0.0, 1.0)));
            self.loss_interval_start = now;
            self.loss_interval_sent = 0;
            self.loss_interval_received = 0;
        }
        while let Some(&(time, _)) = self.loss_samples.front() {
            if now.duration_since(time) > LOSS_WINDOW {
                self.loss_samples.pop_front();
            } else {
                break;
            }
        }

        if !self.config.adaptive {
            return;
        }

        // Delivery over a window, not per report: per-report samples (~10 ms) vary by tens of
        // percent with timestamp noise, and a receiver that stalls now and then delivers at its
        // peak rate in any window without a stall; the maximum below would follow those peaks.
        // Startup uses shorter windows for fast growth (its overshoot ends it); afterwards they
        // span DELIVERY_WINDOW or a round trip.
        let sample_window = match self.mode {
            Mode::Startup => STARTUP_BANDWIDTH_SAMPLE,
            Mode::ProbeBandwidth => DELIVERY_WINDOW.max(rtt),
        };
        let delivered_bps = self.delivery_rate(sample_window).unwrap_or_else(|| {
            stats.bytes.saturating_sub(anchor.bytes) as f64 * 8.0 * 1e6 / elapsed_us as f64
        });
        let window = (rtt * 10).max(Duration::from_millis(500));
        // While the sender is idle, old samples are kept (as in BBR): otherwise the first
        // sample after a pause longer than the window, which covers the idle time, became
        // the maximum and collapsed the rate, recovering only by 1.25x per gain cycle.
        while !app_limited && let Some(&(time, _)) = self.bandwidth_samples.front() {
            if now.duration_since(time) > window {
                self.bandwidth_samples.pop_front();
            } else {
                break;
            }
        }
        let previous_max = self.max_bandwidth();
        if !app_limited || delivered_bps > previous_max {
            push_bounded(
                &mut self.bandwidth_samples,
                (now, delivered_bps),
                MAX_REPORT_SAMPLES,
            );
        }
        let bandwidth = self.max_bandwidth();
        if bandwidth <= 0.0 {
            return;
        }
        let random_loss = self.random_loss();
        self.uncapped_bps = bandwidth / (1.0 - random_loss);
        // A standing queue (judged on packets sent after the last drain): the rate exceeds what
        // the path or the receiver takes, whatever the bandwidth estimate says. (In startup, see
        // `advance_mode`.)
        if self.mode == Mode::ProbeBandwidth
            && !app_limited
            && self.queue_drain_until.is_none()
            && self.queued(now, self.queue_delay, rtt)
            && let Some(delivered) = recent_delivery
        {
            self.drain_queue(now, delivered, rtt);
            self.uncapped_bps = self.max_bandwidth() / (1.0 - random_loss);
        }
        let target = self.uncapped_bps.min(self.ceiling_bps);

        if let Some(until) = self.queue_drain_until {
            if now < until {
                self.rate_bps = QUEUE_DRAIN_GAIN * target;
            } else {
                // Drained: cruise, and judge the queue again on what is sent from now on.
                self.queue_drain_until = None;
                self.queue_holdoff_pn = next_pn;
                self.cycle_index = 2;
                self.cycle_start = now;
                self.phase_start_pn = Some(next_pn);
                self.phase_rate = (0.0, 0);
                self.phase_app_limited = false;
                self.probe_retries = 0;
                self.rate_bps = target;
            }
        } else {
            self.advance_mode(now, app_limited, rtt, next_pn, bandwidth, recent_delivery);
        }
        self.rate_bps = self
            .rate_bps
            .clamp(self.config.min_bps as f64, self.config.max_bps as f64);
        if tracing::enabled!(tracing::Level::DEBUG)
            && self
                .last_log
                .is_none_or(|last| now.duration_since(last) >= LOG_INTERVAL)
        {
            self.last_log = Some(now);
            tracing::debug!(
                mode = ?self.mode,
                rate_mbps = (self.rate_bps / 1e6) as u64,
                bandwidth_mbps = (bandwidth / 1e6) as u64,
                ceiling_mbps = if self.ceiling_bps.is_finite() {
                    (self.ceiling_bps / 1e6) as i64
                } else {
                    -1
                },
                delivered_mbps = (delivered_bps / 1e6) as u64,
                queue_ms = format_args!("{:.1}", self.queue_delay.as_secs_f64() * 1e3),
                draining = self.queue_drain_until.is_some(),
                random_loss = format_args!("{random_loss:.4}"),
                drain_phases = self.drain_losses.len(),
                loss_estimate = format_args!("{:.4}", self.loss_estimate),
                app_limited,
                phase = self.cycle_index,
                sender_limited = self.sender_limited,
                "rate controller"
            );
        }
    }

    /// Startup growth and exit, or the probe cycle.
    fn advance_mode(
        &mut self,
        now: Instant,
        app_limited: bool,
        rtt: Duration,
        next_pn: u64,
        bandwidth: f64,
        recent_delivery: Option<f64>,
    ) {
        let target = self.uncapped_bps.min(self.ceiling_bps);
        match self.mode {
            Mode::Startup => {
                // A queue (short filter) holds the rate until the round's verdict.
                let queued = self.queued(now, self.fast_queue_delay, rtt);
                if !app_limited && !queued {
                    self.rate_bps = self.rate_bps.max(2.0 * target);
                }
                self.phase_app_limited |= app_limited;
                // A rate increase shows up in delivery samples one round trip later, so growth
                // is judged once per round trip (as in BBR), not once per sample.
                let round = now.duration_since(self.round_start);
                if round >= rtt.max(MIN_SAMPLE_INTERVAL) {
                    // Did the sender keep up with the doubled rate this round?
                    let fell_short = self
                        .round_start_pn
                        .filter(|_| !self.phase_app_limited)
                        .and_then(|start_pn| self.fell_short(start_pn, next_pn, round));
                    self.round_start = now;
                    self.round_start_pn = Some(next_pn);
                    self.phase_rate = (0.0, 0);
                    self.phase_app_limited = false;
                    let loss_overshoot = self.startup_overshoot();
                    let grew = bandwidth > self.full_bandwidth * 1.25;
                    if grew {
                        self.full_bandwidth = bandwidth;
                        self.full_bandwidth_rounds = 0;
                    } else if !app_limited {
                        self.full_bandwidth_rounds += 1;
                    }
                    // A queue in a round without growth: the doubled rate exceeds the capacity.
                    // (A queue alone could be jitter; ending startup early by mistake would
                    // leave only the slow growth of the probe cycle.)
                    let queue_overshoot = !grew && !app_limited && queued;
                    if self.full_bandwidth_rounds >= 3 || loss_overshoot || queue_overshoot {
                        // After an overshoot the bandwidth maximum holds samples of the
                        // overflowing rounds; what got through over the last round trip is the
                        // capacity.
                        if (loss_overshoot || queue_overshoot)
                            && let Some(delivered) = recent_delivery
                        {
                            self.reset_bandwidth(now, delivered, rtt);
                            self.uncapped_bps = self.max_bandwidth() / (1.0 - self.random_loss());
                        }
                        let target = self.uncapped_bps.min(self.ceiling_bps);
                        // Drain the queue startup built before cruising.
                        self.mode = Mode::ProbeBandwidth;
                        self.cycle_index = 1;
                        self.cycle_start = now;
                        self.phase_start_pn = Some(next_pn);
                        self.phase_rate = (0.0, 0);
                        self.phase_app_limited = false;
                        self.probe_retries = 0;
                        self.queue_holdoff_pn = next_pn;
                        self.probe_again = false;
                        self.after_startup = true;
                        self.startup_exit_bps = self.max_bandwidth();
                        self.rate_bps = PROBE_GAINS[1] * target;
                        // Growth stopped without overflow or a queue, and the sender did not
                        // send at the doubled rate: its own speed is the limit. Judged here as
                        // the next probe would judge it, since that probe can be a transfer
                        // away: in warm benchmark transfers on Windows (0.8 s, as long as a gain
                        // cycle) probes kept falling into the gaps between transfers, where
                        // they are not measured, and the sender waited for the pacer 50–150 ms
                        // per transfer.
                        self.sender_limited =
                            !loss_overshoot && !queue_overshoot && fell_short == Some(true);
                        tracing::debug!(
                            loss_overshoot,
                            queue_overshoot,
                            sender_limited = self.sender_limited,
                            queue_ms = self.queue_delay.as_secs_f64() * 1e3,
                            bandwidth_mbps = (self.max_bandwidth() / 1e6) as u64,
                            "startup ended"
                        );
                    }
                }
                if matches!(self.mode, Mode::Startup) {
                    let maximum = (self.config.max_bps as f64).min(self.cap_bps);
                    self.phase_rate.0 += self.rate_bps.min(maximum);
                    self.phase_rate.1 += 1;
                }
            }
            Mode::ProbeBandwidth => {
                // At least as long as a bandwidth sample: a shorter probe phase would be
                // averaged with the drain phase after it and never raise the maximum.
                let phase = rtt.max(DELIVERY_WINDOW);
                if std::mem::take(&mut self.probe_again) && self.cycle_index != 0 {
                    // The last probe paid off: probe again now (the interrupted phase is not
                    // measured).
                    self.cycle_index = 0;
                    self.cycle_start = now;
                    self.phase_start_pn = Some(next_pn);
                    self.phase_rate = (0.0, 0);
                    self.phase_app_limited = false;
                    self.probe_retries = 0;
                }
                let elapsed = now.duration_since(self.cycle_start);
                self.phase_app_limited |= app_limited;
                if elapsed >= phase {
                    let gain = PROBE_GAINS[self.cycle_index];
                    // A phase in which the sender ran out of data (a transfer's tail, the gap
                    // before the next) measures the gap, not the path: its low delivery rate
                    // made every later probe "pay off" against it (probes repeated behind a
                    // full 1 Gbit/s link, 3.3 -> 6.8% loss) and set a ceiling far below the
                    // capacity, and a probe short of data looked sender-limited.
                    if let Some(start_pn) = self.phase_start_pn
                        && next_pn > start_pn
                        && !self.phase_app_limited
                    {
                        push_bounded(
                            &mut self.pending_phases,
                            PhaseRange {
                                start_pn,
                                end_pn: next_pn,
                                gain,
                            },
                            MAX_PENDING_PHASES,
                        );
                        // Did the probe send at its pacing rate, or was the sender slower?
                        if gain > 1.0
                            && let Some(fell_short) = self.fell_short(start_pn, next_pn, elapsed)
                        {
                            self.sender_limited = fell_short;
                        }
                    } else if gain > 1.0 && !self.phase_app_limited {
                        self.sender_limited = false;
                    }
                    // A probe cut short by a lack of data is repeated if no probe was measured
                    // for a whole cycle (or since startup): warm transfers last about one gain
                    // cycle, and probes kept falling on their ends, unmeasured (Linux: the
                    // estimate stayed at 2.9 Gbit/s for a whole session with a client that
                    // takes 5). Repeating every cut probe added probes behind a full 1 Gbit/s
                    // link (simulated overflow 1.9 -> 2.5%).
                    let cycle = phase * PROBE_GAINS.len() as u32;
                    if gain > 1.0 && !self.phase_app_limited {
                        self.probe_measured_at = Some(now);
                    }
                    let retry = gain > 1.0
                        && self.phase_app_limited
                        && self.probe_retries < MAX_PROBE_RETRIES
                        && self
                            .probe_measured_at
                            .is_none_or(|at| now.duration_since(at) >= cycle);
                    // A probe that fell short of its rate because the sender ran out of data
                    // queued little, and the gap emptied the rest: a drain after it only
                    // underfed the path (Linux: warm transfers began at 0.75x of the estimate
                    // for 100 ms, the probe having fallen on the previous transfer's end).
                    let nothing_to_drain = gain > 1.0
                        && self.phase_app_limited
                        && self.phase_start_pn.is_some_and(|start_pn| {
                            self.fell_short(start_pn, next_pn, elapsed) != Some(false)
                        });
                    self.phase_start_pn = Some(next_pn);
                    self.phase_rate = (0.0, 0);
                    self.phase_app_limited = false;
                    // After startup's drain, two cruise phases (enough to compare a probe with)
                    // instead of six: if startup ended too early, probing starts 400 ms sooner.
                    self.cycle_index = if retry {
                        self.probe_retries += 1;
                        0
                    } else {
                        self.probe_retries = 0;
                        if self.cycle_index == 1 && std::mem::take(&mut self.after_startup) {
                            PROBE_GAINS.len() - 2
                        } else if nothing_to_drain {
                            2
                        } else {
                            (self.cycle_index + 1) % PROBE_GAINS.len()
                        }
                    };
                    self.cycle_start = now;
                }
                // At the configured maximum the path takes more than the sender may send:
                // there is nothing to probe or drain (a probe could not make up for the drain),
                // and loss at that rate is random.
                let maximum = (self.config.max_bps as f64).min(self.cap_bps);
                let mut gain = PROBE_GAINS[self.cycle_index];
                // A probe that could not send more than cruising: the sender's own speed is the
                // limit, not the path. Pacing then protects nothing, and every phase paces at
                // the probe gain, which the sender does not reach: draining (and cruising at
                // exactly the estimate, which the sender's speed varies around) only slowed it
                // (measured on Windows: 5% of the time waiting for the pacer, 8–14% less
                // goodput with loss or jitter). A queue ends this; so does a probe that sends
                // more again.
                if self.sender_limited && self.queue_delay < QUEUE_EMPTY {
                    gain = PROBE_GAINS[0];
                }
                self.rate_bps = if target >= maximum {
                    maximum
                } else {
                    gain * target
                };
                self.phase_rate.0 += self.rate_bps.min(maximum);
                self.phase_rate.1 += 1;
            }
        }
    }

    /// Whether the sender sent clearly less than it was paced at (`phase_rate`) from packet
    /// `start_pn` on, `elapsed` ago: its own speed is the limit. `None` before any rate or
    /// packet size is known.
    fn fell_short(&self, start_pn: u64, next_pn: u64, elapsed: Duration) -> Option<bool> {
        if self.phase_rate.1 == 0 || self.packet_bytes <= 0.0 || elapsed.is_zero() {
            return None;
        }
        let sent_bps = next_pn.saturating_sub(start_pn) as f64 * self.packet_bytes * 8.0
            / elapsed.as_secs_f64();
        let paced_bps = self.phase_rate.0 / f64::from(self.phase_rate.1);
        Some(sent_bps < SENDER_LIMITED_PROBE * paced_bps)
    }

    /// Random (rate-independent) loss: the lowest loss of the drain phases of the last
    /// `LOSS_WINDOW`, or, before any drain phase was measured (startup, very low rates), of the
    /// recent loss intervals.
    fn random_loss(&self) -> f64 {
        let lowest = if self.drain_losses.is_empty() {
            self.loss_samples
                .iter()
                .map(|&(_, loss)| loss)
                .fold(f64::INFINITY, f64::min)
        } else {
            self.drain_losses
                .iter()
                .map(|(_, phase)| phase.loss)
                .fold(f64::INFINITY, f64::min)
        };
        if lowest.is_finite() {
            lowest.clamp(0.0, MAX_COMPENSATED_LOSS)
        } else {
            0.0
        }
    }

    /// Ends a startup round: `true` if its loss jumped above the lowest round loss so far,
    /// i.e. the doubled rate overflowed the bottleneck. Rounds with fewer than
    /// `MIN_STARTUP_ROUND_PACKETS` are ignored: at the initial rate a round holds only ~100
    /// packets, too few to tell random loss from overflow.
    ///
    /// The round is judged by its slices (one per report, at least `MIN_SLICE_PACKETS`), not
    /// its total: overflow loses packets in every slice from the moment the queue is full, so
    /// the latest half of the slices (at least 3) must all show the excess. Outages lose
    /// packets in a few slices only; judged by the total, two 1 ms outages in a 50 ms round
    /// (26% of rounds at 2% loss) looked like overflow and ended startup at a fraction of the
    /// capacity. With fewer than 4 slices (round trips under ~40 ms) the total decides.
    fn startup_overshoot(&mut self) -> bool {
        let (sent, received) = (self.round_sent, self.round_received);
        self.round_sent = 0;
        self.round_received = 0;
        let slices = std::mem::take(&mut self.round_slices);
        self.slice = (0, 0);
        if sent < MIN_STARTUP_ROUND_PACKETS {
            return false;
        }
        let loss = (1.0 - received as f64 / sent as f64).clamp(0.0, 1.0);
        let (lowest, lowest_packets) = self.startup_min_loss;
        if loss < lowest {
            self.startup_min_loss = (loss, sent);
        }
        if !lowest.is_finite() {
            return false;
        }
        // Whether a loss over `packets` exceeds the lowest round loss by more than `margin`
        // plus three standard errors of the difference.
        let excess = |loss: f64, packets: u64, margin: f64| {
            let pooled = loss.max(lowest);
            let error =
                (pooled * (1.0 - pooled) * (1.0 / packets as f64 + 1.0 / lowest_packets as f64))
                    .sqrt();
            loss > lowest + margin + 3.0 * error
        };
        if slices.len() < 4 {
            return excess(loss, sent, STARTUP_EXCESS_LOSS);
        }
        let slice_excess: Vec<bool> = slices
            .iter()
            .map(|&(sent, received)| {
                excess(
                    (1.0 - received as f64 / sent as f64).clamp(0.0, 1.0),
                    sent,
                    STARTUP_EXCESS_LOSS,
                )
            })
            .collect();
        let trailing = slices.len().div_ceil(2).max(3);
        if slice_excess
            .iter()
            .rev()
            .take(trailing)
            .all(|&excess| excess)
        {
            return true;
        }
        // A large total excess with most slices above the baseline: a receiver whose delivery
        // comes in bursts empties the queue in some slices, which kept the test above from
        // deciding (in a simulation 14% instead of 8% overflow in the first 2 s). One long
        // outage exceeds in a slice or two only.
        excess(loss, sent, STARTUP_LARGE_EXCESS)
            && slice_excess.iter().filter(|&&excess| excess).count() * 2 >= slices.len()
    }

    /// Keeps receiver statistics with new settled counters and measures the phases they
    /// complete.
    fn record_settled(&mut self, now: Instant, stats: &SessionStats) {
        if self
            .settled_history
            .back()
            .is_some_and(|last| stats.settled_pn <= last.settled_pn)
        {
            return;
        }
        push_bounded(&mut self.settled_history, *stats, MAX_SETTLED_HISTORY);
        while let Some(&range) = self.pending_phases.front() {
            if stats.settled_pn + 1 < range.end_pn {
                break;
            }
            self.pending_phases.pop_front();
            // A drain phase sent into a standing queue may have overflowed it: its loss is not
            // the random loss.
            let queued = self.queued_in(range);
            if range.gain < 1.0 && queued {
                continue;
            }
            if let Some(measured) = self.measure_phase(range) {
                self.on_phase_measured(now, range.gain, measured, queued);
            }
        }
        // Keep one snapshot before the oldest range still needed.
        let keep_from = self
            .pending_phases
            .front()
            .map(|range| range.start_pn)
            .or(self.phase_start_pn)
            .unwrap_or(stats.settled_pn);
        while self
            .settled_history
            .get(1)
            .is_some_and(|next| next.settled_pn <= keep_from)
        {
            self.settled_history.pop_front();
        }
        while self.queued_pns.front().is_some_and(|&pn| pn < keep_from) {
            self.queued_pns.pop_front();
        }
        while let Some(&(time, _)) = self.drain_losses.front() {
            if now.duration_since(time) > LOSS_WINDOW {
                self.drain_losses.pop_front();
            } else {
                break;
            }
        }
    }

    /// Loss over the settled packets inside `range` (between the first snapshot at or after its
    /// start and the last one before its end), and the delivery rate between those snapshots.
    fn measure_phase(&self, range: PhaseRange) -> Option<PhaseLoss> {
        let first = self
            .settled_history
            .iter()
            .find(|s| s.settled_pn >= range.start_pn)?;
        let last = self
            .settled_history
            .iter()
            .rev()
            .find(|s| s.settled_pn < range.end_pn)?;
        let packets = last.settled_pn.checked_sub(first.settled_pn)?;
        if packets < MIN_PHASE_PACKETS {
            return None;
        }
        let received = last.settled_packets.saturating_sub(first.settled_packets);
        Some(PhaseLoss {
            loss: (1.0 - received as f64 / packets as f64).clamp(0.0, 1.0),
            packets,
            delivered_bytes: last.bytes.saturating_sub(first.bytes),
            elapsed_us: last.timestamp_us.saturating_sub(first.timestamp_us).max(1),
        })
    }

    fn on_phase_measured(&mut self, now: Instant, gain: f64, measured: PhaseLoss, queued: bool) {
        if gain < 1.0 {
            self.drain_losses.push_back((now, measured));
            return;
        }
        // Random loss as an unbiased mean with its standard error (the minimum used for
        // compensation is biased low by noise and would make random loss look like excess).
        let random = match summarize(self.drain_losses.iter().map(|(_, phase)| phase)) {
            Some(summary) => summary,
            None => Summary {
                mean: self.random_loss(),
                error: 0.0,
            },
        };
        if gain > 1.0 {
            // A probe above the ceiling without excess loss: raise the ceiling to what the
            // probe delivered (at most by CEILING_GROWTH). At a full bottleneck the probe
            // delivers no more than the capacity, so the ceiling stays; a blind increase let
            // the following cruise phases overflow until the next overflow test.
            let error = binomial_error(measured.loss, measured.packets).hypot(random.error);
            let clean = measured.loss <= random.mean + EXCESS_LOSS + 3.0 * error;
            let delivered =
                measured.delivered_bps() / (1.0 - random.mean.clamp(0.0, MAX_COMPENSATED_LOSS));
            // Only growth clearly beyond measurement noise counts.
            if clean && self.ceiling_bps.is_finite() && delivered > self.ceiling_bps * 1.1 {
                self.ceiling_bps = delivered.min(self.ceiling_bps * CEILING_GROWTH);
                if self.ceiling_bps >= self.uncapped_bps {
                    self.ceiling_bps = f64::INFINITY;
                }
            }
            // The probe's packets got through clearly faster than cruising, without a queue:
            // the path has room, so probe again right away instead of a drain and six cruise
            // phases (as BBRv2's ProbeBW_UP). A too low estimate (startup ended early, a stall,
            // traffic that left) then grows 25% per probe instead of per 800 ms cycle; a full
            // path ends it (delivery stops growing, or a queue builds). Loss is no criterion:
            // overflow cannot raise the delivery rate, random loss scales with it, and an
            // outage in a probe (1 ms outages) broke the chain.
            // In a chain of probes, each must beat the one before: there are no cruise phases
            // in between, and against the last cruise rate every probe of a full path "paid
            // off" again (a unit test ended at 1.5x the bottleneck).
            let reference = self.probe_reference.take().or_else(|| {
                (!self.cruise_losses.is_empty()).then(|| delivered_bps(self.cruise_losses.iter()))
            });
            if !queued
                && let Some(reference) = reference
                && measured.delivered_bps() >= PROBE_PAYOFF * reference
            {
                self.probe_again = true;
                self.probe_reference = Some(measured.delivered_bps());
            }
            return;
        }
        self.cruise_losses.push_back(measured);
        while self.cruise_losses.len() > CRUISE_PHASES {
            self.cruise_losses.pop_front();
        }
        if let Some(ceiling) = overflow_ceiling(&self.cruise_losses, random) {
            tracing::debug!(
                ceiling_mbps = (ceiling / 1e6) as u64,
                random_loss = format_args!("{:.4}", random.mean),
                "loss above the random floor while cruising: capping the rate"
            );
            self.ceiling_bps = self.ceiling_bps.min(ceiling);
            self.cruise_losses.clear();
        } else if self.ceiling_bps.is_finite() && self.cruise_losses.len() >= CRUISE_PHASES {
            // Capped, and the cruise phases still lose somewhat more than random: the ceiling
            // (set from one noisy measurement) is a little above the capacity, by less than the
            // overflow test detects. Move it halfway to the capacity measured now, so noise
            // averages out over cycles instead of persisting (a minimum would ratchet down).
            if let Some(cruise) = summarize(self.cruise_losses.iter())
                && cruise.mean - random.mean > EXCESS_LOSS / 2.0
            {
                let measured = delivered_bps(self.cruise_losses.iter())
                    / (1.0 - random.mean.clamp(0.0, MAX_COMPENSATED_LOSS));
                if measured > 0.0 {
                    self.ceiling_bps = (self.ceiling_bps + measured) / 2.0;
                }
                self.cruise_losses.clear();
            }
        }
    }

    fn max_bandwidth(&self) -> f64 {
        self.bandwidth_samples
            .iter()
            .map(|&(_, bandwidth)| bandwidth)
            .fold(0.0, f64::max)
    }
}

/// Mean loss of a set of phases (packet-weighted) and its standard error.
#[derive(Clone, Copy, Debug)]
struct Summary {
    mean: f64,
    error: f64,
}

/// Summarizes phase losses. The standard error comes from the spread of the phases
/// themselves when there are several (bursty random loss spreads them widely), or is binomial,
/// whichever is larger.
fn summarize<'a>(phases: impl Iterator<Item = &'a PhaseLoss>) -> Option<Summary> {
    let phases: Vec<&PhaseLoss> = phases.collect();
    let packets: u64 = phases.iter().map(|phase| phase.packets).sum();
    if packets == 0 {
        return None;
    }
    let mean = phases
        .iter()
        .map(|phase| phase.loss * phase.packets as f64)
        .sum::<f64>()
        / packets as f64;
    let count = phases.len() as f64;
    let empirical = if phases.len() >= 2 {
        let plain_mean = phases.iter().map(|phase| phase.loss).sum::<f64>() / count;
        let variance = phases
            .iter()
            .map(|phase| (phase.loss - plain_mean).powi(2))
            .sum::<f64>()
            / (count - 1.0);
        (variance / count).sqrt()
    } else {
        0.0
    };
    Some(Summary {
        mean,
        error: empirical.max(binomial_error(mean, packets)),
    })
}

/// Ceiling for the pacing target if the cruise phases lost clearly more than the drain
/// phases (`random`): the cruise phases' mean delivery rate, compensated for the random loss
/// only. "Clearly" is `EXCESS_LOSS` plus three standard errors of the difference.
fn overflow_ceiling(phases: &VecDeque<PhaseLoss>, random: Summary) -> Option<f64> {
    if phases.len() < 3 {
        return None;
    }
    let cruise = summarize(phases.iter())?;
    let error = cruise.error.hypot(random.error);
    if cruise.mean - random.mean <= EXCESS_LOSS + 3.0 * error {
        return None;
    }
    let delivered = delivered_bps(phases.iter());
    let random_loss = random.mean.clamp(0.0, MAX_COMPENSATED_LOSS);
    (delivered > 0.0).then(|| delivered / (1.0 - random_loss))
}

/// Token-bucket pacer measured in bytes.
pub struct Pacer {
    tokens: f64,
    last: Instant,
}

impl Pacer {
    pub fn new(now: Instant) -> Pacer {
        Pacer {
            tokens: 0.0,
            last: now,
        }
    }

    fn burst_bytes(rate_bps: f64) -> f64 {
        // Allow bursts of ~2 ms of data (at least 64 KiB, enough for one GSO batch).
        (rate_bps / 8.0 * 0.002).max(64.0 * 1024.0)
    }

    /// Adds tokens for the time elapsed since the previous refill.
    pub fn refill(&mut self, now: Instant, rate_bps: f64) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * rate_bps / 8.0).min(Self::burst_bytes(rate_bps));
    }

    /// Consumes `bytes` tokens if available.
    pub fn try_consume(&mut self, bytes: usize) -> bool {
        if self.tokens >= bytes as f64 {
            self.tokens -= bytes as f64;
            true
        } else {
            false
        }
    }

    /// Time until `bytes` tokens are available at `rate_bps`.
    pub fn time_until(&self, bytes: usize, rate_bps: f64) -> Duration {
        let missing = bytes as f64 - self.tokens;
        if missing <= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(missing * 8.0 / rate_bps.max(1.0))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(pn: u64, packets: u64, bytes: u64, us: u64) -> SessionStats {
        SessionStats {
            highest_pn: pn,
            packets,
            bytes,
            timestamp_us: us,
            reorder_distance: 0,
            settled_pn: pn,
            settled_packets: packets,
        }
    }

    #[test]
    fn reordering_does_not_bias_loss_estimate() {
        let start = Instant::now();
        let mut controller = RateController::new(RateConfig::fixed(100_000_000), start);
        controller.on_stats(
            start,
            &stats(0, 0, 0, 0),
            false,
            Duration::from_millis(10),
            0,
        );
        // No loss, but late packets make consecutive samples alternate between "10% missing"
        // and "10% more received than sent".
        let (mut pn, mut packets) = (0u64, 0u64);
        for i in 1..=200u64 {
            pn += 1000;
            packets += if i % 2 == 1 { 900 } else { 1100 };
            controller.on_stats(
                start + Duration::from_millis(20 * i),
                &stats(pn, packets, packets * 1400, i * 20_000),
                false,
                Duration::from_millis(10),
                pn,
            );
        }
        assert!(
            controller.loss_estimate() < 0.03,
            "loss estimate {}",
            controller.loss_estimate()
        );
    }

    #[test]
    fn startup_reaches_bottleneck_on_long_rtt_paths() {
        let start = Instant::now();
        let config = RateConfig {
            adaptive: true,
            initial_bps: 10_000_000,
            min_bps: 1_000_000,
            max_bps: 10_000_000_000,
        };
        let mut controller = RateController::new(config, start);
        let bottleneck_bps = 1_000_000_000.0;
        let interval = Duration::from_millis(20);
        let rtt = Duration::from_millis(100);
        let lag = (rtt.as_millis() / interval.as_millis()) as usize;
        // The sender learns about its rate one round trip later.
        let mut history = std::collections::VecDeque::from(vec![config.initial_bps as f64; lag]);
        let (mut pn, mut packets, mut bytes, mut now_us) = (0u64, 0u64, 0u64, 0u64);
        let mut now = start;
        controller.on_stats(now, &stats(0, 0, 0, 0), false, rtt, 0);
        for _ in 0..120 {
            history.push_back(controller.rate_bps());
            let sent_bps = history.pop_front().unwrap();
            let delivered_bps = sent_bps.min(bottleneck_bps);
            let seconds = interval.as_secs_f64();
            pn += (sent_bps * seconds / 8.0 / 1400.0) as u64;
            let delivered = (delivered_bps * seconds / 8.0 / 1400.0) as u64;
            packets += delivered;
            bytes += delivered * 1400;
            now += interval;
            now_us += interval.as_micros() as u64;
            controller.on_stats(now, &stats(pn, packets, bytes, now_us), false, rtt, pn);
        }
        let rate = controller.rate_bps();
        assert!(
            rate > bottleneck_bps * 0.7,
            "rate {rate} still far below the bottleneck after 2.4 s"
        );
    }

    #[test]
    fn fixed_rate_is_constant_and_tracks_loss() {
        let start = Instant::now();
        let mut controller = RateController::new(RateConfig::fixed(100_000_000), start);
        controller.on_stats(
            start,
            &stats(0, 0, 0, 0),
            false,
            Duration::from_millis(10),
            0,
        );
        for i in 1..=50u64 {
            controller.on_stats(
                start + Duration::from_millis(20 * i),
                &stats(i * 1000, i * 900, i * 900 * 1400, i * 20_000),
                false,
                Duration::from_millis(10),
                i * 1000,
            );
        }
        assert_eq!(controller.rate_bps(), 100_000_000.0);
        assert!((controller.loss_estimate() - 0.1).abs() < 0.01);
    }

    #[test]
    fn adaptive_converges_to_bottleneck_with_random_loss() {
        let start = Instant::now();
        let config = RateConfig {
            adaptive: true,
            initial_bps: 10_000_000,
            min_bps: 1_000_000,
            max_bps: 10_000_000_000,
        };
        let mut controller = RateController::new(config, start);
        let bottleneck_bps = 400_000_000.0;
        let random_loss = 0.05;
        let packet_bytes = 1400.0;
        let interval = Duration::from_millis(20);
        let (mut pn, mut packets, mut bytes, mut now_us) = (0u64, 0u64, 0u64, 0u64);
        let mut now = start;
        controller.on_stats(now, &stats(0, 0, 0, 0), false, interval, 0);
        for _ in 0..500 {
            let send_bps = controller.rate_bps();
            let sent = (send_bps * interval.as_secs_f64() / 8.0 / packet_bytes) as u64;
            let delivered_bps = send_bps.min(bottleneck_bps) * (1.0 - random_loss);
            let delivered = (delivered_bps * interval.as_secs_f64() / 8.0 / packet_bytes) as u64;
            pn += sent;
            packets += delivered;
            bytes += delivered * packet_bytes as u64;
            now += interval;
            now_us += interval.as_micros() as u64;
            controller.on_stats(now, &stats(pn, packets, bytes, now_us), false, interval, pn);
        }
        let rate = controller.rate_bps();
        assert!(
            rate > bottleneck_bps * 0.7 && rate < bottleneck_bps * 1.4,
            "rate {rate} not near bottleneck"
        );
    }

    #[test]
    fn idle_periods_do_not_collapse_the_rate() {
        let start = Instant::now();
        let config = RateConfig {
            adaptive: true,
            initial_bps: 10_000_000,
            min_bps: 1_000_000,
            max_bps: 10_000_000_000,
        };
        let mut controller = RateController::new(config, start);
        let bottleneck_bps = 400_000_000.0;
        let interval = Duration::from_millis(20);
        let (mut pn, mut packets, mut now_us) = (0u64, 0u64, 0u64);
        let mut now = start;
        controller.on_stats(now, &stats(0, 0, 0, 0), false, interval, 0);
        let mut step = |controller: &mut RateController, elapsed: Duration, send_bps: f64, idle| {
            let sent = (send_bps * elapsed.as_secs_f64() / 8.0 / 1400.0) as u64;
            pn += sent;
            packets += sent;
            now += elapsed;
            now_us += elapsed.as_micros() as u64;
            let sample = stats(pn, packets, packets * 1400, now_us);
            controller.on_stats(now, &sample, idle, interval, pn);
        };
        for _ in 0..300 {
            let send_bps = controller.rate_bps().min(bottleneck_bps);
            step(&mut controller, interval, send_bps, false);
        }
        let before = controller.rate_bps();
        assert!(before > bottleneck_bps * 0.7, "rate {before}");
        // Two seconds without anything to send (e.g. between transfers, or paused for lack of
        // feedback): samples in between, then one spanning a long gap.
        for _ in 0..100 {
            step(&mut controller, interval, 0.0, true);
        }
        step(&mut controller, Duration::from_secs(2), 1e6, true);
        let after = controller.rate_bps();
        assert!(
            after > bottleneck_bps * 0.5,
            "rate fell from {before} to {after}"
        );
    }

    /// Fluid model of a path: the sender paces at the controller's rate; packets cross a
    /// bottleneck of `capacity_bps` (times `burst_factor` in every `burst_every`-th 10 ms step,
    /// nothing in the first `stall_steps` of every `stall_every` steps: a receiver that stalls)
    /// with a FIFO queue of `queue_packets` (overflow is dropped), then lose `loss(step)` at
    /// random. The receiver reports the newest packet that left the queue, so a queue delays
    /// the reports' packet numbers as it delays real ones. Reports reach the controller one
    /// `rtt` later, their timestamps off by up to ±`timestamp_jitter` (packets arrive in batches
    /// and statistics are taken at slightly irregular times, so 10 ms delivery samples vary by
    /// ±20%) plus a delay drifting within ±`delay_drift` (interpolated between random values
    /// every 20 ms, like the emulator's correlated jitter).
    struct Path {
        capacity_bps: f64,
        queue_packets: f64,
        rtt: Duration,
        burst_every: u64,
        burst_factor: f64,
        stall_every: u64,
        stall_steps: u64,
        timestamp_jitter: Duration,
        delay_drift: Duration,
        /// The sender cannot send faster than this, whatever the pacing rate (its CPU).
        sender_bps: f64,
        /// The sender has nothing to send in the first `idle_steps` of every `idle_every` steps
        /// (gaps between transfers), and reports itself app-limited then.
        idle_every: u64,
        idle_steps: u64,
        /// From step `raise_at` on (if non-zero) the bottleneck serves `raised_bps` instead.
        raise_at: u64,
        raised_bps: f64,
    }

    /// Loss of each 10 ms step under outages that start at random (Poisson) and last
    /// `mean_ms` on average (exponentially distributed), covering `average` of the time: the
    /// emulator's `--loss-burst 1ms`. Outages longer than the rest of the step carry over.
    fn outages(seed: u64, average: f64, mean_ms: f64) -> impl FnMut(u64) -> f64 {
        use rand::{Rng, SeedableRng, rngs::StdRng};
        let mut rng = StdRng::seed_from_u64(seed);
        let starts_per_ms = (average / mean_ms).min(1.0);
        let mut carry = 0.0f64;
        move |_| {
            let mut lost = carry.min(10.0);
            carry = (carry - 10.0).max(0.0);
            for ms in 0..10 {
                if rng.random_bool(starts_per_ms) {
                    let length = -mean_ms * (1.0 - rng.random::<f64>()).ln();
                    let within = length.min(10.0 - f64::from(ms));
                    lost += within;
                    carry = carry.max(length - within);
                }
            }
            (lost / 10.0).min(1.0)
        }
    }

    /// Packets sent in one step, waiting in the bottleneck queue.
    struct Batch {
        first_pn: f64,
        last_pn: f64,
        accepted: f64,
        waiting: f64,
        survive: f64,
    }

    /// Totals of the last `measure` part of a simulation.
    #[derive(Debug)]
    struct Outcome {
        sent: f64,
        overflow: f64,
        delivered_bps: f64,
        mean_rate_bps: f64,
        /// Final controller state, for failure messages.
        ceiling_bps: f64,
        uncapped_bps: f64,
        random_loss: f64,
        drain_phases: usize,
        startup_exit_bps: f64,
        /// The sender-limited verdict right after startup.
        sender_limited_after_startup: Option<bool>,
    }

    const PACKET: f64 = 1400.0;

    fn simulate(
        config: RateConfig,
        path: &Path,
        duration: Duration,
        measure: Duration,
        mut loss: impl FnMut(u64) -> f64,
    ) -> Outcome {
        use rand::{Rng, SeedableRng, rngs::StdRng};
        // RATE_TRACE=<from ms>-<to ms> prints the state every 20 ms in that range.
        let trace_range = std::env::var("RATE_TRACE").ok().and_then(|range| {
            let (from, to) = range.split_once('-')?;
            Some(from.parse::<u64>().ok()?..to.parse::<u64>().ok()?)
        });
        let mut timing = StdRng::seed_from_u64(11);
        let start = Instant::now();
        let mut controller = RateController::new(config, start);
        let step = Duration::from_millis(10);
        let steps = (duration.as_millis() / step.as_millis()) as u64;
        let measured_from = steps - (measure.as_millis() / step.as_millis()) as u64;
        let lag = (path.rtt.as_millis() / step.as_millis()).max(1) as usize;
        let dt = step.as_secs_f64();
        let (mut sent_total, mut received_total, mut queue) = (0.0f64, 0.0f64, 0.0f64);
        let mut batches: VecDeque<Batch> = VecDeque::new();
        // Newest packet out of the queue, and its packets received so far.
        let mut newest_pn = 0.0f64;
        // Drift knots every 2 steps.
        let drift_us = path.delay_drift.as_micros() as f64;
        let mut knots = (0.0f64, 0.0f64);
        // Receiver state at the end of each step: (newest pn, received, delivered); reported
        // `lag` steps later.
        let mut history = VecDeque::new();
        let mut outcome = Outcome {
            sent: 0.0,
            overflow: 0.0,
            delivered_bps: 0.0,
            mean_rate_bps: 0.0,
            ceiling_bps: 0.0,
            uncapped_bps: 0.0,
            random_loss: 0.0,
            drain_phases: 0,
            startup_exit_bps: 0.0,
            sender_limited_after_startup: None,
        };
        let mut delivered_total = 0.0f64;
        for i in 0..steps {
            let rate = controller.rate_bps();
            let idle = path.idle_every > 0 && i % path.idle_every < path.idle_steps;
            let sent = if idle {
                0.0
            } else {
                rate.min(path.sender_bps) * dt / 8.0 / PACKET
            };
            // Send times, at 1 ms resolution within the step: the first whole packet sent from
            // then on (the fluid model's packet numbers are fractional).
            for k in 0..10u32 {
                if sent > 0.0 {
                    controller.on_send(
                        start + step * i as u32 + step * k / 10,
                        (sent_total + sent * f64::from(k) / 10.0).ceil() as u64,
                    );
                }
            }
            // Tail drop: this step's packets enter the queue as far as it has room (it drains
            // `service` during the step); the rest overflow.
            let stalled = path.stall_every > 0 && i % path.stall_every < path.stall_steps;
            let base = if path.raise_at > 0 && i >= path.raise_at {
                path.raised_bps
            } else {
                path.capacity_bps
            };
            let capacity = if stalled {
                0.0
            } else if path.burst_every > 0 && i % path.burst_every == 0 {
                base * path.burst_factor
            } else {
                base
            };
            let service = capacity * dt / 8.0 / PACKET;
            let accepted = sent.min((path.queue_packets - queue + service).max(0.0));
            let overflow = sent - accepted;
            let served = (queue + accepted).min(service);
            queue = queue + accepted - served;
            let step_loss = loss(i);
            batches.push_back(Batch {
                first_pn: sent_total,
                last_pn: sent_total + sent,
                accepted,
                waiting: accepted,
                survive: 1.0 - step_loss,
            });
            sent_total += sent;
            // The queue serves batches in order; the newest packet out is where it stopped.
            let mut to_serve = served;
            while let Some(batch) = batches.front_mut() {
                let take = to_serve.min(batch.waiting);
                batch.waiting -= take;
                to_serve -= take;
                received_total += take * batch.survive;
                delivered_total += take * batch.survive;
                if batch.accepted > 0.0 && take > 0.0 {
                    let done = 1.0 - batch.waiting / batch.accepted;
                    newest_pn = batch.first_pn + (batch.last_pn - batch.first_pn) * done;
                }
                if batch.waiting <= 1e-9 {
                    batches.pop_front();
                } else {
                    break;
                }
            }
            if i >= measured_from {
                outcome.sent += sent;
                outcome.overflow += overflow;
                outcome.delivered_bps += served * (1.0 - step_loss) * 8.0 * PACKET;
                outcome.mean_rate_bps += rate;
            }
            if i % 2 == 0
                && trace_range
                    .as_ref()
                    .is_some_and(|range| range.contains(&(i * 10)))
            {
                println!(
                    "{:>5} ms  rate {:>6.0}M  loss {:>4.2}  queue {:>6.0} pkts ({:>4.1} ms)  \
                     overflow {:>5.0}  est queue {:>5.1} ms  bw {:>6.0}M  ceiling {:>6.0}M  {:?}{}",
                    i * 10,
                    rate / 1e6,
                    step_loss,
                    queue,
                    queue / (capacity.max(1.0) / 8.0 / PACKET) * 1e3,
                    overflow,
                    controller.queue_delay.as_secs_f64() * 1e3,
                    controller.max_bandwidth() / 1e6,
                    if controller.ceiling_bps.is_finite() {
                        controller.ceiling_bps / 1e6
                    } else {
                        -1.0
                    },
                    controller.mode,
                    if controller.queue_drain_until.is_some() {
                        " draining"
                    } else {
                        ""
                    },
                );
            }
            if i % 2 == 0 {
                knots = (knots.1, timing.random_range(-1.0..=1.0) * drift_us);
            }
            let drift = knots.0 + (knots.1 - knots.0) * (i % 2) as f64 / 2.0;
            history.push_back((newest_pn, received_total, delivered_total, drift));
            if history.len() > lag {
                let (reported_pn, reported_received, reported_delivered, drift) =
                    history.pop_front().unwrap();
                let jitter = path.timestamp_jitter.as_micros() as i64;
                let offset = if jitter > 0 {
                    timing.random_range(-jitter..=jitter)
                } else {
                    0
                } + drift as i64;
                // The report was taken half a round trip ago; one-way delay is part of the
                // (unknown) clock offset.
                let taken_us = (i + 1 - lag as u64 / 2) * step.as_micros() as u64;
                let stats = SessionStats {
                    highest_pn: reported_pn as u64,
                    packets: reported_received as u64,
                    bytes: (reported_delivered * PACKET) as u64,
                    timestamp_us: (taken_us + 1_000_000).saturating_add_signed(offset),
                    reorder_distance: 0,
                    settled_pn: reported_pn as u64,
                    settled_packets: reported_received as u64,
                };
                let now = start + step * (i as u32 + 1);
                controller.on_stats(now, &stats, idle, path.rtt, sent_total as u64);
                if outcome.sender_limited_after_startup.is_none()
                    && !matches!(controller.mode, Mode::Startup)
                {
                    outcome.sender_limited_after_startup = Some(controller.sender_limited);
                }
            }
        }
        let measured = measure.as_secs_f64();
        outcome.delivered_bps /= measured;
        outcome.mean_rate_bps /= (steps - measured_from) as f64;
        outcome.ceiling_bps = controller.ceiling_bps;
        outcome.uncapped_bps = controller.uncapped_bps;
        outcome.random_loss = controller.random_loss();
        outcome.drain_phases = controller.drain_losses.len();
        outcome.startup_exit_bps = controller.startup_exit_bps;
        outcome
    }

    fn adaptive(max_bps: u64) -> RateConfig {
        RateConfig {
            adaptive: true,
            initial_bps: 50_000_000,
            min_bps: 1_000_000,
            max_bps,
        }
    }

    const BOTTLENECK: Path = Path {
        capacity_bps: 1e9,
        queue_packets: 1000.0,
        rtt: Duration::from_millis(50),
        burst_every: 0,
        burst_factor: 1.0,
        stall_every: 0,
        stall_steps: 0,
        timestamp_jitter: Duration::from_millis(2),
        delay_drift: Duration::ZERO,
        sender_bps: f64::INFINITY,
        idle_every: 0,
        idle_steps: 0,
        raise_at: 0,
        raised_bps: 0.0,
    };

    /// A 2 Gbit/s bottleneck with a 15 MB queue (like a receive buffer): deep enough that a
    /// small excess overflows only now and then.
    const DEEP_QUEUE: Path = Path {
        capacity_bps: 2e9,
        queue_packets: 11_000.0,
        ..BOTTLENECK
    };

    /// A receiver that processes 6 Gbit/s but stalls 20 ms of every 100 ms (4.8 Gbit/s on
    /// average), behind a 16 MiB buffer: the delivery samples after each stall show its peak
    /// rate. Pacing at the average fits the buffer.
    const STALLING_RECEIVER: Path = Path {
        capacity_bps: 6e9,
        queue_packets: 12_000.0,
        stall_every: 10,
        stall_steps: 2,
        ..BOTTLENECK
    };

    #[test]
    fn bursty_delivery_does_not_set_the_rate() {
        // A receiver that sometimes processes much faster than on average (3 Gbit/s for 10 ms
        // every 100 ms, else 1 Gbit/s: 1.2 Gbit/s on average). The bandwidth estimate (a
        // maximum) follows the peaks; the previous controller paced at ~7.5 Gbit/s here and
        // 84% overflowed. Even pacing exactly at the average overflows ~5% (the queue gains
        // ~1600 packets during the slow steps but holds 1000), hence the loose bound.
        let path = Path {
            burst_every: 10,
            burst_factor: 3.0,
            ..BOTTLENECK
        };
        let outcome = simulate(
            adaptive(10_000_000_000),
            &path,
            Duration::from_secs(30),
            Duration::from_secs(20),
            |_| 0.0,
        );
        let overflow = outcome.overflow / outcome.sent;
        assert!(overflow < 0.15, "overflow {overflow:.4}, {outcome:?}");
        assert!(outcome.mean_rate_bps < 1.5 * 1.2e9, "{outcome:?}");
        assert!(outcome.delivered_bps > 0.8 * 1.2e9, "{outcome:?}");
    }

    #[test]
    fn bottleneck_without_random_loss_is_not_overrun() {
        // Before the drain-phase floor, persistent overflow loss was learned as random loss
        // and compensated, keeping the sender above the bottleneck for good (6–12% loss).
        let outcome = simulate(
            adaptive(10_000_000_000),
            &BOTTLENECK,
            Duration::from_secs(20),
            Duration::from_secs(10),
            |_| 0.0,
        );
        let overflow = outcome.overflow / outcome.sent;
        assert!(overflow < 0.02, "overflow {overflow:.4}, {outcome:?}");
        assert!(outcome.delivered_bps > 0.9e9, "{outcome:?}");
    }

    #[test]
    fn bottleneck_with_random_loss_is_filled_but_not_overrun() {
        // 10% random loss after the bottleneck: compensated (the bottleneck stays full), but
        // overflow on top of it is not.
        let outcome = simulate(
            adaptive(10_000_000_000),
            &BOTTLENECK,
            Duration::from_secs(20),
            Duration::from_secs(10),
            |_| 0.1,
        );
        let overflow = outcome.overflow / outcome.sent;
        assert!(overflow < 0.02, "overflow {overflow:.4}, {outcome:?}");
        assert!(outcome.delivered_bps > 0.9e9 * 0.9, "{outcome:?}");
    }

    #[test]
    fn random_loss_without_bottleneck_is_compensated() {
        // 10% loss at any rate and no bottleneck below the configured maximum: the sender
        // must not throttle itself.
        let path = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            ..BOTTLENECK
        };
        let outcome = simulate(
            adaptive(2_000_000_000),
            &path,
            Duration::from_secs(20),
            Duration::from_secs(10),
            |_| 0.1,
        );
        assert!(outcome.mean_rate_bps > 0.9 * 2e9, "{outcome:?}");
    }

    #[test]
    fn bursty_random_loss_is_not_mistaken_for_overflow() {
        // 2% loss in whole-step outages (10 ms), the coarsest bursts the model allows: phase
        // losses vary from 0 to 25%, yet the bottleneck must stay nearly full.
        use rand::{Rng, SeedableRng, rngs::StdRng};
        let mut rng = StdRng::seed_from_u64(3);
        let outcome = simulate(
            adaptive(10_000_000_000),
            &BOTTLENECK,
            Duration::from_secs(30),
            Duration::from_secs(20),
            move |_| if rng.random_bool(0.02) { 1.0 } else { 0.0 },
        );
        assert!(outcome.delivered_bps > 0.85e9 * 0.98, "{outcome:?}");
    }

    #[test]
    fn deep_queue_is_not_overrun() {
        // Before the queue-delay limit: 0.6% overflow in steady state and 14% in the first
        // 2 s (startup), as measured with the emulator (`--link-rate 2G --queue-limit 11000`).
        let steady = simulate(
            adaptive(10_000_000_000),
            &DEEP_QUEUE,
            Duration::from_secs(20),
            Duration::from_secs(10),
            |_| 0.0,
        );
        assert!(steady.overflow / steady.sent < 0.003, "{steady:?}");
        assert!(steady.delivered_bps > 0.97 * 2e9, "{steady:?}");
        let early = simulate(
            adaptive(10_000_000_000),
            &DEEP_QUEUE,
            Duration::from_secs(2),
            Duration::from_secs(2),
            |_| 0.0,
        );
        assert!(early.overflow / early.sent < 0.03, "{early:?}");
    }

    /// Startup exits on a path without bottleneck (4 Gbit/s maximum) with 2% loss in 1 ms
    /// outages, over 20 outage patterns: (exit bandwidths, mean delivered in the first 2 s).
    fn startup_under_outages() -> (Vec<f64>, f64) {
        let path = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            ..BOTTLENECK
        };
        let mut exits = Vec::new();
        let mut delivered = 0.0;
        for seed in 1..=20 {
            let outcome = simulate(
                adaptive(4_000_000_000),
                &path,
                Duration::from_secs(2),
                Duration::from_secs(2),
                outages(seed, 0.02, 1.0),
            );
            exits.push(outcome.startup_exit_bps);
            delivered += outcome.delivered_bps / 20.0;
        }
        (exits, delivered)
    }

    /// Diagnostics: paths with 2% loss in 1 ms outages, averaged over 10 outage patterns (a
    /// single pattern shifts with any change of phase timing).
    /// `cargo test -p transport --lib print_outage_paths -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn print_outage_paths() {
        let unlimited = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            ..BOTTLENECK
        };
        let paths: [(&str, &Path, u64); 3] = [
            ("1G bottleneck", &BOTTLENECK, 10_000_000_000),
            ("2G deep queue", &DEEP_QUEUE, 10_000_000_000),
            ("no bottleneck (4G max)", &unlimited, 4_000_000_000),
        ];
        println!("{:<24} {:>32} {:>32}", "", "steady state", "first 2 s");
        for (name, path, max_bps) in paths {
            let (mut steady, mut early) = ((0.0, 0.0), (0.0, 0.0));
            for seed in 1..=10 {
                let s = simulate(
                    adaptive(max_bps),
                    path,
                    Duration::from_secs(20),
                    Duration::from_secs(10),
                    outages(seed, 0.02, 1.0),
                );
                let e = simulate(
                    adaptive(max_bps),
                    path,
                    Duration::from_secs(2),
                    Duration::from_secs(2),
                    outages(seed, 0.02, 1.0),
                );
                steady.0 += s.overflow / s.sent / 10.0;
                steady.1 += s.delivered_bps / 10.0;
                early.0 += e.overflow / e.sent / 10.0;
                early.1 += e.delivered_bps / 10.0;
            }
            println!(
                "{name:<24} overflow {:>5.2}%  delivered {:>5.3}G   overflow {:>5.2}%  delivered {:>5.3}G",
                steady.0 * 100.0,
                steady.1 / 1e9,
                early.0 * 100.0,
                early.1 / 1e9
            );
        }
    }

    /// Diagnostics: receivers that stall, with and without random loss. Random loss does not
    /// change the overflow (the drain phases' loss stays the random floor); long stalls
    /// overflow whatever the loss, since the bandwidth estimate follows the stall-free peaks.
    /// `cargo test -p transport --lib print_receiver_stalls -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn print_receiver_stalls() {
        let long = Path {
            capacity_bps: 4e9,
            stall_every: 20,
            stall_steps: 4,
            ..STALLING_RECEIVER
        };
        let paths: [(&str, &Path); 2] = [
            ("6G stalling 20 of 100 ms", &STALLING_RECEIVER),
            ("4G stalling 40 of 200 ms", &long),
        ];
        for (name, path) in paths {
            for loss in [0.0, 0.02] {
                let s = simulate(
                    adaptive(10_000_000_000),
                    path,
                    Duration::from_secs(20),
                    Duration::from_secs(10),
                    |_| loss,
                );
                println!(
                    "{name:<26} loss {loss:.2}: overflow {:>5.2}%  delivered {:.3}G  random {:.4}  rate {:.3}G",
                    s.overflow / s.sent * 100.0,
                    s.delivered_bps / 1e9,
                    s.random_loss,
                    s.mean_rate_bps / 1e9
                );
            }
        }
    }

    /// Diagnostics: startup exits under 1 ms outages.
    /// `cargo test -p transport --lib print_startup_under_outages -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn print_startup_under_outages() {
        let (exits, delivered) = startup_under_outages();
        let gbps: Vec<String> = exits
            .iter()
            .map(|bps| format!("{:.2}", bps / 1e9))
            .collect();
        println!("startup exits (Gbit/s): {}", gbps.join(" "));
        println!("first 2 s delivered: {:.3} Gbit/s", delivered / 1e9);
    }

    #[test]
    fn outages_do_not_end_startup_early() {
        // Judged by its total loss, a startup round with two 1 ms outages (26% of 50 ms rounds
        // at 2% loss) looked like overflow and ended startup at a fraction of the capacity
        // (seen on Windows at 1.6 of ~3.2 Gbit/s; recovery took seconds).
        let (exits, delivered) = startup_under_outages();
        let early = exits.iter().filter(|&&bps| bps < 0.5 * 4e9 * 0.98).count();
        assert!(early <= 1, "{early} of 20 ended early: {exits:?}");
        assert!(delivered > 0.75 * 4e9 * 0.98, "{delivered}");
    }

    #[test]
    fn probes_recover_capacity_quickly() {
        // The bottleneck triples after 5 s (another flow left, or the estimate was too low):
        // probing again after each probe that paid off reaches it within a second; at +25%
        // per 800 ms cycle it took ~4 s.
        let path = Path {
            capacity_bps: 1e9,
            raise_at: 500,
            raised_bps: 3e9,
            ..DEEP_QUEUE
        };
        let outcome = simulate(
            adaptive(10_000_000_000),
            &path,
            Duration::from_millis(6500),
            Duration::from_millis(500),
            |_| 0.0,
        );
        assert!(outcome.delivered_bps > 0.8 * 3e9, "{outcome:?}");
        assert!(outcome.overflow / outcome.sent < 0.01, "{outcome:?}");
    }

    #[test]
    fn probes_cut_by_gaps_are_repeated() {
        // As above, in transfers about as long as a gain cycle with 100 ms gaps: for some
        // transfer lengths every probe falls on a transfer's end, unmeasured, and the estimate
        // stayed at the old capacity (Linux: 2.9 Gbit/s for a whole session with a client that
        // takes 5). Repeated after the gap, the probe catches up.
        for idle_every in 76..=92 {
            let path = Path {
                capacity_bps: 1e9,
                raise_at: 300,
                raised_bps: 3e9,
                idle_every,
                idle_steps: 10,
                ..DEEP_QUEUE
            };
            let outcome = simulate(
                adaptive(10_000_000_000),
                &path,
                Duration::from_millis(7000),
                Duration::from_millis(1500),
                |_| 0.0,
            );
            // Without the repeat, 3 of these 17 transfer lengths ended at 0.51-0.69 of the
            // possible rate; with it, all at 0.97 or more.
            let busy = (idle_every - 10) as f64 / idle_every as f64;
            assert!(
                outcome.delivered_bps > 0.8 * 3e9 * busy,
                "idle_every {idle_every}: {outcome:?}"
            );
        }
    }

    #[test]
    fn resets_keep_what_was_delivered() {
        // A client taking 5 Gbit/s behind an 8 MiB buffer that stalls 50 ms every 500 ms (4.5
        // on average), in transfers with gaps: a stall builds the queue, so the reset that
        // follows measured the stalled window and set the estimate far below the client
        // (Linux: 2.0–2.7 Gbit/s with a client taking 3–5). For a fountain code the stalls'
        // overflow costs only discarded packets; pacing below the client costs throughput.
        let path = Path {
            capacity_bps: 5e9,
            queue_packets: 6000.0,
            stall_every: 50,
            stall_steps: 5,
            ..BOTTLENECK
        };
        // Steady state, without and with gaps: 0.976 and 0.980 of the client's average when
        // resets took the latest window, 0.998 and 1.004 with the best of the last three.
        // (The stalls overflow ~9.6% at any rate near the average: 50 ms at 4.5 Gbit/s is
        // three times the buffer.)
        for (idle_every, idle_steps) in [(0, 0), (60, 8)] {
            let path = Path {
                idle_every,
                idle_steps,
                ..path
            };
            let outcome = simulate(
                adaptive(10_000_000_000),
                &path,
                Duration::from_secs(20),
                Duration::from_secs(10),
                |_| 0.0,
            );
            let busy = if idle_every > 0 {
                (idle_every - idle_steps) as f64 / idle_every as f64
            } else {
                1.0
            };
            assert!(
                outcome.delivered_bps > 0.99 * 4.5e9 * busy,
                "gaps {idle_every}/{idle_steps}: {outcome:?}"
            );
        }
    }

    #[test]
    fn gaps_between_transfers_keep_the_rate() {
        // Transfers of ~1 s with 70 ms pauses on the deep-queue path: delivery windows that
        // span a pause are far below the capacity and must not reset the estimate (measured on
        // Windows: one transfer at 0.87 instead of 1.8 Gbit/s).
        let path = Path {
            idle_every: 100,
            idle_steps: 7,
            ..DEEP_QUEUE
        };
        let outcome = simulate(
            adaptive(10_000_000_000),
            &path,
            Duration::from_secs(20),
            Duration::from_secs(10),
            |_| 0.0,
        );
        // 93% of the time sending.
        assert!(outcome.delivered_bps > 0.9 * 0.93 * 2e9, "{outcome:?}");
        assert!(outcome.overflow / outcome.sent < 0.005, "{outcome:?}");
    }

    #[test]
    fn gaps_between_transfers_do_not_drive_probing() {
        // Behind a 1 Gbit/s link with a 1000-packet queue, transfers of ~2 s with 150 ms gaps
        // (a transfer's tail and the next request's round trip): a phase spanning a gap
        // measured a low delivery rate, every later probe "paid off" against it and probes
        // repeated into the full queue (on Windows 3.3 -> 6.8% loss). Here the repeated probes
        // show in a trace (`RATE_PATH=gaps1g`) but cost little (1.91 -> 1.86% overflow), so
        // this guards only the overall level; the Windows matrix shows the effect.
        let path = Path {
            idle_every: 200,
            idle_steps: 15,
            ..BOTTLENECK
        };
        let outcome = simulate(
            adaptive(10_000_000_000),
            &path,
            Duration::from_secs(20),
            Duration::from_secs(10),
            |_| 0.0,
        );
        assert!(outcome.overflow / outcome.sent < 0.02, "{outcome:?}");
        assert!(outcome.delivered_bps > 0.9 * 0.925 * 1e9, "{outcome:?}");
    }

    #[test]
    fn stalling_receiver_is_not_overrun() {
        // Delivery samples after each stall show the peak rate (6 Gbit/s); the bandwidth
        // maximum followed them, and 14% overflowed in the first 2 s.
        let steady = simulate(
            adaptive(10_000_000_000),
            &STALLING_RECEIVER,
            Duration::from_secs(20),
            Duration::from_secs(10),
            |_| 0.0,
        );
        assert!(steady.overflow / steady.sent < 0.02, "{steady:?}");
        assert!(steady.delivered_bps > 0.93 * 4.8e9, "{steady:?}");
        let early = simulate(
            adaptive(10_000_000_000),
            &STALLING_RECEIVER,
            Duration::from_secs(2),
            Duration::from_secs(2),
            |_| 0.0,
        );
        assert!(early.overflow / early.sent < 0.04, "{early:?}");
    }

    #[test]
    fn sender_limited_path_is_not_drained() {
        // The sender's CPU (3 Gbit/s) is the limit, the path has room and 2% random loss: the
        // estimate equals what the sender manages, and drain phases at 0.75x of it would slow
        // the sender for nothing (as measured on Windows: 8–14% less goodput).
        let path = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            sender_bps: 3e9,
            ..BOTTLENECK
        };
        let outcome = simulate(
            adaptive(10_000_000_000),
            &path,
            Duration::from_secs(20),
            Duration::from_secs(10),
            |_| 0.02,
        );
        assert!(outcome.delivered_bps > 0.99 * 3e9 * 0.98, "{outcome:?}");
    }

    #[test]
    fn startup_recognizes_a_sender_limit() {
        // Startup that stops growing because the sender cannot send faster ends sender-limited
        // (the first probe can be a transfer away: on Windows, probes kept falling into the
        // gaps between 0.8 s transfers). Behind a bottleneck, or at the configured maximum,
        // the sender keeps up with its pacing rate and it must not.
        let sender_limited = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            sender_bps: 3e9,
            ..BOTTLENECK
        };
        let unlimited = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            ..BOTTLENECK
        };
        let cases: [(&Path, u64, bool); 4] = [
            (&sender_limited, 10_000_000_000, true),
            (&BOTTLENECK, 10_000_000_000, false),
            (&DEEP_QUEUE, 10_000_000_000, false),
            (&unlimited, 2_000_000_000, false),
        ];
        for (path, max_bps, expected) in cases {
            let outcome = simulate(
                adaptive(max_bps),
                path,
                Duration::from_secs(3),
                Duration::from_secs(1),
                |_| 0.02,
            );
            assert_eq!(
                outcome.sender_limited_after_startup,
                Some(expected),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn delay_drift_is_not_mistaken_for_a_queue() {
        // Correlated jitter (±5 ms drifting delay, ±5 ms timestamp noise) and 2% random loss
        // without a bottleneck: the sender must stay at its maximum. (An early version took
        // the drift for a queue in startup and ended at 0.44 of 2 Gbit/s.)
        let path = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            timestamp_jitter: Duration::from_millis(5),
            delay_drift: Duration::from_millis(5),
            ..BOTTLENECK
        };
        let outcome = simulate(
            adaptive(2_000_000_000),
            &path,
            Duration::from_secs(20),
            Duration::from_secs(10),
            |_| 0.02,
        );
        assert!(outcome.mean_rate_bps > 0.97 * 2e9, "{outcome:?}");
    }

    /// Diagnostics: prints the outcome of every simulated path.
    /// `cargo test -p transport --lib print_simulated_paths -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn print_simulated_paths() {
        use rand::{Rng, SeedableRng, rngs::StdRng};
        let unlimited = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            ..BOTTLENECK
        };
        let bursty = Path {
            burst_every: 10,
            burst_factor: 3.0,
            ..BOTTLENECK
        };
        let drifting = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            delay_drift: Duration::from_millis(5),
            ..BOTTLENECK
        };
        let noisy = Path {
            timestamp_jitter: Duration::from_millis(5),
            ..drifting
        };
        let drifting_bottleneck = Path {
            delay_drift: Duration::from_millis(5),
            ..BOTTLENECK
        };
        let sender_limited = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            sender_bps: 3e9,
            ..BOTTLENECK
        };
        let sender_above_deep_queue = Path {
            capacity_bps: 2.8e9,
            sender_bps: 3e9,
            ..DEEP_QUEUE
        };
        let sender_above_bottleneck = Path {
            capacity_bps: 2.8e9,
            sender_bps: 3e9,
            ..BOTTLENECK
        };
        let mut rng = StdRng::seed_from_u64(3);
        type Case<'a> = (&'a str, &'a Path, u64, Box<dyn FnMut(u64) -> f64>);
        let cases: Vec<Case> = vec![
            (
                "1G bottleneck",
                &BOTTLENECK,
                10_000_000_000,
                Box::new(|_| 0.0),
            ),
            (
                "1G bottleneck, 10% random",
                &BOTTLENECK,
                10_000_000_000,
                Box::new(|_| 0.1),
            ),
            (
                "1G bottleneck, 2% in outages",
                &BOTTLENECK,
                10_000_000_000,
                Box::new(move |_| if rng.random_bool(0.02) { 1.0 } else { 0.0 }),
            ),
            (
                "no bottleneck (2G max), 10% random",
                &unlimited,
                2_000_000_000,
                Box::new(|_| 0.1),
            ),
            (
                "bursty delivery (avg 1.2G)",
                &bursty,
                10_000_000_000,
                Box::new(|_| 0.0),
            ),
            (
                "2G bottleneck, 11000-packet queue",
                &DEEP_QUEUE,
                10_000_000_000,
                Box::new(|_| 0.0),
            ),
            (
                "same, 2% random",
                &DEEP_QUEUE,
                10_000_000_000,
                Box::new(|_| 0.02),
            ),
            (
                "stalling receiver (avg 4.8G)",
                &STALLING_RECEIVER,
                10_000_000_000,
                Box::new(|_| 0.0),
            ),
            (
                "no bottleneck (2G max), drift ±5ms, 2%",
                &drifting,
                2_000_000_000,
                Box::new(|_| 0.02),
            ),
            (
                "same, timestamps ±5ms",
                &noisy,
                2_000_000_000,
                Box::new(|_| 0.02),
            ),
            (
                "1G bottleneck, drift ±5ms, 2%",
                &drifting_bottleneck,
                10_000_000_000,
                Box::new(|_| 0.02),
            ),
            (
                "sender limited to 3G, no bottleneck, 2%",
                &sender_limited,
                10_000_000_000,
                Box::new(|_| 0.02),
            ),
            (
                "sender limited to 3G, 2.8G deep queue",
                &sender_above_deep_queue,
                10_000_000_000,
                Box::new(|_| 0.0),
            ),
            (
                "sender limited to 3G, 2.8G 1000-pkt queue",
                &sender_above_bottleneck,
                10_000_000_000,
                Box::new(|_| 0.0),
            ),
            (
                "no bottleneck (4G max), 2% in 1ms outages",
                &unlimited,
                4_000_000_000,
                Box::new(outages(1, 0.02, 1.0)),
            ),
            (
                "1G bottleneck, 2% in 1ms outages",
                &BOTTLENECK,
                10_000_000_000,
                Box::new(outages(1, 0.02, 1.0)),
            ),
            (
                "2G deep queue, 2% in 1ms outages",
                &DEEP_QUEUE,
                10_000_000_000,
                Box::new(outages(1, 0.02, 1.0)),
            ),
        ];
        // Steady state (last 20 s of 30 s), and the first 2 s (startup included: transfers of a
        // few hundred MiB last about that long).
        println!("{:<40} {:>32} {:>32}", "", "steady state", "first 2 s");
        for (name, path, max_bps, mut loss) in cases {
            let steady = simulate(
                adaptive(max_bps),
                path,
                Duration::from_secs(30),
                Duration::from_secs(20),
                &mut loss,
            );
            let early = simulate(
                adaptive(max_bps),
                path,
                Duration::from_secs(2),
                Duration::from_secs(2),
                &mut loss,
            );
            println!(
                "{name:<40} overflow {:>5.2}%  delivered {:>5.3}G   overflow {:>5.2}%  delivered {:>5.3}G",
                steady.overflow / steady.sent * 100.0,
                steady.delivered_bps / 1e9,
                early.overflow / early.sent * 100.0,
                early.delivered_bps / 1e9,
            );
        }
    }

    /// Diagnostics: the controller on one simulated path (`RATE_PATH`: deep, stall, 1g) for 12 s,
    /// printed every 20 ms within `RATE_TRACE=<from ms>-<to ms>`.
    /// `RATE_PATH=deep RATE_TRACE=0-1500 cargo test -p transport --lib trace_path -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn trace_path() {
        let gaps = Path {
            idle_every: 100,
            idle_steps: 7,
            ..DEEP_QUEUE
        };
        let unlimited = Path {
            capacity_bps: 1e12,
            queue_packets: 1e9,
            ..BOTTLENECK
        };
        let gaps_1g = Path {
            idle_every: 200,
            idle_steps: 15,
            ..BOTTLENECK
        };
        let path = match std::env::var("RATE_PATH").as_deref() {
            Ok("stall") => &STALLING_RECEIVER,
            Ok("1g") => &BOTTLENECK,
            Ok("gaps") => &gaps,
            Ok("gaps1g") => &gaps_1g,
            Ok("outages") => &unlimited,
            _ => &DEEP_QUEUE,
        };
        // RATE_SEED=<n>: 2% loss in 1 ms outages of that pattern (4 Gbit/s maximum).
        match std::env::var("RATE_SEED")
            .ok()
            .and_then(|seed| seed.parse().ok())
        {
            Some(seed) => simulate(
                adaptive(4_000_000_000),
                path,
                Duration::from_secs(12),
                Duration::from_secs(12),
                outages(seed, 0.02, 1.0),
            ),
            None => simulate(
                adaptive(10_000_000_000),
                path,
                Duration::from_secs(12),
                Duration::from_secs(12),
                |_| 0.0,
            ),
        };
    }

    /// Element count, allocated capacity and worst-case allocated bytes of every queue.
    fn queue_sizes(controller: &RateController) -> Vec<(&'static str, usize, usize, usize)> {
        fn entry<T>(
            name: &'static str,
            queue: &VecDeque<T>,
        ) -> (&'static str, usize, usize, usize) {
            let bytes = queue.capacity() * std::mem::size_of::<T>();
            (name, queue.len(), queue.capacity(), bytes)
        }
        vec![
            entry("send_times", &controller.send_times),
            entry("base_delays", &controller.base_delays),
            entry("recent_delays", &controller.recent_delays),
            entry("delivery_history", &controller.delivery_history),
            entry("delivery_windows", &controller.delivery_windows),
            entry("bandwidth_samples", &controller.bandwidth_samples),
            entry("loss_samples", &controller.loss_samples),
            entry("pending_phases", &controller.pending_phases),
            entry("settled_history", &controller.settled_history),
            entry("queued_pns", &controller.queued_pns),
            entry("drain_losses", &controller.drain_losses),
            entry("cruise_losses", &controller.cruise_losses),
        ]
    }

    #[test]
    fn bounded_queues_do_not_grow_their_allocation() {
        let mut queue = VecDeque::new();
        for i in 0..100_000u64 {
            push_bounded(&mut queue, i, 1024);
        }
        assert_eq!(queue.len(), 1024);
        assert!(queue.capacity() <= 1024, "capacity {}", queue.capacity());
        assert_eq!(queue.front(), Some(&(100_000 - 1024)));
    }

    #[test]
    fn state_stays_bounded() {
        // Reports every millisecond for 100 s: first without a queue but with settled counters
        // that never advance (probe phases never complete), then with a delay that keeps
        // growing (every sample a new queue maximum) and settled counters that crawl; then 20 s
        // of sending without any report. Every queue must stay within its bound, and all of
        // them together well below a megabyte.
        let start = Instant::now();
        let mut controller = RateController::new(adaptive(10_000_000_000), start);
        let rtt = Duration::from_millis(10);
        let mut pn = 0u64;
        for i in 1..=100_000u64 {
            let now = start + Duration::from_millis(i);
            pn += 10;
            controller.on_send(now, pn);
            let growing = i > 40_000;
            let stats = SessionStats {
                highest_pn: pn - 5,
                packets: pn - 5,
                bytes: (pn - 5) * 1400,
                timestamp_us: if growing { i * 2000 } else { i * 1000 },
                reorder_distance: 0,
                settled_pn: if growing { i } else { 1 },
                settled_packets: if growing { i } else { 1 },
            };
            controller.on_stats(now, &stats, false, rtt, pn + 1);
            if i == 40_000 {
                assert_eq!(controller.pending_phases.len(), MAX_PENDING_PHASES);
            }
        }
        for i in 100_001..=120_000u64 {
            pn += 10;
            controller.on_send(start + Duration::from_millis(i), pn);
        }
        let sizes = queue_sizes(&controller);
        let bound = |name: &str| match name {
            "send_times" => MAX_SEND_TIMES,
            "pending_phases" => MAX_PENDING_PHASES,
            "settled_history" => MAX_SETTLED_HISTORY,
            "queued_pns" => MAX_QUEUED_PNS,
            "cruise_losses" => 8,
            _ => MAX_REPORT_SAMPLES,
        };
        for &(name, len, capacity, _) in &sizes {
            assert!(
                len <= bound(name) && capacity <= bound(name),
                "{name}: {sizes:?}"
            );
        }
        assert_eq!(controller.send_times.len(), MAX_SEND_TIMES, "{sizes:?}");
        let total: usize = sizes.iter().map(|&(_, _, _, bytes)| bytes).sum();
        // (Shown with --nocapture.)
        for (name, len, capacity, bytes) in &sizes {
            println!("{name:<18} {len:>5} items, capacity {capacity:>5}, {bytes:>7} bytes");
        }
        println!("total {total} bytes");
        assert!(total < 1 << 20, "{total} bytes: {sizes:?}");
    }

    #[test]
    fn pacer_limits_bursts() {
        let start = Instant::now();
        let mut pacer = Pacer::new(start);
        pacer.refill(start + Duration::from_secs(10), 8_000_000.0);
        let mut sent = 0;
        while pacer.try_consume(1000) {
            sent += 1000;
        }
        assert!(sent <= 64 * 1024 + 1000);
        assert!(pacer.time_until(1000, 8_000_000.0) <= Duration::from_millis(1));
    }

    #[test]
    fn cap_limits_rate() {
        let mut controller = RateController::new(RateConfig::fixed(1_000_000_000), Instant::now());
        controller.set_cap(Some(10_000_000));
        assert_eq!(controller.rate_bps(), 10_000_000.0);
        controller.set_cap(None);
        assert_eq!(controller.rate_bps(), 1_000_000_000.0);
    }
}
