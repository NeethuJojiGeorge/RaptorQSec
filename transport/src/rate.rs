//! Sending-rate control and pacing for the data channel.
//!
//! Fountain codes make retransmission-based congestion control unnecessary, but the sender still
//! needs to find a rate the path can carry. Two modes exist:
//!
//! * **Fixed**: pace at `max_bps`.
//! * **Adaptive**: a delivery-rate based controller in the spirit of BBR. The receiver reports
//!   cumulative byte/packet counters; the sender derives the delivery rate and the loss rate.
//!   Startup doubles the rate until the delivery rate stops growing (or loss jumps), then the
//!   controller cycles pacing gains `[1.25, 0.75, 1, 1, 1, 1, 1, 1]` around the
//!   windowed-maximum delivery rate.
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
        }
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
        self.record_settled(now, stats);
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

        let delivered_bps =
            stats.bytes.saturating_sub(anchor.bytes) as f64 * 8.0 * 1e6 / elapsed_us as f64;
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
            self.bandwidth_samples.push_back((now, delivered_bps));
        }
        let bandwidth = self.max_bandwidth();
        if bandwidth <= 0.0 {
            return;
        }
        let random_loss = self.random_loss();
        self.uncapped_bps = bandwidth / (1.0 - random_loss);
        let target = self.uncapped_bps.min(self.ceiling_bps);

        match self.mode {
            Mode::Startup => {
                if !app_limited {
                    self.rate_bps = self.rate_bps.max(2.0 * target);
                }
                // A rate increase shows up in delivery samples one round trip later, so growth
                // is judged once per round trip (as in BBR), not once per sample.
                if now.duration_since(self.round_start) >= rtt.max(MIN_SAMPLE_INTERVAL) {
                    self.round_start = now;
                    let overshoot = self.startup_overshoot();
                    if bandwidth > self.full_bandwidth * 1.25 {
                        self.full_bandwidth = bandwidth;
                        self.full_bandwidth_rounds = 0;
                    } else if !app_limited {
                        self.full_bandwidth_rounds += 1;
                    }
                    if self.full_bandwidth_rounds >= 3 || overshoot {
                        // Drain the queue startup built before cruising.
                        self.mode = Mode::ProbeBandwidth;
                        self.cycle_index = 1;
                        self.cycle_start = now;
                        self.phase_start_pn = Some(next_pn);
                        self.rate_bps = PROBE_GAINS[1] * target;
                        tracing::debug!(
                            loss_overshoot = overshoot,
                            bandwidth_mbps = (bandwidth / 1e6) as u64,
                            "startup ended"
                        );
                    }
                }
            }
            Mode::ProbeBandwidth => {
                let phase = rtt.max(MIN_SAMPLE_INTERVAL * 2);
                if now.duration_since(self.cycle_start) >= phase {
                    if let Some(start_pn) = self.phase_start_pn
                        && next_pn > start_pn
                    {
                        self.pending_phases.push_back(PhaseRange {
                            start_pn,
                            end_pn: next_pn,
                            gain: PROBE_GAINS[self.cycle_index],
                        });
                    }
                    self.phase_start_pn = Some(next_pn);
                    self.cycle_index = (self.cycle_index + 1) % PROBE_GAINS.len();
                    self.cycle_start = now;
                }
                self.rate_bps = PROBE_GAINS[self.cycle_index] * target;
            }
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
                random_loss = format_args!("{random_loss:.4}"),
                drain_phases = self.drain_losses.len(),
                loss_estimate = format_args!("{:.4}", self.loss_estimate),
                app_limited,
                "rate controller"
            );
        }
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
    fn startup_overshoot(&mut self) -> bool {
        let (sent, received) = (self.round_sent, self.round_received);
        self.round_sent = 0;
        self.round_received = 0;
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
        // Standard error of the difference of the two round losses.
        let pooled = loss.max(lowest);
        let error =
            (pooled * (1.0 - pooled) * (1.0 / sent as f64 + 1.0 / lowest_packets as f64)).sqrt();
        loss > lowest + STARTUP_EXCESS_LOSS + 3.0 * error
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
        self.settled_history.push_back(*stats);
        while let Some(&range) = self.pending_phases.front() {
            if stats.settled_pn + 1 < range.end_pn {
                break;
            }
            self.pending_phases.pop_front();
            if let Some(measured) = self.measure_phase(range) {
                self.on_phase_measured(now, range.gain, measured);
            }
        }
        // Keep one snapshot before the oldest range still needed.
        let keep_from = self
            .pending_phases
            .front()
            .map(|range| range.start_pn)
            .or(self.phase_start_pn)
            .unwrap_or(stats.settled_pn);
        while self.settled_history.len() > MAX_SETTLED_HISTORY
            || self
                .settled_history
                .get(1)
                .is_some_and(|next| next.settled_pn <= keep_from)
        {
            self.settled_history.pop_front();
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

    fn on_phase_measured(&mut self, now: Instant, gain: f64, measured: PhaseLoss) {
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
    /// bottleneck of `capacity_bps` (times `burst_factor` in every `burst_every`-th 10 ms step)
    /// with a queue of `queue_packets` (overflow is dropped), then lose `loss(step)` at random;
    /// statistics reach the controller one `rtt` later, their timestamps off by up to
    /// ±`timestamp_jitter` (as real samples are: packets arrive in batches and statistics are
    /// taken at slightly irregular times, so 10 ms delivery samples vary by ±20%).
    struct Path {
        capacity_bps: f64,
        queue_packets: f64,
        rtt: Duration,
        burst_every: u64,
        burst_factor: f64,
        timestamp_jitter: Duration,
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
        let mut timing = StdRng::seed_from_u64(11);
        let start = Instant::now();
        let mut controller = RateController::new(config, start);
        let step = Duration::from_millis(10);
        let steps = (duration.as_millis() / step.as_millis()) as u64;
        let measured_from = steps - (measure.as_millis() / step.as_millis()) as u64;
        let lag = (path.rtt.as_millis() / step.as_millis()).max(1) as usize;
        let dt = step.as_secs_f64();
        let (mut sent_total, mut received_total, mut queue) = (0.0f64, 0.0f64, 0.0f64);
        // Cumulative (sent, received) by send time; reported `lag` steps later.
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
        };
        let mut delivered_total = 0.0f64;
        for i in 0..steps {
            let rate = controller.rate_bps();
            let sent = rate * dt / 8.0 / PACKET;
            // Tail drop: this step's packets enter the queue as far as it has room (it drains
            // `service` during the step); the rest overflow.
            let capacity = if path.burst_every > 0 && i % path.burst_every == 0 {
                path.capacity_bps * path.burst_factor
            } else {
                path.capacity_bps
            };
            let service = capacity * dt / 8.0 / PACKET;
            let accepted = sent.min((path.queue_packets - queue + service).max(0.0));
            let overflow = sent - accepted;
            let served = (queue + accepted).min(service);
            queue = queue + accepted - served;
            let step_loss = loss(i);
            // Settled counters count by packet number: this step's packets arrive as far as
            // the queue took them and random loss spared them. Delivered bytes count the
            // queue's output.
            sent_total += sent;
            received_total += accepted * (1.0 - step_loss);
            delivered_total += served * (1.0 - step_loss);
            if i >= measured_from {
                outcome.sent += sent;
                outcome.overflow += overflow;
                outcome.delivered_bps += served * (1.0 - step_loss) * 8.0 * PACKET;
                outcome.mean_rate_bps += rate;
            }
            history.push_back((sent_total, received_total, delivered_total));
            if history.len() > lag {
                let (reported_sent, reported_received, reported_delivered) =
                    history.pop_front().unwrap();
                let jitter = path.timestamp_jitter.as_micros() as i64;
                let offset = if jitter > 0 {
                    timing.random_range(-jitter..=jitter)
                } else {
                    0
                };
                let stats = SessionStats {
                    highest_pn: reported_sent as u64,
                    packets: reported_received as u64,
                    bytes: (reported_delivered * PACKET) as u64,
                    timestamp_us: ((i + 1) * step.as_micros() as u64).saturating_add_signed(offset),
                    reorder_distance: 0,
                    settled_pn: reported_sent as u64,
                    settled_packets: reported_received as u64,
                };
                let now = start + step * (i as u32 + 1);
                controller.on_stats(now, &stats, false, path.rtt, sent_total as u64);
            }
        }
        let measured = measure.as_secs_f64();
        outcome.delivered_bps /= measured;
        outcome.mean_rate_bps /= (steps - measured_from) as f64;
        outcome.ceiling_bps = controller.ceiling_bps;
        outcome.uncapped_bps = controller.uncapped_bps;
        outcome.random_loss = controller.random_loss();
        outcome.drain_phases = controller.drain_losses.len();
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
        timestamp_jitter: Duration::from_millis(2),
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
        ];
        for (name, path, max_bps, loss) in cases {
            let outcome = simulate(
                adaptive(max_bps),
                path,
                Duration::from_secs(30),
                Duration::from_secs(20),
                loss,
            );
            println!(
                "{name:<36} overflow {:>5.2}%  delivered {:>6.3} Gbit/s  mean rate {:>6.3} Gbit/s  \
                 ceiling {:>7.3}  random loss {:.4}",
                outcome.overflow / outcome.sent * 100.0,
                outcome.delivered_bps / 1e9,
                outcome.mean_rate_bps / 1e9,
                outcome.ceiling_bps / 1e9,
                outcome.random_loss
            );
        }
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
