//! Sending-rate control and pacing for the data channel.
//!
//! Fountain codes make retransmission-based congestion control unnecessary, but the sender still
//! needs to find a rate the path can carry. Two modes exist:
//!
//! * **Fixed**: pace at `max_bps`.
//! * **Adaptive**: a delivery-rate based controller in the spirit of BBR. The receiver reports
//!   cumulative byte/packet counters; the sender derives the delivery rate and the loss rate.
//!   Startup doubles the rate until the delivery rate stops growing, then the controller cycles
//!   pacing gains `[1.25, 0.75, 1, 1, 1, 1, 1, 1]` around the windowed-maximum delivery rate.
//!   The minimum recent loss rate is treated as non-congestive (random) loss and compensated,
//!   so random loss does not throttle the transfer while congestive loss caps the delivery rate.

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
}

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
    pub fn on_stats(
        &mut self,
        now: Instant,
        stats: &SessionStats,
        app_limited: bool,
        rtt: Duration,
    ) {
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
        let random_loss = self
            .loss_samples
            .iter()
            .map(|&(_, loss)| loss)
            .fold(f64::INFINITY, f64::min)
            .min(MAX_COMPENSATED_LOSS);
        let random_loss = if random_loss.is_finite() {
            random_loss
        } else {
            0.0
        };
        let compensated = bandwidth / (1.0 - random_loss);

        match self.mode {
            Mode::Startup => {
                if !app_limited {
                    self.rate_bps = self.rate_bps.max(2.0 * compensated);
                }
                // A rate increase shows up in delivery samples one round trip later, so growth
                // is judged once per round trip (as in BBR), not once per sample.
                if now.duration_since(self.round_start) >= rtt.max(MIN_SAMPLE_INTERVAL) {
                    self.round_start = now;
                    if bandwidth > self.full_bandwidth * 1.25 {
                        self.full_bandwidth = bandwidth;
                        self.full_bandwidth_rounds = 0;
                    } else if !app_limited {
                        self.full_bandwidth_rounds += 1;
                    }
                    if self.full_bandwidth_rounds >= 3 {
                        self.mode = Mode::ProbeBandwidth;
                        self.cycle_index = 2;
                        self.cycle_start = now;
                        self.rate_bps = compensated;
                    }
                }
            }
            Mode::ProbeBandwidth => {
                let phase = rtt.max(MIN_SAMPLE_INTERVAL * 2);
                if now.duration_since(self.cycle_start) >= phase {
                    self.cycle_index = (self.cycle_index + 1) % PROBE_GAINS.len();
                    self.cycle_start = now;
                }
                self.rate_bps = PROBE_GAINS[self.cycle_index] * compensated;
            }
        }
        self.rate_bps = self
            .rate_bps
            .clamp(self.config.min_bps as f64, self.config.max_bps as f64);
    }

    fn max_bandwidth(&self) -> f64 {
        self.bandwidth_samples
            .iter()
            .map(|&(_, bandwidth)| bandwidth)
            .fold(0.0, f64::max)
    }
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
        controller.on_stats(start, &stats(0, 0, 0, 0), false, Duration::from_millis(10));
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
        controller.on_stats(now, &stats(0, 0, 0, 0), false, rtt);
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
            controller.on_stats(now, &stats(pn, packets, bytes, now_us), false, rtt);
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
        controller.on_stats(start, &stats(0, 0, 0, 0), false, Duration::from_millis(10));
        for i in 1..=50u64 {
            controller.on_stats(
                start + Duration::from_millis(20 * i),
                &stats(i * 1000, i * 900, i * 900 * 1400, i * 20_000),
                false,
                Duration::from_millis(10),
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
        controller.on_stats(now, &stats(0, 0, 0, 0), false, interval);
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
            controller.on_stats(now, &stats(pn, packets, bytes, now_us), false, interval);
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
        controller.on_stats(now, &stats(0, 0, 0, 0), false, interval);
        let mut step = |controller: &mut RateController, elapsed: Duration, send_bps: f64, idle| {
            let sent = (send_bps * elapsed.as_secs_f64() / 8.0 / 1400.0) as u64;
            pn += sent;
            packets += sent;
            now += elapsed;
            now_us += elapsed.as_micros() as u64;
            let sample = stats(pn, packets, packets * 1400, now_us);
            controller.on_stats(now, &sample, idle, interval);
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
