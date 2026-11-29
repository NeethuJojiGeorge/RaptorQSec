//! Application-level network emulation, modelled on Linux `tc netem`.
//!
//! A [`Link`] models one direction of a network path. For every datagram entering it, it
//! decides whether the datagram is lost and when it is delivered:
//!
//! 1. loss on entry with average probability `loss`: independent per datagram (as netem's
//!    `loss random`), or in bursts following a Gilbert model ([`BurstLength`]);
//! 2. an optional bottleneck: datagrams are serialized at `rate_bps` behind a FIFO queue that
//!    holds at most `queue_limit` datagrams waiting for transmission (tail drop);
//! 3. propagation delay `delay` plus a jitter sample: uniform in `delay ± jitter` (netem's
//!    default) or normal with standard deviation `jitter`, clamped at zero. The jitter is
//!    independent per datagram, or varies smoothly over time with correlation time
//!    `jitter_correlation`;
//! 4. corruption of an admitted datagram with probability `corrupt`: one bit flipped at a
//!    uniformly random position (netem's `corrupt`), applied where the delay line can reach
//!    the bytes ([`DelayLine::push_bytes`]); the datagram is delivered all the same.
//!
//! As in netem, jitter reorders datagrams unless `reorder` is `false`, in which case no
//! datagram is delivered before one that entered the link earlier.
//!
//! # Burst loss
//!
//! The Gilbert model has a *good* state (nothing lost) and a *bad* state (everything lost),
//! i.e. netem's `loss gemodel` with `1-h = 100%` and `1-k = 0%`. Its parameters are derived
//! from the average loss rate `L` and the mean burst length:
//!
//! * [`BurstLength::Packets`] `b`: per datagram, the link leaves the bad state with
//!   probability `r = 1/b` and enters it with probability `p = L·r / (1 − L)`, so the
//!   stationary loss rate is `p / (p + r) = L` and bursts last `b` datagrams on average.
//! * [`BurstLength::Time`] `T`: the state alternates in continuous time, with exponentially
//!   distributed bad periods of mean `T` and good periods of mean `T·(1 − L)/L`. Every datagram
//!   entering during a bad period is lost. This models outages whose duration does not depend
//!   on the packet rate, which matters at Gbit/s rates where a millisecond is hundreds of
//!   datagrams.
//!
//! netem's per-packet `CORRELATION` percentages are not provided: they are not a true
//! statistical correlation (per the netem manual) and their time scale shrinks with the packet
//! rate.
//!
//! # Correlated jitter
//!
//! With `jitter_correlation` τ, the jitter follows a smooth random process in time instead of
//! being drawn independently per datagram:
//!
//! * knots `x_k` at times `k·τ` form an Ornstein–Uhlenbeck process sampled every τ
//!   (`x_{k+1} = ρ·x_k + sqrt(1 − ρ²)·z`, `ρ = e^−1`, `z ~ N(0, 1)`);
//! * between knots the value is the variance-preserving interpolation
//!   `((1−w)·x_k + w·x_{k+1}) / sqrt((1−w)² + w² + 2w(1−w)ρ)`, `w ∈ [0, 1)`.
//!
//! The value is exactly standard normal at every instant, so the configured jitter distribution
//! is preserved (normal uses `jitter·x`, uniform maps `x` through the normal CDF). Correlation
//! is ≈ 0.5 after τ and fades over a few τ. The delay is continuous with slope of the order of
//! `jitter/τ`, like queueing delay that drifts: datagrams are not reordered unless the delay
//! falls faster than time passes, i.e. unless jitter is comparable to τ. (A plain
//! Ornstein–Uhlenbeck process sampled per datagram is too rough for this: its delay can drop by
//! milliseconds within milliseconds, reordering almost as deeply as independent jitter.)
//!
//! A [`DelayLine`] holds admitted datagrams on a tokio task until their delivery time. The
//! client puts delay lines on every path it uses: its QUIC socket ([`ImpairedSocket`]), its
//! data-channel receive path and its outgoing Bind packets. Each direction shares one [`Link`],
//! so control and data traffic share loss, bottleneck and queue like on a real path.
//!
//! Timing precision is about one millisecond (the tokio timer granularity). On Windows the
//! system timer resolution is raised to 1 ms while emulation is active ([`TimerResolution`]);
//! otherwise timers would fire up to 15.6 ms late.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use quinn::{AsyncUdpSocket, UdpPoller};
use quinn_udp::{EcnCodepoint, RecvMeta, Transmit};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::util::{ThreadUsage, format_bytes, format_duration, format_rate, parse_duration};

/// Default bottleneck queue limit in datagrams (netem's default `limit`).
pub const DEFAULT_QUEUE_LIMIT: usize = 1000;
/// Timers are armed this much before the delivery time to compensate for tokio rounding
/// timer deadlines up to the next millisecond.
const TIMER_SLACK: Duration = Duration::from_millis(1);
/// Deliveries later than this are logged at debug level (diagnostics).
const LATE_DELIVERY_LOG: Duration = Duration::from_millis(20);

/// Distribution of the jitter added to the delay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JitterDistribution {
    /// Uniform in `delay ± jitter`.
    #[default]
    Uniform,
    /// Normal with mean `delay` and standard deviation `jitter`.
    Normal,
}

impl fmt::Display for JitterDistribution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            JitterDistribution::Uniform => "uniform",
            JitterDistribution::Normal => "normal",
        })
    }
}

impl FromStr for JitterDistribution {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "uniform" => Ok(JitterDistribution::Uniform),
            "normal" | "gaussian" => Ok(JitterDistribution::Normal),
            other => bail!("unknown jitter distribution {other:?} (expected uniform or normal)"),
        }
    }
}

/// Mean length of loss bursts (see the module documentation).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BurstLength {
    /// Mean number of consecutive lost datagrams (at least 1).
    Packets(f64),
    /// Mean duration of an outage.
    Time(Duration),
}

impl fmt::Display for BurstLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BurstLength::Packets(packets) => write!(f, "{packets} packets"),
            BurstLength::Time(duration) => f.write_str(&format_duration(*duration)),
        }
    }
}

impl FromStr for BurstLength {
    type Err = anyhow::Error;

    /// Parses `<n>pkt` (also `p`, `pkts`, `packets`) or a duration with an explicit unit
    /// (`5ms`, `0.5s`, `200us`).
    fn from_str(s: &str) -> Result<Self> {
        let text = s.trim();
        for suffix in ["packets", "pkts", "pkt", "p"] {
            if let Some(number) = text.strip_suffix(suffix) {
                let packets: f64 = number
                    .trim()
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid packet count in {text:?}"))?;
                return Ok(BurstLength::Packets(packets));
            }
        }
        if text.ends_with(|c: char| c.is_ascii_digit() || c == '.') {
            bail!("burst length {text:?} needs a unit: packets (e.g. 50pkt) or time (e.g. 5ms)");
        }
        Ok(BurstLength::Time(parse_duration(text)?))
    }
}

/// Impairments of one direction of the emulated path.
#[derive(Clone, Debug, PartialEq)]
pub struct LinkProfile {
    /// Mean one-way delay.
    pub delay: Duration,
    /// Delay variation (see [`JitterDistribution`]).
    pub jitter: Duration,
    pub distribution: JitterDistribution,
    /// Correlation time of the jitter; `None` for independent jitter per datagram.
    pub jitter_correlation: Option<Duration>,
    /// Allow jitter to reorder datagrams (netem behaviour).
    pub reorder: bool,
    /// Average loss probability in `[0, 1)`.
    pub loss: f64,
    /// Lose datagrams in bursts of this mean length instead of independently.
    pub loss_burst: Option<BurstLength>,
    /// Probability in `[0, 1]` that a delivered datagram has one bit flipped at a random
    /// position (netem's `corrupt`).
    pub corrupt: f64,
    /// Bottleneck rate in bits per second; `None` for unlimited.
    pub rate_bps: Option<u64>,
    /// Datagrams that may wait for the bottleneck before tail drop.
    pub queue_limit: usize,
}

impl Default for LinkProfile {
    fn default() -> Self {
        LinkProfile {
            delay: Duration::ZERO,
            jitter: Duration::ZERO,
            distribution: JitterDistribution::Uniform,
            jitter_correlation: None,
            reorder: true,
            loss: 0.0,
            loss_burst: None,
            corrupt: 0.0,
            rate_bps: None,
            queue_limit: DEFAULT_QUEUE_LIMIT,
        }
    }
}

impl LinkProfile {
    /// A link that only drops datagrams with probability `loss`.
    pub fn lossy(loss: f64) -> LinkProfile {
        LinkProfile {
            loss,
            ..LinkProfile::default()
        }
    }

    /// `true` if the link neither delays, drops nor corrupts anything.
    pub fn is_transparent(&self) -> bool {
        self.delay.is_zero()
            && self.jitter.is_zero()
            && self.loss <= 0.0
            && self.corrupt <= 0.0
            && self.rate_bps.is_none()
    }

    pub fn validate(&self) -> Result<()> {
        if !(0.0..1.0).contains(&self.loss) {
            bail!("loss must be in [0, 1)");
        }
        if !(0.0..=1.0).contains(&self.corrupt) {
            bail!("corruption probability must be in [0, 1]");
        }
        if self.rate_bps == Some(0) {
            bail!("bottleneck rate must be positive");
        }
        if self.queue_limit == 0 {
            bail!("queue limit must be at least 1");
        }
        match self.loss_burst {
            Some(BurstLength::Packets(packets)) => {
                if !packets.is_finite() || packets < 1.0 {
                    bail!("mean loss burst length must be at least 1 packet");
                }
                // The good-to-bad transition probability L / (b (1 - L)) must not exceed 1.
                if self.loss > 0.0 && self.loss / (packets * (1.0 - self.loss)) > 1.0 {
                    bail!(
                        "loss {:.1}% cannot be reached with bursts of {packets} packets",
                        self.loss * 100.0
                    );
                }
            }
            Some(BurstLength::Time(duration)) if duration.is_zero() => {
                bail!("mean loss burst duration must be positive");
            }
            _ => {}
        }
        if self.jitter_correlation.is_some_and(|tau| tau.is_zero()) {
            bail!("jitter correlation time must be positive");
        }
        Ok(())
    }
}

impl fmt::Display for LinkProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_transparent() {
            return f.write_str("unimpaired");
        }
        write!(f, "delay {}", format_duration(self.delay))?;
        if !self.jitter.is_zero() {
            write!(
                f,
                " ± {} ({}",
                format_duration(self.jitter),
                self.distribution
            )?;
            if let Some(tau) = self.jitter_correlation {
                write!(f, ", correlation time {}", format_duration(tau))?;
            }
            if !self.reorder {
                f.write_str(", in order")?;
            }
            f.write_str(")")?;
        }
        write!(f, ", loss {:.2}%", self.loss * 100.0)?;
        if let Some(burst) = self.loss_burst
            && self.loss > 0.0
        {
            write!(f, " in bursts of {burst}")?;
        }
        if self.corrupt > 0.0 {
            write!(f, ", corrupt {:.2}%", self.corrupt * 100.0)?;
        }
        if let Some(rate) = self.rate_bps {
            write!(
                f,
                ", rate {}, queue {} packets",
                format_rate(rate as f64),
                self.queue_limit
            )?;
        }
        Ok(())
    }
}

/// Impairments of both directions of the emulated path between client and server.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Impairment {
    /// Server to client.
    pub downlink: LinkProfile,
    /// Client to server.
    pub uplink: LinkProfile,
}

impl Impairment {
    /// The same impairments in both directions (like netem on both hosts).
    pub fn symmetric(profile: LinkProfile) -> Impairment {
        Impairment {
            downlink: profile.clone(),
            uplink: profile,
        }
    }

    /// Impairments on the server-to-client direction only.
    pub fn downlink(profile: LinkProfile) -> Impairment {
        Impairment {
            downlink: profile,
            uplink: LinkProfile::default(),
        }
    }

    pub fn is_transparent(&self) -> bool {
        self.downlink.is_transparent() && self.uplink.is_transparent()
    }

    pub fn validate(&self) -> Result<()> {
        self.downlink.validate()?;
        self.uplink.validate()
    }
}

/// Counters of one emulated direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    /// Datagrams that entered the link.
    pub offered: u64,
    /// Datagrams dropped by random loss.
    pub lost: u64,
    /// Datagrams dropped because the bottleneck queue was full.
    pub queue_drops: u64,
    /// Datagrams dropped at their delivery time because the receiver's buffer was full (the
    /// receiving application did not keep up; see [`DelayLine::spawn_with_task`]).
    pub receive_drops: u64,
    /// Bytes of admitted datagrams.
    pub bytes: u64,
    /// Admitted datagrams delivered before a datagram that entered the link earlier.
    pub reordered: u64,
    /// Largest amount of time by which a datagram overtook an earlier one.
    pub max_reorder: Duration,
    /// Admitted datagrams that had a bit flipped (they are delivered, not dropped).
    pub corrupted: u64,
}

impl LinkStats {
    pub fn delivered(&self) -> u64 {
        self.offered - self.lost - self.queue_drops - self.receive_drops
    }

    /// Counter increments since `earlier`; `max_reorder` is kept as the overall maximum.
    pub fn since(&self, earlier: &LinkStats) -> LinkStats {
        LinkStats {
            offered: self.offered - earlier.offered,
            lost: self.lost - earlier.lost,
            queue_drops: self.queue_drops - earlier.queue_drops,
            receive_drops: self.receive_drops - earlier.receive_drops,
            bytes: self.bytes - earlier.bytes,
            reordered: self.reordered - earlier.reordered,
            max_reorder: self.max_reorder,
            corrupted: self.corrupted - earlier.corrupted,
        }
    }
}

/// A single bit error at `byte` (mask `bit`) of a datagram, chosen by [`Link::corruption`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitFlip {
    pub byte: usize,
    pub bit: u8,
}

impl BitFlip {
    pub fn apply(self, data: &mut [u8]) {
        if let Some(byte) = data.get_mut(self.byte) {
            *byte ^= self.bit;
        }
    }
}

impl fmt::Display for LinkStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} packets ({}), {} lost, {} queue drops, {} reordered",
            self.offered,
            format_bytes(self.bytes),
            self.lost,
            self.queue_drops,
            self.reordered
        )?;
        if self.reordered > 0 {
            write!(f, " (by up to {})", format_duration(self.max_reorder))?;
        }
        if self.receive_drops > 0 {
            write!(f, ", {} receive-buffer drops", self.receive_drops)?;
        }
        if self.corrupted > 0 {
            write!(f, ", {} corrupted", self.corrupted)?;
        }
        Ok(())
    }
}

/// State of the Gilbert loss model.
#[derive(Clone, Copy, Debug, Default)]
struct BurstState {
    bad: bool,
    /// End of the current state period (time-based bursts only).
    until: Option<Instant>,
}

/// Knots of the correlated jitter process (see the module documentation).
#[derive(Clone, Copy, Debug)]
struct JitterKnots {
    start: Instant,
    /// Index of the segment `[index·τ, (index + 1)·τ)` that `left`/`right` describe.
    index: u64,
    left: f64,
    right: f64,
}

/// Correlation of consecutive jitter knots, one correlation time apart.
const KNOT_CORRELATION: f64 = 0.367_879_441_171_442_3; // e^-1

/// State of one emulated direction. See the module documentation for the model.
pub struct Link {
    profile: LinkProfile,
    rng: StdRng,
    busy_until: Option<Instant>,
    backlog: VecDeque<Instant>,
    last_release: Option<Instant>,
    sequence: u64,
    burst: BurstState,
    jitter_knots: Option<JitterKnots>,
    stats: LinkStats,
    /// Drops every datagram while set (testing aid for outages at a chosen time).
    blackout: bool,
}

impl Link {
    pub fn new(profile: LinkProfile) -> Link {
        Link::with_rng(profile, StdRng::from_os_rng())
    }

    /// A link with a deterministic random number generator, for tests.
    pub fn with_seed(profile: LinkProfile, seed: u64) -> Link {
        Link::with_rng(profile, StdRng::seed_from_u64(seed))
    }

    fn with_rng(profile: LinkProfile, rng: StdRng) -> Link {
        Link {
            profile,
            rng,
            busy_until: None,
            backlog: VecDeque::new(),
            last_release: None,
            sequence: 0,
            burst: BurstState::default(),
            jitter_knots: None,
            stats: LinkStats::default(),
            blackout: false,
        }
    }

    /// Starts (`true`) or ends an outage that drops every datagram, counted as lost.
    pub fn set_blackout(&mut self, blackout: bool) {
        self.blackout = blackout;
    }

    /// Shares a new link between several delay lines.
    pub fn shared(profile: LinkProfile) -> Arc<Mutex<Link>> {
        Arc::new(Mutex::new(Link::new(profile)))
    }

    pub fn profile(&self) -> &LinkProfile {
        &self.profile
    }

    pub fn stats(&self) -> LinkStats {
        self.stats
    }

    /// Admits a datagram of `len` bytes entering at `now`. Returns its delivery time and a
    /// sequence number (for stable ordering of equal times), or `None` if it is dropped.
    pub fn admit(&mut self, now: Instant, len: usize) -> Option<(Instant, u64)> {
        self.stats.offered += 1;
        if self.blackout || self.lose(now) {
            self.stats.lost += 1;
            return None;
        }
        let mut departure = now;
        if let Some(rate) = self.profile.rate_bps {
            while self.backlog.front().is_some_and(|&end| end <= now) {
                self.backlog.pop_front();
            }
            if self.backlog.len() >= self.profile.queue_limit {
                self.stats.queue_drops += 1;
                return None;
            }
            let start = self.busy_until.map_or(now, |busy| busy.max(now));
            let end = start + Duration::from_secs_f64(len as f64 * 8.0 / rate as f64);
            self.busy_until = Some(end);
            self.backlog.push_back(end);
            departure = end;
        }
        let mut release = departure + self.sample_delay(departure);
        if let Some(last) = self.last_release {
            if !self.profile.reorder {
                release = release.max(last);
            } else if release < last {
                self.stats.reordered += 1;
                self.stats.max_reorder = self.stats.max_reorder.max(last - release);
            }
            self.last_release = Some(last.max(release));
        } else {
            self.last_release = Some(release);
        }
        self.stats.bytes += len as u64;
        self.sequence += 1;
        Some((release, self.sequence))
    }

    /// Decides whether an admitted datagram of `len` bytes is corrupted, and where: one bit
    /// at a uniformly random position, with probability `corrupt` (netem's model). Draws
    /// nothing from the random number generator without corruption, so seeded links behave as
    /// before.
    pub fn corruption(&mut self, len: usize) -> Option<BitFlip> {
        if self.profile.corrupt <= 0.0 || len == 0 {
            return None;
        }
        if self.rng.random::<f64>() >= self.profile.corrupt {
            return None;
        }
        let position = self.rng.random_range(0..len * 8);
        self.stats.corrupted += 1;
        Some(BitFlip {
            byte: position / 8,
            bit: 1 << (position % 8),
        })
    }

    /// Decides whether a datagram entering at `now` is lost.
    fn lose(&mut self, now: Instant) -> bool {
        let loss = self.profile.loss;
        if loss <= 0.0 {
            return false;
        }
        match self.profile.loss_burst {
            None => self.rng.random::<f64>() < loss,
            Some(BurstLength::Packets(burst)) => {
                let leave_bad = 1.0 / burst;
                let enter_bad = loss * leave_bad / (1.0 - loss);
                let switch = if self.burst.bad { leave_bad } else { enter_bad };
                if self.rng.random::<f64>() < switch {
                    self.burst.bad = !self.burst.bad;
                }
                self.burst.bad
            }
            Some(BurstLength::Time(burst)) => {
                let mean_bad = burst.as_secs_f64();
                let mean_good = mean_bad * (1.0 - loss) / loss;
                let restart = match self.burst.until {
                    None => true,
                    // After a long idle period, sample the state afresh instead of walking
                    // through every period (exact, as the periods are memoryless).
                    Some(until) => {
                        now.saturating_duration_since(until).as_secs_f64()
                            > 100.0 * (mean_bad + mean_good)
                    }
                };
                if restart {
                    self.burst.bad = self.rng.random::<f64>() < loss;
                    let mean = if self.burst.bad { mean_bad } else { mean_good };
                    self.burst.until = Some(now + self.exponential(mean));
                }
                while let Some(until) = self.burst.until
                    && until <= now
                {
                    self.burst.bad = !self.burst.bad;
                    let mean = if self.burst.bad { mean_bad } else { mean_good };
                    self.burst.until = Some(until + self.exponential(mean));
                }
                self.burst.bad
            }
        }
    }

    fn exponential(&mut self, mean_seconds: f64) -> Duration {
        let u = 1.0 - self.rng.random::<f64>();
        Duration::from_secs_f64(-mean_seconds * u.ln())
    }

    fn standard_normal(&mut self) -> f64 {
        // Box-Muller transform.
        let u1: f64 = 1.0 - self.rng.random::<f64>();
        let u2: f64 = self.rng.random::<f64>();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }

    fn sample_delay(&mut self, departure: Instant) -> Duration {
        let delay = self.profile.delay.as_secs_f64();
        let jitter = self.profile.jitter.as_secs_f64();
        if jitter <= 0.0 {
            return self.profile.delay;
        }
        let offset = match self.profile.jitter_correlation {
            None => match self.profile.distribution {
                JitterDistribution::Uniform => jitter * self.rng.random_range(-1.0..=1.0),
                JitterDistribution::Normal => jitter * self.standard_normal(),
            },
            Some(tau) => {
                let x = self.correlated_jitter(departure, tau);
                match self.profile.distribution {
                    JitterDistribution::Normal => jitter * x,
                    JitterDistribution::Uniform => jitter * (2.0 * normal_cdf(x) - 1.0),
                }
            }
        };
        Duration::from_secs_f64((delay + offset).max(0.0))
    }

    /// Standard normal value of the smooth jitter process at time `t`.
    fn correlated_jitter(&mut self, t: Instant, tau: Duration) -> f64 {
        let rho = KNOT_CORRELATION;
        let innovation = (1.0 - rho * rho).sqrt();
        let mut knots = match self.jitter_knots {
            Some(knots) => knots,
            None => {
                let left = self.standard_normal();
                let right = rho * left + innovation * self.standard_normal();
                JitterKnots {
                    start: t,
                    index: 0,
                    left,
                    right,
                }
            }
        };
        let position = t.saturating_duration_since(knots.start).as_secs_f64() / tau.as_secs_f64();
        let segment = position.floor() as u64;
        if segment > knots.index {
            let steps = segment - knots.index;
            if steps > 32 {
                // Knots this far apart are independent (ρ^32 ≈ 1e-14): start afresh.
                knots.left = self.standard_normal();
                knots.right = rho * knots.left + innovation * self.standard_normal();
            } else {
                for _ in 0..steps {
                    knots.left = knots.right;
                    knots.right = rho * knots.left + innovation * self.standard_normal();
                }
            }
            knots.index = segment;
        }
        self.jitter_knots = Some(knots);
        let w = (position - knots.index as f64).clamp(0.0, 1.0);
        let norm = ((1.0 - w).powi(2) + w * w + 2.0 * w * (1.0 - w) * rho).sqrt();
        ((1.0 - w) * knots.left + w * knots.right) / norm
    }
}

/// Standard normal cumulative distribution function.
pub(crate) fn normal_cdf(x: f64) -> f64 {
    0.5 * (1.0 + erf(x / std::f64::consts::SQRT_2))
}

/// Error function (Abramowitz & Stegun 7.1.26, absolute error below 1.5e-7).
fn erf(x: f64) -> f64 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let x = x.abs();
    let t = 1.0 / (1.0 + 0.3275911 * x);
    let poly = ((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t
        + 0.254829592)
        * t;
    sign * (1.0 - poly * (-x * x).exp())
}

struct Scheduled<T> {
    at: Instant,
    sequence: u64,
    len: usize,
    item: T,
}

impl<T> Scheduled<T> {
    /// Release order: delivery time, then admission order.
    fn key(&self) -> (Instant, u64) {
        (self.at, self.sequence)
    }
}

/// Holds datagrams admitted by a [`Link`] until their delivery time, then hands them to a
/// delivery callback running on a tokio task.
pub struct DelayLine<T> {
    link: Arc<Mutex<Link>>,
    queue: UnboundedSender<Scheduled<T>>,
}

impl<T> Clone for DelayLine<T> {
    fn clone(&self) -> Self {
        DelayLine {
            link: self.link.clone(),
            queue: self.queue.clone(),
        }
    }
}

impl<T: Send + 'static> DelayLine<T> {
    /// Starts the delivery task on the current tokio runtime. The task ends once every handle
    /// is dropped and all queued datagrams have been delivered.
    pub fn spawn(link: Arc<Mutex<Link>>, deliver: impl FnMut(T) + Send + 'static) -> DelayLine<T> {
        let mut deliver = deliver;
        Self::spawn_with_task(link, None, move |item, _| deliver(item)).0
    }

    /// Like [`spawn`](Self::spawn), also returning the delivery task, which completes once
    /// every handle is dropped and the queue has drained.
    ///
    /// With `receive_buffer`, datagrams whose delivery time has come wait in a buffer of that
    /// many bytes until `deliver` takes them, like a socket's receive buffer in front of the
    /// receiving application: datagrams arriving while it is full are dropped (counted as
    /// `receive_drops`). Without it, a `deliver` slower than the arrivals made the backlog grow
    /// without bound, turning an overloaded receiver into queueing delay instead of loss.
    /// `deliver` also gets how long the datagram waited past its delivery time (in that
    /// buffer), as a real receiver learns from kernel receive timestamps.
    pub fn spawn_with_task(
        link: Arc<Mutex<Link>>,
        receive_buffer: Option<usize>,
        deliver: impl FnMut(T, Duration) + Send + 'static,
    ) -> (DelayLine<T>, tokio::task::JoinHandle<()>) {
        let (queue, pending) = unbounded_channel();
        let task = tokio::spawn(deliver_loop(pending, link.clone(), receive_buffer, deliver));
        (DelayLine { link, queue }, task)
    }

    /// Passes a datagram of `len` bytes through the link. Returns `false` if it was dropped.
    /// The datagram is never corrupted (see [`push_bytes`](Self::push_bytes)).
    pub fn push(&self, len: usize, item: T) -> bool {
        let admitted = self.link.lock().unwrap().admit(Instant::now(), len);
        self.schedule(admitted, len, item)
    }

    fn schedule(&self, admitted: Option<(Instant, u64)>, len: usize, item: T) -> bool {
        match admitted {
            Some((at, sequence)) => self
                .queue
                .send(Scheduled {
                    at,
                    sequence,
                    len,
                    item,
                })
                .is_ok(),
            None => false,
        }
    }
}

impl<T: Send + AsMut<[u8]> + 'static> DelayLine<T> {
    /// Like [`push`](Self::push) for a datagram whose bytes the link can reach: one the link
    /// corrupts (`LinkProfile::corrupt`) gets a bit flipped before it is queued.
    pub fn push_bytes(&self, mut item: T) -> bool {
        let len = item.as_mut().len();
        let (admitted, flip) = {
            let mut link = self.link.lock().unwrap();
            let admitted = link.admit(Instant::now(), len);
            let flip = admitted.and_then(|_| link.corruption(len));
            (admitted, flip)
        };
        if let Some(flip) = flip {
            flip.apply(item.as_mut());
        }
        self.schedule(admitted, len, item)
    }
}

/// Datagrams handed to the delivery callback before new arrivals are taken in again.
const DELIVERY_BATCH: usize = 64;

/// Datagrams waiting for their delivery time. Without jitter, delivery times arrive in order,
/// and such datagrams go to a plain FIFO (constant time); only those that would break its
/// order (jitter, reordering) go to a timing wheel (constant time on average). Delivery merges
/// both by (time, sequence).
///
/// The wheel replaced a binary heap: with ±5 ms jitter nearly every datagram broke the FIFO's
/// order, so ~10,000 datagrams sat in the heap at Gbit/s rates, each push and pop logarithmic
/// and cache-unfriendly. The schedule runs on the emulated client's delivery thread, so the
/// heap made the client itself slower with jitter: on Linux 4.1% receive-buffer drops against
/// 0.25% with the same jitter without reordering (which kept the datagrams in the FIFO).
struct Schedule<T> {
    fifo: VecDeque<Scheduled<T>>,
    wheel: Wheel<T>,
}

impl<T> Schedule<T> {
    fn new() -> Schedule<T> {
        Schedule {
            fifo: VecDeque::new(),
            wheel: Wheel::new(Instant::now()),
        }
    }

    fn push(&mut self, item: Scheduled<T>) {
        let in_order = self.fifo.back().is_none_or(|last| item.key() >= last.key());
        if in_order {
            self.fifo.push_back(item);
        } else {
            self.wheel.push(item);
        }
    }

    /// Earliest delivery time, if any datagram is waiting.
    fn next_at(&mut self) -> Option<Instant> {
        let fifo = self.fifo.front().map(Scheduled::key);
        let wheel = self.wheel.peek().map(Scheduled::key);
        match (fifo, wheel) {
            (Some(a), Some(b)) => Some(a.min(b).0),
            (a, b) => a.or(b).map(|(at, _)| at),
        }
    }

    /// Removes the earliest datagram if it is due at `now`.
    fn pop_due(&mut self, now: Instant) -> Option<Scheduled<T>> {
        let fifo = self.fifo.front().map(Scheduled::key);
        let wheel = self.wheel.peek().map(Scheduled::key);
        let from_fifo = match (fifo, wheel) {
            (Some(a), Some(b)) => a <= b,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => return None,
        };
        let at = if from_fifo { fifo } else { wheel }.expect("checked").0;
        if at > now {
            return None;
        }
        if from_fifo {
            self.fifo.pop_front()
        } else {
            self.wheel.pop()
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.fifo.len() + self.wheel.len + self.wheel.ready.len()
    }
}

/// Width of a timing-wheel slot. Only a cost trade-off (datagrams per slot to sort against
/// slots to step through): the order within a slot is exact.
const WHEEL_SLOT: Duration = Duration::from_micros(100);

/// Datagrams in slots of `WHEEL_SLOT` by delivery time. The earliest non-empty slot is sorted
/// into `ready` when needed; datagrams for that slot or earlier that arrive later are inserted
/// into `ready` in order (rare: only below the jitter's spread of one slot).
struct Wheel<T> {
    origin: Instant,
    /// Slot number of `slots[0]`.
    first: u64,
    slots: VecDeque<Vec<Scheduled<T>>>,
    /// Datagrams in `slots`.
    len: usize,
    /// The earliest datagrams (everything up to slot `ready_slot`), latest first.
    ready: Vec<Scheduled<T>>,
    ready_slot: u64,
}

impl<T> Wheel<T> {
    fn new(origin: Instant) -> Wheel<T> {
        Wheel {
            origin,
            first: 0,
            slots: VecDeque::new(),
            len: 0,
            ready: Vec::new(),
            ready_slot: 0,
        }
    }

    fn slot_of(&self, at: Instant) -> u64 {
        (at.saturating_duration_since(self.origin).as_nanos() / WHEEL_SLOT.as_nanos()) as u64
    }

    fn push(&mut self, item: Scheduled<T>) {
        let slot = self.slot_of(item.at);
        if !self.ready.is_empty() && slot <= self.ready_slot {
            let key = item.key();
            let position = self.ready.partition_point(|other| other.key() > key);
            self.ready.insert(position, item);
            return;
        }
        if self.len == 0 {
            // Start afresh: after an idle period the old slot numbers are far behind.
            self.slots.clear();
            self.first = slot;
        } else if slot < self.first {
            for _ in slot..self.first {
                self.slots.push_front(Vec::new());
            }
            self.first = slot;
        }
        let index = (slot - self.first) as usize;
        if self.slots.len() <= index {
            self.slots.resize_with(index + 1, Vec::new);
        }
        self.slots[index].push(item);
        self.len += 1;
    }

    /// Moves the earliest non-empty slot into `ready` if that is empty.
    fn refill(&mut self) {
        if !self.ready.is_empty() || self.len == 0 {
            return;
        }
        while let Some(mut slot) = self.slots.pop_front() {
            self.first += 1;
            if !slot.is_empty() {
                self.len -= slot.len();
                slot.sort_unstable_by_key(|item| std::cmp::Reverse(item.key()));
                self.ready = slot;
                self.ready_slot = self.first - 1;
                return;
            }
        }
    }

    /// The earliest datagram.
    fn peek(&mut self) -> Option<&Scheduled<T>> {
        self.refill();
        self.ready.last()
    }

    fn pop(&mut self) -> Option<Scheduled<T>> {
        self.refill();
        self.ready.pop()
    }
}

/// Moves datagrams from the delay line's input into `schedule`, logging any that were picked
/// up already past their delivery time. Returns `false` once every sender is gone.
fn pick_up<T>(pending: &mut UnboundedReceiver<Scheduled<T>>, schedule: &mut Schedule<T>) -> bool {
    let now = Instant::now();
    let mut stale = 0u64;
    let mut oldest = Duration::ZERO;
    let open = loop {
        match pending.try_recv() {
            Ok(item) => {
                let lateness = now.saturating_duration_since(item.at);
                if lateness > LATE_DELIVERY_LOG {
                    stale += 1;
                    oldest = oldest.max(lateness);
                }
                schedule.push(item);
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break true,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break false,
        }
    };
    if stale > 0 {
        tracing::debug!(
            stale,
            oldest_ms = oldest.as_secs_f64() * 1e3,
            "delay line picked up items already past their delivery time"
        );
    }
    open
}

/// Load of the emulated receiving application is logged this often (debug level).
const LOAD_LOG_INTERVAL: Duration = Duration::from_millis(200);

/// Wall time a bounded delay line's delivery loop spends on its schedule (taking datagrams in,
/// releasing the due ones) and on delivering them (the receiving application's work), as
/// shares of the elapsed time: shows whether the emulated client is near its limit and how much
/// of it is the emulator's own work.
///
/// On Linux it also logs the thread's CPU time, context switches and page faults over the same
/// interval: CPU time well below the busy time means the thread waited while busy (on a lock,
/// a page fault, or for a CPU) instead of computing.
struct LoadMeter {
    since: Instant,
    schedule: Duration,
    deliver: Duration,
    datagrams: u64,
    usage: Option<ThreadUsage>,
}

impl LoadMeter {
    fn new(now: Instant) -> LoadMeter {
        LoadMeter {
            since: now,
            schedule: Duration::ZERO,
            deliver: Duration::ZERO,
            datagrams: 0,
            usage: ThreadUsage::now(),
        }
    }

    fn add(&mut self, schedule: Duration, deliver: Duration, datagrams: u64, now: Instant) {
        self.schedule += schedule;
        self.deliver += deliver;
        self.datagrams += datagrams;
        let elapsed = now.duration_since(self.since);
        if elapsed < LOAD_LOG_INTERVAL {
            return;
        }
        if self.datagrams > 0 {
            let percent = |part: Duration| part.as_secs_f64() * 100.0 / elapsed.as_secs_f64();
            let usage = ThreadUsage::now()
                .zip(self.usage)
                .map(|(now, then)| now.since(&then));
            match usage {
                Some(usage) => tracing::debug!(
                    busy_pct = format_args!("{:.0}", percent(self.schedule + self.deliver)),
                    schedule_pct = format_args!("{:.0}", percent(self.schedule)),
                    deliver_pct = format_args!("{:.0}", percent(self.deliver)),
                    datagrams = self.datagrams,
                    cpu_pct = format_args!("{:.0}", percent(usage.cpu)),
                    voluntary_switches = usage.voluntary_switches,
                    involuntary_switches = usage.involuntary_switches,
                    minor_faults = usage.minor_faults,
                    "delivery thread load"
                ),
                None => tracing::debug!(
                    busy_pct = format_args!("{:.0}", percent(self.schedule + self.deliver)),
                    schedule_pct = format_args!("{:.0}", percent(self.schedule)),
                    deliver_pct = format_args!("{:.0}", percent(self.deliver)),
                    datagrams = self.datagrams,
                    "delivery thread load"
                ),
            }
        }
        *self = LoadMeter::new(now);
    }
}

async fn deliver_loop<T>(
    mut pending: UnboundedReceiver<Scheduled<T>>,
    link: Arc<Mutex<Link>>,
    receive_buffer: Option<usize>,
    mut deliver: impl FnMut(T, Duration),
) {
    let mut schedule = Schedule::new();
    // Datagrams past their delivery time that `deliver` has not taken yet (the receive buffer).
    let mut arrived: VecDeque<Scheduled<T>> = VecDeque::new();
    let mut arrived_bytes = 0usize;
    let mut open = true;
    let mut late = 0u64;
    let mut max_lateness = Duration::ZERO;
    let mut last_late_log = Instant::now();
    // The receiving application's load (bounded lines only: the emulated client).
    let mut load = receive_buffer.map(|_| LoadMeter::new(Instant::now()));
    loop {
        let started = Instant::now();
        if open {
            open = pick_up(&mut pending, &mut schedule);
        }
        // Datagrams reach the receive buffer at their delivery time; a full buffer drops them.
        let now = Instant::now();
        let mut dropped = 0u64;
        while let Some(item) = schedule.pop_due(now) {
            if receive_buffer.is_some_and(|capacity| arrived_bytes + item.len > capacity) {
                dropped += 1;
                continue;
            }
            arrived_bytes += item.len;
            arrived.push_back(item);
        }
        if dropped > 0 {
            link.lock().unwrap().stats.receive_drops += dropped;
        }
        let scheduled = Instant::now();
        // The receiver takes a batch, then new arrivals are taken in again.
        let mut delivered = 0u64;
        for _ in 0..DELIVERY_BATCH {
            let Some(item) = arrived.pop_front() else {
                break;
            };
            arrived_bytes -= item.len;
            let lateness = now.saturating_duration_since(item.at);
            if lateness > LATE_DELIVERY_LOG {
                late += 1;
                max_lateness = max_lateness.max(lateness);
            }
            deliver(item.item, lateness);
            delivered += 1;
        }
        if let Some(load) = &mut load {
            let done = Instant::now();
            load.add(scheduled - started, done - scheduled, delivered, done);
        }
        if late > 0 && (arrived.is_empty() || last_late_log.elapsed() >= Duration::from_secs(1)) {
            tracing::debug!(
                late,
                max_lateness_ms = max_lateness.as_secs_f64() * 1e3,
                "delay line delivered items late"
            );
            late = 0;
            max_lateness = Duration::ZERO;
            last_late_log = Instant::now();
        }
        if !arrived.is_empty() {
            tokio::task::yield_now().await;
            continue;
        }
        let next = schedule.next_at();
        if !open && next.is_none() {
            return;
        }
        let wake = next.map_or(now + Duration::from_secs(3600), |at| {
            at.checked_sub(TIMER_SLACK).unwrap_or(at)
        });
        tokio::select! {
            biased;
            item = pending.recv(), if open => match item {
                Some(item) => schedule.push(item),
                None => open = false,
            },
            _ = tokio::time::sleep_until(wake.into()), if next.is_some() => {
                // Woken early (timer slack): yield instead of re-arming a past deadline.
                if next.is_some_and(|at| at > Instant::now()) {
                    tokio::task::yield_now().await;
                }
            }
        }
    }
}

/// Raises the OS timer resolution to 1 ms while alive (Windows; no-op elsewhere), so delay
/// lines fire with millisecond precision instead of the default 15.6 ms Windows tick.
pub struct TimerResolution {
    _private: (),
}

impl TimerResolution {
    pub fn acquire() -> TimerResolution {
        #[cfg(windows)]
        // SAFETY: plain Win32 call without pointers; balanced by `timeEndPeriod` in `drop`.
        unsafe {
            windows_sys::Win32::Media::timeBeginPeriod(1);
        }
        TimerResolution { _private: () }
    }
}

impl Drop for TimerResolution {
    fn drop(&mut self) {
        #[cfg(windows)]
        // SAFETY: matches the `timeBeginPeriod(1)` in `acquire`.
        unsafe {
            windows_sys::Win32::Media::timeEndPeriod(1);
        }
    }
}

/// Both directions of an emulated path, plus the timer-resolution guard.
pub struct EmulatedPath {
    pub downlink: Arc<Mutex<Link>>,
    pub uplink: Arc<Mutex<Link>>,
    _timer: TimerResolution,
}

impl EmulatedPath {
    pub fn new(impairment: &Impairment) -> EmulatedPath {
        EmulatedPath {
            downlink: Link::shared(impairment.downlink.clone()),
            uplink: Link::shared(impairment.uplink.clone()),
            _timer: TimerResolution::acquire(),
        }
    }

    /// Counters of the (downlink, uplink) directions.
    pub fn stats(&self) -> (LinkStats, LinkStats) {
        (
            self.downlink.lock().unwrap().stats(),
            self.uplink.lock().unwrap().stats(),
        )
    }
}

struct Outgoing {
    destination: SocketAddr,
    ecn: Option<EcnCodepoint>,
    src_ip: Option<IpAddr>,
    data: Vec<u8>,
}

struct Incoming {
    addr: SocketAddr,
    ecn: Option<EcnCodepoint>,
    dst_ip: Option<IpAddr>,
    data: Vec<u8>,
}

impl AsMut<[u8]> for Outgoing {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl AsMut<[u8]> for Incoming {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

/// QUIC socket whose sent datagrams pass through the uplink and whose received datagrams pass
/// through the downlink of an emulated path.
pub struct ImpairedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    uplink: DelayLine<Outgoing>,
    received: Mutex<UnboundedReceiver<Incoming>>,
    reader: tokio::task::JoinHandle<()>,
}

impl ImpairedSocket {
    /// Wraps `inner`. Must be called within a tokio runtime.
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, path: &EmulatedPath) -> Arc<ImpairedSocket> {
        let sender = inner.clone();
        let uplink = DelayLine::spawn(path.uplink.clone(), move |datagram: Outgoing| {
            let transmit = Transmit {
                destination: datagram.destination,
                ecn: datagram.ecn,
                contents: &datagram.data,
                segment_size: None,
                src_ip: datagram.src_ip,
            };
            // A full socket buffer behaves like a drop on the path.
            let _ = sender.try_send(&transmit);
        });
        let (released, received) = unbounded_channel();
        let downlink = DelayLine::spawn(path.downlink.clone(), move |datagram: Incoming| {
            let _ = released.send(datagram);
        });
        let reader = tokio::spawn(read_loop(inner.clone(), downlink));
        Arc::new(ImpairedSocket {
            inner,
            uplink,
            received: Mutex::new(received),
            reader,
        })
    }
}

impl Drop for ImpairedSocket {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl fmt::Debug for ImpairedSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImpairedSocket")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

async fn read_loop(inner: Arc<dyn AsyncUdpSocket>, downlink: DelayLine<Incoming>) {
    const BUFFER: usize = 1 << 16;
    let batch = quinn_udp::BATCH_SIZE.max(1);
    let mut storage = vec![0u8; BUFFER * batch];
    let mut meta = vec![RecvMeta::default(); batch];
    loop {
        let result = std::future::poll_fn(|cx| {
            let mut bufs: Vec<IoSliceMut<'_>> =
                storage.chunks_mut(BUFFER).map(IoSliceMut::new).collect();
            inner.poll_recv(cx, &mut bufs, &mut meta)
        })
        .await;
        match result {
            Ok(count) => {
                for (meta, buf) in meta.iter().zip(storage.chunks(BUFFER)).take(count) {
                    for datagram in buf[..meta.len].chunks(meta.stride.max(1)) {
                        downlink.push_bytes(Incoming {
                            addr: meta.addr,
                            ecn: meta.ecn,
                            dst_ip: meta.dst_ip,
                            data: datagram.to_vec(),
                        });
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Err(error) => {
                tracing::warn!("emulated QUIC socket receive failed: {error}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for ImpairedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    /// Queues the datagrams on the uplink; never blocks.
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for datagram in transmit.contents.chunks(segment) {
            self.uplink.push_bytes(Outgoing {
                destination: transmit.destination,
                ecn: transmit.ecn,
                src_ip: transmit.src_ip,
                data: datagram.to_vec(),
            });
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut received = self.received.lock().unwrap();
        let capacity = bufs.len().min(meta.len());
        let mut count = 0;
        while count < capacity {
            let datagram = if count == 0 {
                match received.poll_recv(cx) {
                    Poll::Ready(Some(datagram)) => datagram,
                    Poll::Ready(None) | Poll::Pending => return Poll::Pending,
                }
            } else {
                match received.try_recv() {
                    Ok(datagram) => datagram,
                    Err(_) => break,
                }
            };
            let len = datagram.data.len().min(bufs[count].len());
            bufs[count][..len].copy_from_slice(&datagram.data[..len]);
            meta[count] = RecvMeta {
                addr: datagram.addr,
                len,
                stride: len,
                ecn: datagram.ecn,
                dst_ip: datagram.dst_ip,
            };
            count += 1;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delays(link: &mut Link, start: Instant, count: usize) -> Vec<f64> {
        (0..count)
            .map(|_| {
                let (at, _) = link.admit(start, 100).expect("lossless");
                (at - start).as_secs_f64() * 1000.0
            })
            .collect()
    }

    fn mean_and_sd(values: &[f64]) -> (f64, f64) {
        let mean = values.iter().sum::<f64>() / values.len() as f64;
        let variance = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / values.len() as f64;
        (mean, variance.sqrt())
    }

    #[test]
    fn uniform_jitter_stays_in_bounds() {
        let profile = LinkProfile {
            delay: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            ..LinkProfile::default()
        };
        let mut link = Link::with_seed(profile, 1);
        let values = delays(&mut link, Instant::now(), 20_000);
        assert!(values.iter().all(|&d| (15.0..=25.0).contains(&d)));
        let (mean, sd) = mean_and_sd(&values);
        assert!((mean - 20.0).abs() < 0.1, "mean {mean}");
        // Uniform on [-5, 5] has standard deviation 5 / sqrt(3).
        assert!((sd - 5.0 / 3f64.sqrt()).abs() < 0.1, "sd {sd}");
    }

    #[test]
    fn normal_jitter_has_expected_moments_and_is_clamped() {
        let profile = LinkProfile {
            delay: Duration::from_millis(30),
            jitter: Duration::from_millis(4),
            distribution: JitterDistribution::Normal,
            ..LinkProfile::default()
        };
        let mut link = Link::with_seed(profile, 2);
        let (mean, sd) = mean_and_sd(&delays(&mut link, Instant::now(), 50_000));
        assert!((mean - 30.0).abs() < 0.1, "mean {mean}");
        assert!((sd - 4.0).abs() < 0.1, "sd {sd}");

        let profile = LinkProfile {
            delay: Duration::from_millis(1),
            jitter: Duration::from_millis(10),
            distribution: JitterDistribution::Normal,
            ..LinkProfile::default()
        };
        let mut link = Link::with_seed(profile, 3);
        assert!(
            delays(&mut link, Instant::now(), 10_000)
                .iter()
                .all(|&d| d >= 0.0)
        );
    }

    #[test]
    fn reordering_can_be_disabled() {
        let profile = LinkProfile {
            delay: Duration::from_millis(10),
            jitter: Duration::from_millis(10),
            ..LinkProfile::default()
        };
        let start = Instant::now();
        let release = |link: &mut Link| -> Vec<Instant> {
            (0..1000u32)
                .map(|i| {
                    link.admit(start + Duration::from_micros(u64::from(i) * 10), 100)
                        .unwrap()
                        .0
                })
                .collect()
        };
        let mut reordering = Link::with_seed(profile.clone(), 4);
        assert!(release(&mut reordering).windows(2).any(|w| w[1] < w[0]));
        let mut ordered = Link::with_seed(
            LinkProfile {
                reorder: false,
                ..profile
            },
            4,
        );
        assert!(release(&mut ordered).windows(2).all(|w| w[1] >= w[0]));
    }

    #[test]
    fn loss_rate_matches() {
        let mut link = Link::with_seed(LinkProfile::lossy(0.2), 5);
        let now = Instant::now();
        for _ in 0..100_000 {
            link.admit(now, 1000);
        }
        let stats = link.stats();
        let loss = stats.lost as f64 / stats.offered as f64;
        assert!((loss - 0.2).abs() < 0.01, "loss {loss}");
        assert_eq!(stats.delivered(), stats.offered - stats.lost);
    }

    #[test]
    fn bottleneck_serializes_and_tail_drops() {
        let profile = LinkProfile {
            delay: Duration::from_millis(5),
            rate_bps: Some(8_000_000),
            queue_limit: 10,
            ..LinkProfile::default()
        };
        let mut link = Link::with_seed(profile, 6);
        let start = Instant::now();
        // 1000-byte datagrams take 1 ms each at 8 Mbit/s.
        let admitted: Vec<_> = (0..15).filter_map(|_| link.admit(start, 1000)).collect();
        assert_eq!(admitted.len(), 10);
        assert_eq!(link.stats().queue_drops, 5);
        for (i, (at, _)) in admitted.iter().enumerate() {
            let expected = Duration::from_millis(5 + i as u64 + 1);
            let error = (*at - start).as_secs_f64() - expected.as_secs_f64();
            assert!(error.abs() < 1e-6, "datagram {i}: error {error}");
        }
        // Once the queue drained, datagrams are accepted again.
        assert!(
            link.admit(start + Duration::from_millis(20), 1000)
                .is_some()
        );
    }

    /// Admits `count` datagrams spaced `spacing` apart; returns per-datagram loss flags.
    fn loss_pattern(link: &mut Link, count: usize, spacing: Duration) -> Vec<bool> {
        let start = Instant::now();
        (0..count)
            .map(|i| link.admit(start + spacing * i as u32, 100).is_none())
            .collect()
    }

    /// Lengths of the runs of consecutive lost datagrams.
    fn burst_lengths(lost: &[bool]) -> Vec<usize> {
        let mut bursts = Vec::new();
        let mut run = 0;
        for &l in lost {
            if l {
                run += 1;
            } else if run > 0 {
                bursts.push(run);
                run = 0;
            }
        }
        bursts
    }

    fn mean(values: impl Iterator<Item = f64>) -> f64 {
        let (sum, count) = values.fold((0.0, 0usize), |(s, c), v| (s + v, c + 1));
        sum / count as f64
    }

    #[test]
    fn packet_bursts_have_configured_rate_and_length() {
        let profile = LinkProfile {
            loss: 0.05,
            loss_burst: Some(BurstLength::Packets(20.0)),
            ..LinkProfile::default()
        };
        let mut link = Link::with_seed(profile, 8);
        let lost = loss_pattern(&mut link, 1_000_000, Duration::from_micros(4));
        let rate = lost.iter().filter(|&&l| l).count() as f64 / lost.len() as f64;
        assert!((rate - 0.05).abs() < 0.005, "loss rate {rate}");
        let bursts = burst_lengths(&lost);
        let mean_burst = mean(bursts.iter().map(|&b| b as f64));
        assert!((mean_burst - 20.0).abs() < 2.0, "mean burst {mean_burst}");
        assert_eq!(
            link.stats().lost,
            lost.iter().filter(|&&l| l).count() as u64
        );
    }

    #[test]
    fn time_bursts_have_configured_rate_and_duration() {
        let profile = LinkProfile {
            loss: 0.02,
            loss_burst: Some(BurstLength::Time(Duration::from_millis(5))),
            ..LinkProfile::default()
        };
        let mut link = Link::with_seed(profile, 9);
        let spacing = Duration::from_micros(100);
        // 100 s of traffic: about 400 outages of 5 ms on average.
        let lost = loss_pattern(&mut link, 1_000_000, spacing);
        let rate = lost.iter().filter(|&&l| l).count() as f64 / lost.len() as f64;
        assert!((rate - 0.02).abs() < 0.004, "loss rate {rate}");
        let bursts = burst_lengths(&lost);
        let mean_ms = mean(
            bursts
                .iter()
                .map(|&b| b as f64 * spacing.as_secs_f64() * 1e3),
        );
        assert!((mean_ms - 5.0).abs() < 1.0, "mean outage {mean_ms} ms");
    }

    #[test]
    fn time_bursts_survive_idle_periods() {
        let profile = LinkProfile {
            loss: 0.5,
            loss_burst: Some(BurstLength::Time(Duration::from_micros(10))),
            ..LinkProfile::default()
        };
        let mut link = Link::with_seed(profile, 10);
        let start = Instant::now();
        link.admit(start, 100);
        // Far beyond the state periods: must resample instead of iterating per period.
        let lost = (0..2000)
            .filter(|i| {
                link.admit(
                    start + Duration::from_secs(3600) + Duration::from_millis(*i),
                    100,
                )
                .is_none()
            })
            .count();
        assert!((800..1200).contains(&lost), "lost {lost} of 2000");
    }

    #[test]
    fn burst_validation_and_parsing() {
        assert_eq!(
            "50pkt".parse::<BurstLength>().unwrap(),
            BurstLength::Packets(50.0)
        );
        assert_eq!(
            "2.5 packets".parse::<BurstLength>().unwrap(),
            BurstLength::Packets(2.5)
        );
        assert_eq!(
            "5ms".parse::<BurstLength>().unwrap(),
            BurstLength::Time(Duration::from_millis(5))
        );
        assert!("50".parse::<BurstLength>().is_err());
        assert!("xpkt".parse::<BurstLength>().is_err());

        let with_burst = |loss, burst| LinkProfile {
            loss,
            loss_burst: Some(burst),
            ..LinkProfile::default()
        };
        assert!(
            with_burst(0.1, BurstLength::Packets(0.5))
                .validate()
                .is_err()
        );
        assert!(
            with_burst(0.6, BurstLength::Packets(1.0))
                .validate()
                .is_err()
        );
        assert!(
            with_burst(0.6, BurstLength::Packets(2.0))
                .validate()
                .is_ok()
        );
        assert!(
            with_burst(0.1, BurstLength::Time(Duration::ZERO))
                .validate()
                .is_err()
        );
    }

    fn correlated_jitter(distribution: JitterDistribution, seed: u64) -> (Link, Vec<f64>) {
        let profile = LinkProfile {
            delay: Duration::from_millis(50),
            jitter: Duration::from_millis(5),
            distribution,
            jitter_correlation: Some(Duration::from_millis(20)),
            ..LinkProfile::default()
        };
        let mut link = Link::with_seed(profile, seed);
        let start = Instant::now();
        // One datagram per millisecond for 400 s: ~20 000 correlation times.
        let delays = (0..400_000u64)
            .map(|i| {
                let sent = start + Duration::from_millis(i);
                let (at, _) = link.admit(sent, 100).unwrap();
                (at - sent).as_secs_f64() * 1e3
            })
            .collect();
        (link, delays)
    }

    fn autocorrelation(values: &[f64], lag: usize) -> f64 {
        let (m, sd) = mean_and_sd(values);
        let covariance = mean(
            values
                .iter()
                .zip(&values[lag..])
                .map(|(a, b)| (a - m) * (b - m)),
        );
        covariance / (sd * sd)
    }

    #[test]
    fn correlated_normal_jitter_keeps_marginal_and_correlation_time() {
        let (_, delays) = correlated_jitter(JitterDistribution::Normal, 11);
        let (m, sd) = mean_and_sd(&delays);
        assert!((m - 50.0).abs() < 0.3, "mean {m}");
        assert!((sd - 5.0).abs() < 0.3, "sd {sd}");
        // Lags in samples of 1 ms; τ = 20 ms.
        let correlations: Vec<f64> = [2, 10, 20, 40, 60]
            .iter()
            .map(|&lag| autocorrelation(&delays, lag))
            .collect();
        let [at_tenth, at_half, at_tau, at_2tau, at_3tau] = correlations[..] else {
            unreachable!()
        };
        let message = format!("autocorrelation at 0.1τ, 0.5τ, τ, 2τ, 3τ: {correlations:.3?}");
        assert!(at_tenth > 0.97, "{message}");
        assert!(at_half > 0.75 && at_half < 0.95, "{message}");
        assert!(at_tau > 0.4 && at_tau < 0.65, "{message}");
        assert!(at_2tau > 0.1 && at_2tau < 0.35, "{message}");
        assert!(at_3tau < 0.15, "{message}");
    }

    #[test]
    fn correlated_uniform_jitter_stays_uniform() {
        let (_, delays) = correlated_jitter(JitterDistribution::Uniform, 12);
        assert!(delays.iter().all(|&d| (45.0..=55.0).contains(&d)));
        let (m, sd) = mean_and_sd(&delays);
        assert!((m - 50.0).abs() < 0.3, "mean {m}");
        assert!((sd - 5.0 / 3f64.sqrt()).abs() < 0.2, "sd {sd}");
        // Each tenth of the range holds about a tenth of the samples.
        let mut histogram = [0usize; 10];
        for d in &delays {
            histogram[(((d - 45.0) / 1.0) as usize).min(9)] += 1;
        }
        for count in histogram {
            let share = count as f64 / delays.len() as f64;
            assert!((share - 0.1).abs() < 0.02, "histogram {histogram:?}");
        }
    }

    #[test]
    fn correlated_jitter_reorders_far_less_deeply() {
        let reorder_depth = |jitter_correlation| {
            let profile = LinkProfile {
                delay: Duration::from_millis(25),
                jitter: Duration::from_millis(5),
                jitter_correlation,
                ..LinkProfile::default()
            };
            let mut link = Link::with_seed(profile, 13);
            let start = Instant::now();
            // 250k datagrams per second.
            for i in 0..250_000u32 {
                link.admit(start + Duration::from_micros(4) * i, 1400);
            }
            link.stats().max_reorder
        };
        let independent = reorder_depth(None);
        let correlated = reorder_depth(Some(Duration::from_millis(20)));
        assert!(
            independent > Duration::from_millis(9),
            "independent {independent:?}"
        );
        assert!(
            correlated < Duration::from_millis(1),
            "correlated {correlated:?}"
        );
    }

    #[test]
    fn normal_cdf_is_accurate() {
        assert!((normal_cdf(0.0) - 0.5).abs() < 1e-7);
        assert!((normal_cdf(1.0) - 0.841_344_746).abs() < 1e-6);
        assert!((normal_cdf(-1.96) - 0.024_997_895).abs() < 1e-6);
    }

    #[test]
    fn display() {
        assert_eq!(LinkProfile::default().to_string(), "unimpaired");
        let profile = LinkProfile {
            delay: Duration::from_millis(25),
            jitter: Duration::from_millis(5),
            loss: 0.01,
            rate_bps: Some(100_000_000),
            ..LinkProfile::default()
        };
        assert_eq!(
            profile.to_string(),
            "delay 25 ms ± 5 ms (uniform), loss 1.00%, rate 100.00 Mbit/s, queue 1000 packets"
        );
        let profile = LinkProfile {
            delay: Duration::from_millis(25),
            jitter: Duration::from_millis(5),
            jitter_correlation: Some(Duration::from_millis(20)),
            reorder: false,
            loss: 0.02,
            loss_burst: Some(BurstLength::Time(Duration::from_millis(5))),
            ..LinkProfile::default()
        };
        assert_eq!(
            profile.to_string(),
            "delay 25 ms ± 5 ms (uniform, correlation time 20 ms, in order), \
             loss 2.00% in bursts of 5 ms"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn delay_line_delivers_on_time_in_release_order() {
        let _timer = TimerResolution::acquire();
        let profile = LinkProfile {
            delay: Duration::from_millis(20),
            jitter: Duration::from_millis(10),
            ..LinkProfile::default()
        };
        let link = Arc::new(Mutex::new(Link::with_seed(profile, 7)));
        let (tx, mut rx) = unbounded_channel();
        // A receive buffer of 20 datagrams: a receiver that keeps up never fills it, even with
        // several datagrams falling due at once under jitter.
        let (line, _task) =
            DelayLine::spawn_with_task(link.clone(), Some(2000), move |sent: Instant, _| {
                let _ = tx.send((sent, Instant::now()));
            });
        for _ in 0..200 {
            line.push(100, Instant::now());
            tokio::time::sleep(Duration::from_micros(200)).await;
        }
        drop(line);
        let mut latencies = Vec::new();
        while let Some((sent, delivered)) = rx.recv().await {
            latencies.push((delivered - sent).as_secs_f64() * 1000.0);
        }
        assert_eq!(latencies.len(), 200);
        let (mean, _) = mean_and_sd(&latencies);
        let min = latencies.iter().copied().fold(f64::INFINITY, f64::min);
        let max = latencies.iter().copied().fold(0.0, f64::max);
        // Configured: 20 ms ± 10 ms; allow timer granularity and scheduling noise.
        assert!(min >= 9.0, "min {min}");
        assert!(max <= 34.0, "max {max}");
        assert!((mean - 20.0).abs() < 2.5, "mean {mean}");
        assert_eq!(link.lock().unwrap().stats().receive_drops, 0);
    }

    #[test]
    fn schedule_releases_in_time_order_from_fifo_and_wheel() {
        let base = Instant::now();
        let mut schedule = Schedule::new();
        // In order (FIFO), then out of order (wheel), then in order again.
        let times = [0u64, 2, 4, 1, 3, 6, 5, 6];
        for (sequence, &ms) in times.iter().enumerate() {
            schedule.push(Scheduled {
                at: base + Duration::from_millis(ms),
                sequence: sequence as u64,
                len: 1,
                item: sequence,
            });
        }
        assert!(schedule.wheel.len > 0 && !schedule.fifo.is_empty());
        assert_eq!(schedule.next_at(), Some(base));
        // Nothing beyond `now` is released.
        let mut released = Vec::new();
        while let Some(item) = schedule.pop_due(base + Duration::from_millis(3)) {
            released.push(item.item);
        }
        assert_eq!(released, [0, 3, 1, 4]);
        while let Some(item) = schedule.pop_due(base + Duration::from_secs(1)) {
            released.push(item.item);
        }
        // Equal times keep the admission order.
        assert_eq!(released, [0, 3, 1, 4, 2, 6, 5, 7]);
        assert_eq!(schedule.next_at(), None);
    }

    /// Cost per datagram of the schedule against the binary heap it replaced, at 400,000
    /// datagrams per second (~4.5 Gbit/s) with ±5 ms jitter: 55 against 91 ns. Caches stay
    /// warm here; on the client's delivery thread, between decryption and decoding, the
    /// schedule's share fell from 17–18% to 13% (~0.15 µs per datagram).
    /// `cargo test --release -p transport --lib print_schedule_cost -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn print_schedule_cost() {
        struct HeapItem(Scheduled<Vec<u8>>);
        impl PartialEq for HeapItem {
            fn eq(&self, other: &Self) -> bool {
                self.0.key() == other.0.key()
            }
        }
        impl Eq for HeapItem {}
        impl PartialOrd for HeapItem {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }
        impl Ord for HeapItem {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                other.0.key().cmp(&self.0.key())
            }
        }
        let count = 2_000_000u64;
        let mut rng = StdRng::seed_from_u64(1);
        let base = Instant::now();
        let times: Vec<Instant> = (0..count)
            .map(|i| {
                base + Duration::from_nanos(i * 2500)
                    + Duration::from_micros(rng.random_range(20_000..=30_000))
            })
            .collect();
        let replay = |push: &mut dyn FnMut(Scheduled<Vec<u8>>),
                      pop: &mut dyn FnMut(Instant) -> usize| {
            let started = Instant::now();
            let mut released = 0;
            for (i, &at) in times.iter().enumerate() {
                push(Scheduled {
                    at,
                    sequence: i as u64,
                    len: 1400,
                    item: Vec::new(),
                });
                // Release what is due every 400 arrivals (1 ms).
                if i % 400 == 399 {
                    released += pop(base + Duration::from_nanos(i as u64 * 2500));
                }
            }
            released += pop(base + Duration::from_secs(3600));
            assert_eq!(released as u64, count);
            started.elapsed().as_nanos() as f64 / count as f64
        };
        let schedule = std::cell::RefCell::new(Schedule::new());
        let wheel_ns = replay(&mut |item| schedule.borrow_mut().push(item), &mut |now| {
            let mut schedule = schedule.borrow_mut();
            let mut n = 0;
            while schedule.pop_due(now).is_some() {
                n += 1;
            }
            n
        });
        let heap = std::cell::RefCell::new(std::collections::BinaryHeap::new());
        let heap_ns = replay(
            &mut |item| heap.borrow_mut().push(HeapItem(item)),
            &mut |now| {
                let mut heap = heap.borrow_mut();
                let mut n = 0;
                while heap.peek().is_some_and(|item| item.0.at <= now) {
                    heap.pop();
                    n += 1;
                }
                n
            },
        );
        println!(
            "per datagram: schedule (FIFO + wheel) {wheel_ns:.0} ns, binary heap {heap_ns:.0} ns"
        );
    }

    #[test]
    fn schedule_matches_a_sorted_reference_under_jitter_and_gaps() {
        // Arrivals every few microseconds with ±5 ms of jitter (mostly into the wheel), some
        // far behind the earliest waiting datagram (into the sorted `ready` slot), idle gaps of
        // seconds, and releases at advancing times: every release must be the earliest due
        // datagram by (time, sequence), as a full sort would give.
        let mut rng = StdRng::seed_from_u64(5);
        let base = Instant::now();
        let mut schedule = Schedule::new();
        let mut reference: Vec<(Instant, u64)> = Vec::new();
        let mut now = base;
        let mut sequence = 0u64;
        for round in 0..400 {
            if round % 100 == 99 {
                now += Duration::from_secs(3);
            }
            for _ in 0..rng.random_range(0..200) {
                now += Duration::from_micros(rng.random_range(0..8));
                let jitter = if rng.random_bool(0.02) {
                    -8000
                } else {
                    rng.random_range(-5000i64..=5000)
                };
                let at = now + Duration::from_micros((25_000 + jitter) as u64);
                schedule.push(Scheduled {
                    at,
                    sequence,
                    len: 1,
                    item: sequence,
                });
                reference.push((at, sequence));
                sequence += 1;
            }
            now += Duration::from_micros(rng.random_range(0..3000));
            reference.sort_unstable_by(|a, b| b.cmp(a));
            assert_eq!(schedule.next_at(), reference.last().map(|&(at, _)| at));
            while let Some(item) = schedule.pop_due(now) {
                let expected = reference.pop().expect("reference has it");
                assert_eq!((item.at, item.item), expected, "round {round}");
            }
            assert!(reference.last().is_none_or(|&(at, _)| at > now));
            assert_eq!(schedule.len(), reference.len());
        }
        while let Some(item) = schedule.pop_due(now + Duration::from_secs(60)) {
            reference.sort_unstable_by(|a, b| b.cmp(a));
            assert_eq!((item.at, item.item), reference.pop().unwrap());
        }
        assert!(reference.is_empty());
        // After the idle period the wheel started afresh instead of stepping through seconds
        // of empty slots.
        assert!(schedule.wheel.slots.len() < 1000);
    }

    #[test]
    fn corruption_flips_one_bit_in_the_configured_share_of_datagrams() {
        let mut link = Link::with_seed(
            LinkProfile {
                corrupt: 0.1,
                ..LinkProfile::default()
            },
            9,
        );
        let start = Instant::now();
        let mut corrupted = 0u64;
        for _ in 0..20_000 {
            link.admit(start, 1400).expect("lossless");
            if let Some(flip) = link.corruption(1400) {
                let mut data = vec![0u8; 1400];
                flip.apply(&mut data);
                let ones: u32 = data.iter().map(|byte| byte.count_ones()).sum();
                assert_eq!(ones, 1, "{flip:?}");
                corrupted += 1;
            }
        }
        assert_eq!(link.stats().corrupted, corrupted);
        assert!((1800..2200).contains(&corrupted), "{corrupted}");
        // Without corruption nothing is drawn: seeded links decide loss as before.
        let profile = LinkProfile::lossy(0.3);
        let (mut plain, mut with_check) = (
            Link::with_seed(profile.clone(), 4),
            Link::with_seed(profile, 4),
        );
        for _ in 0..1000 {
            let admitted = with_check.admit(start, 100);
            if admitted.is_some() {
                assert_eq!(with_check.corruption(100), None);
            }
            assert_eq!(plain.admit(start, 100).is_some(), admitted.is_some());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn corrupted_datagrams_are_delivered_changed() {
        let link = Link::shared(LinkProfile {
            corrupt: 1.0,
            ..LinkProfile::default()
        });
        let (tx, mut rx) = unbounded_channel();
        let line = DelayLine::spawn(link.clone(), move |data: Vec<u8>| {
            let _ = tx.send(data);
        });
        assert!(line.push_bytes(vec![0u8; 64]));
        // `push` cannot reach the bytes and leaves them alone.
        assert!(line.push(64, vec![0u8; 64]));
        let first = rx.recv().await.unwrap();
        let second = rx.recv().await.unwrap();
        assert_eq!(first.iter().map(|b| b.count_ones()).sum::<u32>(), 1);
        assert!(second.iter().all(|&b| b == 0));
        assert_eq!(link.lock().unwrap().stats().corrupted, 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn receive_buffer_drops_what_a_slow_receiver_cannot_take() {
        for (receive_buffer, delivered_count) in [(None, 100), (Some(1000), 10)] {
            let link = Link::shared(LinkProfile::default());
            let (tx, mut rx) = unbounded_channel();
            let (line, task) =
                DelayLine::spawn_with_task(link.clone(), receive_buffer, move |i: u32, _| {
                    let _ = tx.send(i);
                });
            // All 100 datagrams of 100 bytes are due before the receiver takes any of them
            // (the delivery task only runs once this task awaits).
            for i in 0..100 {
                assert!(line.push(100, i));
            }
            drop(line);
            task.await.unwrap();
            let mut delivered = Vec::new();
            while let Ok(i) = rx.try_recv() {
                delivered.push(i);
            }
            // A full buffer drops new arrivals; what it holds is delivered in order.
            assert_eq!(delivered, (0..delivered_count).collect::<Vec<u32>>());
            let stats = link.lock().unwrap().stats();
            assert_eq!(stats.receive_drops, u64::from(100 - delivered_count));
            assert_eq!(stats.delivered(), u64::from(delivered_count));
        }
    }
}
