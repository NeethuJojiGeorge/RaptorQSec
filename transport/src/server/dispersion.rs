//! Spread of per-block losses relative to independent (binomial) loss.
//!
//! Tail margins are sized in standard deviations of a block's expected losses. Under
//! independent loss with probability `p`, a block sent as `n` symbols loses `n p` on average
//! with the binomial standard deviation `sqrt(n p (1 - p))`. Under bursty loss (outages) a
//! block either escapes or loses many symbols at once: the mean is the same, the spread is
//! several times larger, and margins sized for binomial loss fall short in most transfers.
//!
//! [`LossDispersion`] estimates the ratio of the actual to the binomial variance from bulk
//! blocks whose first budget has been reported. Blocks that decoded from their first budget
//! only reveal that they lost at most `n - K`; with the default bulk budgets (loss-compensated,
//! no margin) that is about the expected loss, so only losses *above* expectation are measured:
//! the estimate uses the upper semivariance, which for a normal distribution is half the
//! variance.

/// Observations before the estimate is used; until then losses are assumed binomial.
const MIN_OBSERVATIONS: u64 = 32;
/// Effective number of recent observations in the moving average.
const WINDOW: f64 = 256.0;
/// Losses beyond this many binomial standard deviations (e.g. a whole block lost in a long
/// outage) count as this many: no affordable margin covers them, and a single one would
/// otherwise dominate the estimate for hundreds of blocks.
const MAX_EXCESS: f64 = 20.0;

#[derive(Debug, Clone)]
pub struct LossDispersion {
    /// Moving average of `max(0, z)^2`, `z` = excess loss in binomial standard deviations.
    upper_semivariance: f64,
    observations: u64,
}

impl Default for LossDispersion {
    fn default() -> Self {
        LossDispersion::new()
    }
}

impl LossDispersion {
    pub fn new() -> LossDispersion {
        LossDispersion {
            upper_semivariance: 0.0,
            observations: 0,
        }
    }

    /// Records a block whose first budget of `sent` symbols has been reported with `received`
    /// distinct symbols, at estimated loss probability `loss`. Ignored while fewer than one
    /// lost symbol per block is expected (nothing to measure the spread against).
    pub fn observe(&mut self, sent: u64, received: u64, loss: f64) {
        let loss = loss.clamp(0.0, 0.9);
        let expected = sent as f64 * loss;
        if expected < 1.0 {
            return;
        }
        let deviation = (expected * (1.0 - loss)).sqrt();
        let lost = sent.saturating_sub(received) as f64;
        let excess = ((lost - expected) / deviation).clamp(0.0, MAX_EXCESS);
        self.add(excess * excess);
    }

    /// Records a block that decoded from its first budget: its losses were not above the
    /// expected number (see the module documentation).
    pub fn observe_decoded(&mut self, loss: f64) {
        if loss > 0.0 {
            self.add(0.0);
        }
    }

    fn add(&mut self, sample: f64) {
        self.observations += 1;
        let weight = (1.0 / self.observations as f64).max(1.0 / WINDOW);
        self.upper_semivariance += weight * (sample - self.upper_semivariance);
    }

    /// Variance of per-block losses relative to binomial, at least 1 (1 until enough blocks
    /// have been observed).
    pub fn factor(&self) -> f64 {
        if self.observations < MIN_OBSERVATIONS {
            return 1.0;
        }
        (2.0 * self.upper_semivariance).max(1.0)
    }

    pub fn observations(&self) -> u64 {
        self.observations
    }
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    use super::*;

    const K: u64 = 1024;

    /// First budget of a bulk block: loss-compensated, no margin.
    fn budget(loss: f64) -> u64 {
        (K as f64 / (1.0 - loss)).ceil() as u64
    }

    /// Feeds `blocks` blocks whose loss counts come from `lose`, as the sender sees them.
    fn run(loss: f64, blocks: usize, mut lose: impl FnMut() -> u64) -> f64 {
        let mut dispersion = LossDispersion::new();
        let sent = budget(loss);
        for _ in 0..blocks {
            let received = sent - lose().min(sent);
            if received >= K {
                dispersion.observe_decoded(loss);
            } else {
                dispersion.observe(sent, received, loss);
            }
        }
        dispersion.factor()
    }

    #[test]
    fn independent_loss_is_binomial() {
        let mut rng = StdRng::seed_from_u64(1);
        for loss in [0.02, 0.1] {
            let sent = budget(loss);
            let factor = run(loss, 4000, || {
                (0..sent).filter(|_| rng.random_bool(loss)).count() as u64
            });
            assert!((0.7..1.4).contains(&factor), "loss {loss}: factor {factor}");
        }
    }

    #[test]
    fn outages_are_overdispersed() {
        // 2% loss in outages of ~34 symbols per block, ~0.66 outages per block on average
        // (1 ms outages at ~3 Gbit/s spread over 8 interleaved blocks).
        let mut rng = StdRng::seed_from_u64(2);
        let factor = run(0.02, 4000, || {
            let mut outages = 0;
            while rng.random_bool(0.4) {
                outages += 1;
            }
            outages * 34
        });
        assert!(factor > 15.0, "factor {factor}");
    }

    #[test]
    fn needs_observations_and_expected_losses() {
        let mut dispersion = LossDispersion::new();
        for _ in 0..MIN_OBSERVATIONS - 1 {
            dispersion.observe(1045, 900, 0.02);
        }
        assert_eq!(dispersion.factor(), 1.0);
        dispersion.observe(1045, 900, 0.02);
        assert!(dispersion.factor() > 1.0);
        // No expected losses: nothing to compare against.
        let mut lossless = LossDispersion::new();
        for _ in 0..100 {
            lossless.observe(1024, 1000, 0.0);
            lossless.observe_decoded(0.0);
        }
        assert_eq!(lossless.observations(), 0);
    }

    #[test]
    fn single_huge_losses_are_capped() {
        let mut dispersion = LossDispersion::new();
        for _ in 0..255 {
            dispersion.observe_decoded(0.02);
        }
        dispersion.observe(1045, 0, 0.02);
        // One whole block lost counts as 20 sigma: 2 * 400 / 256 ~ 3.1.
        assert!(dispersion.factor() < 4.0, "factor {}", dispersion.factor());
    }
}
