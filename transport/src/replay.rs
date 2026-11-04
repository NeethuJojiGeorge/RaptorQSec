//! Sliding-window replay protection for data-channel packet numbers (as in IPsec/DTLS).

/// Reordering tolerance in packets: about 250 ms at 250k packets/s, so jittery paths do not
/// turn late (but authentic) packets into losses.
const WINDOW_BITS: u64 = 65536;
const WORDS: usize = (WINDOW_BITS / 64) as usize;

/// Tracks recently accepted packet numbers.
///
/// Usage: call [`check`](Self::check) before decrypting and [`accept`](Self::accept) only after
/// the packet authenticated, so forged packets cannot advance the window.
pub struct ReplayWindow {
    highest: Option<u64>,
    bitmap: [u64; WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> ReplayWindow {
        ReplayWindow {
            highest: None,
            bitmap: [0; WORDS],
        }
    }

    fn bit(pn: u64) -> (usize, u64) {
        let index = pn % WINDOW_BITS;
        ((index / 64) as usize, 1u64 << (index % 64))
    }

    /// Returns `true` if `pn` has not been seen and is not too old.
    pub fn check(&self, pn: u64) -> bool {
        match self.highest {
            None => true,
            Some(highest) if pn > highest => true,
            Some(highest) if highest - pn >= WINDOW_BITS => false,
            Some(_) => {
                let (word, mask) = Self::bit(pn);
                self.bitmap[word] & mask == 0
            }
        }
    }

    /// Records `pn` as received. Must only be called if [`check`](Self::check) returned `true`.
    pub fn accept(&mut self, pn: u64) {
        match self.highest {
            Some(highest) if pn <= highest => {}
            Some(highest) if pn - highest < WINDOW_BITS => {
                for cleared in highest + 1..pn {
                    let (word, mask) = Self::bit(cleared);
                    self.bitmap[word] &= !mask;
                }
                self.highest = Some(pn);
                let (word, mask) = Self::bit(pn);
                self.bitmap[word] &= !mask;
            }
            _ => {
                self.bitmap = [0; WORDS];
                self.highest = Some(pn);
            }
        }
        let (word, mask) = Self::bit(pn);
        self.bitmap[word] |= mask;
    }

    /// Highest accepted packet number.
    pub fn highest(&self) -> Option<u64> {
        self.highest
    }

    /// Number of accepted packet numbers in `from..=highest`; `from` must lie inside the
    /// window (`highest - from < WINDOW_BITS`).
    pub fn count_from(&self, from: u64) -> u64 {
        let Some(highest) = self.highest else {
            return 0;
        };
        if from > highest {
            return 0;
        }
        debug_assert!(
            highest - from < WINDOW_BITS,
            "range outside the replay window"
        );
        (from..=highest)
            .filter(|&pn| {
                let (word, mask) = Self::bit(pn);
                self.bitmap[word] & mask != 0
            })
            .count() as u64
    }

    /// Size of the window in packet numbers.
    pub fn window() -> u64 {
        WINDOW_BITS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_new_rejects_duplicates_and_old() {
        let mut window = ReplayWindow::new();
        for pn in [5u64, 3, 10, 4, 9] {
            assert!(window.check(pn));
            window.accept(pn);
        }
        for pn in [5u64, 3, 10, 4, 9] {
            assert!(!window.check(pn));
        }
        assert!(window.check(6));
        assert!(window.check(11));
        assert_eq!(window.highest(), Some(10));

        window.accept(10 + WINDOW_BITS);
        assert!(!window.check(10));
        assert!(!window.check(5));
        assert!(window.check(11 + 1));
        assert!(!window.check(10 + WINDOW_BITS));

        window.accept(1_000_000);
        assert!(!window.check(1_000_000 - WINDOW_BITS));
        assert!(window.check(1_000_000 - WINDOW_BITS + 1));
    }

    #[test]
    fn counts_accepted_packets_in_a_range() {
        let mut window = ReplayWindow::new();
        assert_eq!(window.count_from(0), 0);
        for pn in [1u64, 2, 4, 7, 8, 9] {
            window.accept(pn);
        }
        assert_eq!(window.count_from(0), 6);
        assert_eq!(window.count_from(3), 4);
        assert_eq!(window.count_from(8), 2);
        assert_eq!(window.count_from(10), 0);
        window.accept(WINDOW_BITS + 3);
        assert_eq!(window.count_from(10), 1);
    }

    #[test]
    fn wrapping_bitmap_slots_are_cleared() {
        let mut window = ReplayWindow::new();
        window.accept(0);
        window.accept(WINDOW_BITS - 1);
        // Advancing by a partial window must clear slots reused by new packet numbers.
        window.accept(WINDOW_BITS + 10);
        for pn in WINDOW_BITS..WINDOW_BITS + 10 {
            assert!(window.check(pn), "pn {pn} should be fresh");
        }
        assert!(!window.check(WINDOW_BITS - 1));
    }
}
