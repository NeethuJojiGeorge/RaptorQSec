//! Benchmark-only switches that turn off parts of the data-channel protection, to measure what
//! each costs (`transport bench --insecure-no-aead --insecure-no-permutation`).
//!
//! They exist only with the `insecure-bench` cargo feature. Without it both switches are the
//! constant `false` and the checks compile away, so normal builds have no unprotected path.
//! Never enable the feature in builds that carry real traffic: without the AEAD, symbols,
//! block IDs and ESIs travel in clear text and nothing is authenticated; without the
//! permutation, the transmission order is predictable.
//!
//! The switches are process-wide, so they apply to both ends of `transport bench`, which runs
//! the server and the client in one process.

#[cfg(feature = "insecure-bench")]
mod switches {
    use std::sync::atomic::{AtomicBool, Ordering};

    static NO_AEAD: AtomicBool = AtomicBool::new(false);
    static NO_PERMUTATION: AtomicBool = AtomicBool::new(false);

    /// Disables the packet AEAD (packets are sent in clear text with a zero tag, and opening
    /// only strips the tag) and/or the keyed ESI permutation (ESIs in natural order).
    pub fn configure(no_aead: bool, no_permutation: bool) {
        NO_AEAD.store(no_aead, Ordering::Relaxed);
        NO_PERMUTATION.store(no_permutation, Ordering::Relaxed);
    }

    #[inline]
    pub fn aead_disabled() -> bool {
        NO_AEAD.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn permutation_disabled() -> bool {
        NO_PERMUTATION.load(Ordering::Relaxed)
    }
}

#[cfg(not(feature = "insecure-bench"))]
mod switches {
    #[inline(always)]
    pub const fn aead_disabled() -> bool {
        false
    }

    #[inline(always)]
    pub const fn permutation_disabled() -> bool {
        false
    }
}

pub use switches::*;
