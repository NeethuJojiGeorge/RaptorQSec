//! Keyed small-domain pseudo-random permutations (PRPs) that decide the order in which
//! encoding symbol IDs (ESIs) are transmitted.
//!
//! The construction is an alternating (possibly unbalanced) Feistel network over the smallest
//! bit domain `2^b >= n`, with AES-256 as the round function (the same structure as NIST FF1 for
//! radix 2), followed by cycle walking to restrict the permutation to `[0, n)`. Every round
//! function input binds the round index, the domain size and a tweak, so permutations for
//! different blocks, transfers or symbol kinds are independent.
//!
//! Only the sender evaluates these permutations; ESIs travel encrypted inside the AEAD payload,
//! so an on-path observer can neither read them nor predict them from the (cleartext) packet
//! number.

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};

/// Default number of Feistel rounds. FF1 uses 10; we use 12 for extra margin.
pub const DEFAULT_ROUNDS: u8 = 12;

/// ESIs are 24-bit values, as in RFC 6330.
pub const ESI_BITS: u32 = 24;
/// Number of distinct ESIs per source block.
pub const ESI_SPACE: u32 = 1 << ESI_BITS;

const KIND_SOURCE: u8 = b'S';
const KIND_REPAIR: u8 = b'R';
const BATCH: usize = 32;

/// Domain-separation input for a permutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tweak {
    pub transfer_id: u32,
    pub block_id: u32,
    pub kind: u8,
}

/// A permutation of `[0, size)` selected by a [`Tweak`]; evaluated with a [`FeistelPrp`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permutation {
    tweak: Tweak,
    size: u32,
    left_bits: u32,
    right_bits: u32,
}

impl Permutation {
    pub fn new(tweak: Tweak, size: u32) -> Permutation {
        assert!(size >= 1, "permutation domain must not be empty");
        let bits = if size <= 4 {
            2
        } else {
            32 - (size - 1).leading_zeros()
        };
        let left_bits = bits / 2;
        Permutation {
            tweak,
            size,
            left_bits,
            right_bits: bits - left_bits,
        }
    }

    pub fn size(&self) -> u32 {
        self.size
    }

    pub fn tweak(&self) -> Tweak {
        self.tweak
    }
}

fn mask(bits: u32) -> u32 {
    if bits >= 32 {
        u32::MAX
    } else {
        (1u32 << bits) - 1
    }
}

/// Keyed Feistel PRP family.
pub struct FeistelPrp {
    cipher: Aes256,
    rounds: u8,
}

impl FeistelPrp {
    /// Creates a PRP family keyed with a 256-bit secret. `rounds` must be even and at least 4.
    pub fn new(key: &[u8; 32], rounds: u8) -> FeistelPrp {
        assert!(
            rounds >= 4 && rounds.is_multiple_of(2),
            "Feistel rounds must be even and >= 4"
        );
        FeistelPrp {
            cipher: Aes256::new(GenericArray::from_slice(key)),
            rounds,
        }
    }

    pub fn rounds(&self) -> u8 {
        self.rounds
    }

    fn round_input(perm: &Permutation, round: u8, half: u32) -> aes::Block {
        let mut block = aes::Block::default();
        block[0] = round;
        block[1] = perm.tweak.kind;
        block[2..6].copy_from_slice(&perm.size.to_be_bytes());
        block[6..10].copy_from_slice(&perm.tweak.transfer_id.to_be_bytes());
        block[10..14].copy_from_slice(&perm.tweak.block_id.to_be_bytes());
        // Halves are at most 16 bits wide because the domain is at most 32 bits.
        block[14..16].copy_from_slice(&(half as u16).to_be_bytes());
        block
    }

    fn round_output(block: &aes::Block, bits: u32) -> u32 {
        u32::from(u16::from_be_bytes([block[0], block[1]])) & mask(bits)
    }

    fn round_function(&self, perm: &Permutation, round: u8, half: u32, out_bits: u32) -> u32 {
        let mut block = Self::round_input(perm, round, half);
        self.cipher.encrypt_block(&mut block);
        Self::round_output(&block, out_bits)
    }

    /// One pass of the Feistel network over `[0, 2^bits)`.
    fn encrypt_domain(&self, perm: &Permutation, x: u32) -> u32 {
        let (u, v) = (perm.left_bits, perm.right_bits);
        let mut a = x >> v;
        let mut b = x & mask(v);
        for round in 0..self.rounds {
            let m = if round % 2 == 0 { u } else { v };
            let c = a ^ self.round_function(perm, round, b, m);
            a = b;
            b = c;
        }
        (a << v) | b
    }

    fn decrypt_domain(&self, perm: &Permutation, y: u32) -> u32 {
        let (u, v) = (perm.left_bits, perm.right_bits);
        let mut a = y >> v;
        let mut b = y & mask(v);
        for round in (0..self.rounds).rev() {
            let m = if round % 2 == 0 { u } else { v };
            let prev_b = a;
            let prev_a = b ^ self.round_function(perm, round, prev_b, m);
            a = prev_a;
            b = prev_b;
        }
        (a << v) | b
    }

    /// Feistel pass over up to `BATCH` values in lock-step so AES blocks are pipelined.
    fn encrypt_domain_batch(&self, perm: &Permutation, values: &mut [u32]) {
        debug_assert!(values.len() <= BATCH);
        let n = values.len();
        let (u, v) = (perm.left_bits, perm.right_bits);
        let mut a = [0u32; BATCH];
        let mut b = [0u32; BATCH];
        for i in 0..n {
            a[i] = values[i] >> v;
            b[i] = values[i] & mask(v);
        }
        let mut blocks = [aes::Block::default(); BATCH];
        for round in 0..self.rounds {
            let m = if round % 2 == 0 { u } else { v };
            for i in 0..n {
                blocks[i] = Self::round_input(perm, round, b[i]);
            }
            self.cipher.encrypt_blocks(&mut blocks[..n]);
            for i in 0..n {
                let c = a[i] ^ Self::round_output(&blocks[i], m);
                a[i] = b[i];
                b[i] = c;
            }
        }
        for i in 0..n {
            values[i] = (a[i] << v) | b[i];
        }
    }

    /// Maps `x` in `[0, size)` to its image under the permutation.
    pub fn permute(&self, perm: &Permutation, x: u32) -> u32 {
        assert!(x < perm.size, "value outside permutation domain");
        if perm.size == 1 {
            return 0;
        }
        let mut y = self.encrypt_domain(perm, x);
        while y >= perm.size {
            y = self.encrypt_domain(perm, y);
        }
        y
    }

    /// Inverse of [`permute`](Self::permute).
    pub fn unpermute(&self, perm: &Permutation, y: u32) -> u32 {
        assert!(y < perm.size, "value outside permutation domain");
        if perm.size == 1 {
            return 0;
        }
        let mut x = self.decrypt_domain(perm, y);
        while x >= perm.size {
            x = self.decrypt_domain(perm, x);
        }
        x
    }

    /// Applies [`permute`](Self::permute) to every element of `values` in place.
    pub fn permute_batch(&self, perm: &Permutation, values: &mut [u32]) {
        assert!(
            values.iter().all(|&v| v < perm.size),
            "value outside permutation domain"
        );
        if perm.size == 1 {
            values.fill(0);
            return;
        }
        for chunk in values.chunks_mut(BATCH) {
            self.encrypt_domain_batch(perm, chunk);
            // Cycle walking: rare for the repair domain, at most ~50% for source domains.
            for value in chunk.iter_mut() {
                while *value >= perm.size {
                    *value = self.encrypt_domain(perm, *value);
                }
            }
        }
    }
}

/// Transmission order of the ESIs of one source block.
///
/// Sequence numbers `0..K` map to a keyed permutation of the source ESIs `[0, K)`. Sequence
/// numbers `>= K` map to a keyed permutation of the repair ESIs `[K, 2^24)`; once all repair
/// ESIs have been used the repair order repeats, so source symbols are never resent.
#[derive(Clone, Copy, Debug)]
pub struct SymbolOrder {
    source: Permutation,
    repair: Permutation,
    source_symbols: u32,
}

impl SymbolOrder {
    pub fn new(transfer_id: u32, block_id: u32, source_symbols: u32) -> SymbolOrder {
        assert!(
            (1..ESI_SPACE).contains(&source_symbols),
            "invalid source symbol count"
        );
        let tweak = |kind| Tweak {
            transfer_id,
            block_id,
            kind,
        };
        SymbolOrder {
            source: Permutation::new(tweak(KIND_SOURCE), source_symbols),
            repair: Permutation::new(tweak(KIND_REPAIR), ESI_SPACE - source_symbols),
            source_symbols,
        }
    }

    pub fn source_symbols(&self) -> u32 {
        self.source_symbols
    }

    /// Number of distinct repair ESIs before the repair order wraps around.
    pub fn repair_space(&self) -> u32 {
        ESI_SPACE - self.source_symbols
    }

    /// ESI at sequence number `seq` without the permutation (`insecure-bench` only).
    fn natural_esi(&self, seq: u64) -> u32 {
        let k = u64::from(self.source_symbols);
        if seq < k {
            seq as u32
        } else {
            self.source_symbols + ((seq - k) % u64::from(self.repair_space())) as u32
        }
    }

    /// ESI transmitted at sequence number `seq`.
    pub fn esi(&self, prp: &FeistelPrp, seq: u64) -> u32 {
        if super::insecure::permutation_disabled() {
            return self.natural_esi(seq);
        }
        let k = u64::from(self.source_symbols);
        if seq < k {
            prp.permute(&self.source, seq as u32)
        } else {
            let index = ((seq - k) % u64::from(self.repair_space())) as u32;
            self.source_symbols + prp.permute(&self.repair, index)
        }
    }

    /// Fills `out` with the ESIs for sequence numbers `seq, seq + 1, ...`.
    pub fn fill(&self, prp: &FeistelPrp, seq: u64, out: &mut [u32]) {
        if super::insecure::permutation_disabled() {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = self.natural_esi(seq + i as u64);
            }
            return;
        }
        let k = u64::from(self.source_symbols);
        let repair_space = u64::from(self.repair_space());
        let mut i = 0;
        while i < out.len() {
            let s = seq + i as u64;
            if s < k {
                let n = (out.len() - i).min((k - s) as usize);
                for (j, slot) in out[i..i + n].iter_mut().enumerate() {
                    *slot = (s + j as u64) as u32;
                }
                prp.permute_batch(&self.source, &mut out[i..i + n]);
                i += n;
            } else {
                let index = (s - k) % repair_space;
                let n = (out.len() - i).min((repair_space - index) as usize);
                for (j, slot) in out[i..i + n].iter_mut().enumerate() {
                    *slot = (index + j as u64) as u32;
                }
                prp.permute_batch(&self.repair, &mut out[i..i + n]);
                for slot in &mut out[i..i + n] {
                    *slot += self.source_symbols;
                }
                i += n;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn prp() -> FeistelPrp {
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = i as u8 * 7 + 3;
        }
        FeistelPrp::new(&key, DEFAULT_ROUNDS)
    }

    fn tweak(block_id: u32) -> Tweak {
        Tweak {
            transfer_id: 1,
            block_id,
            kind: KIND_REPAIR,
        }
    }

    fn assert_bijection(prp: &FeistelPrp, perm: &Permutation) {
        let size = perm.size();
        let mut seen = vec![false; size as usize];
        for x in 0..size {
            let y = prp.permute(perm, x);
            assert!(y < size);
            assert!(!seen[y as usize], "collision in domain {size}");
            seen[y as usize] = true;
            assert_eq!(prp.unpermute(perm, y), x);
        }
    }

    #[test]
    fn small_domains_are_bijections() {
        let prp = prp();
        for size in 1..=300 {
            assert_bijection(&prp, &Permutation::new(tweak(size), size));
        }
        for size in [1000, 1023, 1024, 1025, 4096, 4097, 56403, 65537] {
            assert_bijection(&prp, &Permutation::new(tweak(size), size));
        }
    }

    #[test]
    fn batch_matches_single() {
        let prp = prp();
        for size in [1, 2, 3, 17, 1000, ESI_SPACE - 1024] {
            let perm = Permutation::new(tweak(9), size);
            let mut values: Vec<u32> = (0..size.min(100)).collect();
            let expected: Vec<u32> = values.iter().map(|&x| prp.permute(&perm, x)).collect();
            prp.permute_batch(&perm, &mut values);
            assert_eq!(values, expected);
        }
    }

    #[test]
    fn tweaks_and_keys_separate_permutations() {
        let prp = prp();
        let a = Permutation::new(tweak(1), 1000);
        let b = Permutation::new(tweak(2), 1000);
        let pa: Vec<u32> = (0..1000).map(|x| prp.permute(&a, x)).collect();
        let pb: Vec<u32> = (0..1000).map(|x| prp.permute(&b, x)).collect();
        assert_ne!(pa, pb);

        let other = FeistelPrp::new(&[0x42; 32], DEFAULT_ROUNDS);
        let pc: Vec<u32> = (0..1000).map(|x| other.permute(&a, x)).collect();
        assert_ne!(pa, pc);

        // A keyed permutation must not be (close to) the identity.
        let fixed_points = pa
            .iter()
            .enumerate()
            .filter(|(i, v)| *i as u32 == **v)
            .count();
        assert!(fixed_points < 20, "too many fixed points: {fixed_points}");
    }

    #[test]
    fn symbol_order_sends_sources_once_then_distinct_repairs() {
        let prp = prp();
        let k = 1000;
        let order = SymbolOrder::new(3, 4, k);

        let mut esis = vec![0u32; k as usize + 50_000];
        order.fill(&prp, 0, &mut esis);

        let mut sources: Vec<u32> = esis[..k as usize].to_vec();
        sources.sort_unstable();
        assert_eq!(sources, (0..k).collect::<Vec<_>>());

        let repairs = &esis[k as usize..];
        assert!(repairs.iter().all(|&e| (k..ESI_SPACE).contains(&e)));
        let unique: HashSet<u32> = repairs.iter().copied().collect();
        assert_eq!(unique.len(), repairs.len());

        // Single-value evaluation agrees with batched evaluation.
        for seq in [0u64, 1, 999, 1000, 1001, 30_000] {
            assert_eq!(order.esi(&prp, seq), esis[seq as usize]);
        }
    }

    #[test]
    fn symbol_order_wraps_within_repair_space() {
        let prp = prp();
        let k = 10;
        let order = SymbolOrder::new(0, 0, k);
        let wrap = u64::from(k) + u64::from(order.repair_space());
        for offset in 0..5u64 {
            assert_eq!(
                order.esi(&prp, wrap + offset),
                order.esi(&prp, u64::from(k) + offset)
            );
            assert!(order.esi(&prp, wrap + offset) >= k);
        }
        let mut batch = vec![0u32; 8];
        order.fill(&prp, wrap - 4, &mut batch);
        for (i, esi) in batch.iter().enumerate() {
            assert_eq!(*esi, order.esi(&prp, wrap - 4 + i as u64));
        }
    }

    #[test]
    #[ignore = "exhaustive check over the full 24-bit repair domain (slow in debug builds)"]
    fn full_repair_domain_is_bijection() {
        let prp = prp();
        let perm = Permutation::new(tweak(7), ESI_SPACE - 1000);
        let mut values: Vec<u32> = (0..perm.size()).collect();
        prp.permute_batch(&perm, &mut values);
        let mut seen = vec![false; perm.size() as usize];
        for v in values {
            assert!(!seen[v as usize]);
            seen[v as usize] = true;
        }
    }
}
