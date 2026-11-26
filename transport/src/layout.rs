//! Partitioning of an object into source blocks.
//!
//! RFC 6330 limits an object to 256 source blocks (8-bit source block number). The transport
//! instead identifies blocks with a 32-bit `block_id` in its own (encrypted) packet prefix and
//! encodes every block as an independent RaptorQ source block with source block number 0. The
//! partitioning follows the RFC's `Partition[]` function: `Kt = ceil(F / T)` symbols are split
//! into `Z` blocks of `KL` or `KS = KL - 1` symbols, larger blocks first.

use anyhow::{Result, bail, ensure};
use raptorq::ObjectTransmissionInformation;
use serde::{Deserialize, Serialize};

/// K'_max of RFC 6330: the largest number of source symbols in one block.
pub const MAX_BLOCK_SYMBOLS: u32 = 56403;
/// Default target number of source symbols per block (~350 KB at the default symbol size).
/// Each block being encoded or decoded works through all of its symbols, and on an 8-core
/// machine with a 16 MB L3 cache, concurrent 1024-symbol blocks (1.4 MB) pushed the packet
/// threads' data out of the cache: every packet cost more, and an overloaded client collapsed
/// (5.3 → 3.0 Gbit/s). RaptorQ's work per byte is the same within 5% from 256 to 1024 symbols;
/// 256 gave 29–44% more goodput in the benchmark matrix, at the cost of more symbols beyond K
/// at high loss (6.1% against 1.5% at 10% loss). See doc/design.md, "Block size and the cache".
pub const DEFAULT_BLOCK_SYMBOLS: u32 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockLayout {
    pub object_size: u64,
    pub symbol_size: u16,
    pub num_blocks: u32,
    pub large_block_symbols: u32,
    pub small_block_symbols: u32,
    pub num_large_blocks: u32,
}

impl BlockLayout {
    /// Splits an object of `object_size` bytes into blocks of at most `target_block_symbols`
    /// symbols of `symbol_size` bytes.
    pub fn compute(
        object_size: u64,
        symbol_size: u16,
        target_block_symbols: u32,
    ) -> Result<BlockLayout> {
        ensure!(symbol_size >= 8, "symbol size must be at least 8 bytes");
        let target = target_block_symbols.clamp(1, MAX_BLOCK_SYMBOLS);
        let total_symbols = object_size.div_ceil(u64::from(symbol_size));
        if total_symbols == 0 {
            return Ok(BlockLayout {
                object_size,
                symbol_size,
                num_blocks: 0,
                large_block_symbols: 0,
                small_block_symbols: 0,
                num_large_blocks: 0,
            });
        }
        let num_blocks = total_symbols.div_ceil(u64::from(target));
        if num_blocks > u64::from(u32::MAX) {
            bail!("object too large: {num_blocks} blocks needed");
        }
        let large = total_symbols.div_ceil(num_blocks);
        let small = total_symbols / num_blocks;
        let num_large = total_symbols - small * num_blocks;
        let layout = BlockLayout {
            object_size,
            symbol_size,
            num_blocks: num_blocks as u32,
            large_block_symbols: large as u32,
            small_block_symbols: small as u32,
            num_large_blocks: num_large as u32,
        };
        layout.validate()?;
        Ok(layout)
    }

    /// Checks the internal consistency of a layout received from a peer.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.symbol_size >= 8,
            "symbol size must be at least 8 bytes"
        );
        let total_symbols = self.object_size.div_ceil(u64::from(self.symbol_size));
        if self.num_blocks == 0 {
            ensure!(total_symbols == 0, "non-empty object without blocks");
            return Ok(());
        }
        ensure!(
            (1..=MAX_BLOCK_SYMBOLS).contains(&self.large_block_symbols),
            "invalid block size"
        );
        ensure!(
            self.num_large_blocks <= self.num_blocks,
            "invalid large block count"
        );
        if self.num_large_blocks < self.num_blocks {
            ensure!(
                self.small_block_symbols >= 1
                    && self.small_block_symbols <= self.large_block_symbols
                    && self.large_block_symbols - self.small_block_symbols <= 1,
                "invalid small block size"
            );
        }
        let covered = u64::from(self.num_large_blocks) * u64::from(self.large_block_symbols)
            + u64::from(self.num_blocks - self.num_large_blocks)
                * u64::from(self.small_block_symbols);
        ensure!(
            covered == total_symbols,
            "block layout does not cover the object"
        );
        Ok(())
    }

    pub fn total_symbols(&self) -> u64 {
        self.object_size.div_ceil(u64::from(self.symbol_size))
    }

    /// Number of source symbols in `block`.
    pub fn block_symbols(&self, block: u32) -> u32 {
        debug_assert!(block < self.num_blocks);
        if block < self.num_large_blocks {
            self.large_block_symbols
        } else {
            self.small_block_symbols
        }
    }

    /// Index of the first symbol of `block` within the object.
    fn first_symbol(&self, block: u32) -> u64 {
        let large = u64::from(block.min(self.num_large_blocks));
        let small = u64::from(block.saturating_sub(self.num_large_blocks));
        large * u64::from(self.large_block_symbols) + small * u64::from(self.small_block_symbols)
    }

    /// Byte offset of `block` within the object.
    pub fn block_offset(&self, block: u32) -> u64 {
        self.first_symbol(block) * u64::from(self.symbol_size)
    }

    /// Number of object bytes in `block` (the last block may be shorter than its padded size).
    pub fn block_data_len(&self, block: u32) -> usize {
        let offset = self.block_offset(block);
        let padded = self.padded_block_len(block) as u64;
        (self.object_size - offset).min(padded) as usize
    }

    /// Size of `block` including zero padding, i.e. `K * T`.
    pub fn padded_block_len(&self, block: u32) -> usize {
        self.block_symbols(block) as usize * usize::from(self.symbol_size)
    }

    /// RaptorQ parameters used to encode or decode any block of this layout (one sub-block,
    /// alignment 1; the transfer length is irrelevant for single-block coding).
    pub fn block_oti(&self) -> ObjectTransmissionInformation {
        ObjectTransmissionInformation::new(0, self.symbol_size, 0, 1, 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_cover(layout: &BlockLayout) {
        let mut offset = 0u64;
        for block in 0..layout.num_blocks {
            assert_eq!(layout.block_offset(block), offset);
            assert!(layout.block_symbols(block) <= MAX_BLOCK_SYMBOLS);
            offset += layout.block_data_len(block) as u64;
        }
        assert_eq!(offset, layout.object_size);
    }

    #[test]
    fn layouts_cover_objects() {
        for (size, symbol, target) in [
            (0u64, 1352u16, 1024u32),
            (1, 1352, 1024),
            (1352, 1352, 1024),
            (1353, 1352, 1024),
            (10_000_000, 1352, 1024),
            (10_000_000, 1352, 1),
            (1 << 36, 1352, 4096),
            (999_999, 64, 56403),
            (123_456_789, 8, 100_000),
        ] {
            let layout = BlockLayout::compute(size, symbol, target).unwrap();
            layout.validate().unwrap();
            check_cover(&layout);
            if size > 0 {
                assert!(layout.large_block_symbols <= target.min(MAX_BLOCK_SYMBOLS));
            }
        }
    }

    #[test]
    fn many_blocks_exceed_rfc_limit() {
        let layout = BlockLayout::compute(1 << 40, 1352, 1024).unwrap();
        assert!(layout.num_blocks > 256);
        check_cover(&layout);
    }

    #[test]
    fn rejects_inconsistent_layouts() {
        let mut layout = BlockLayout::compute(1_000_000, 1000, 100).unwrap();
        layout.num_blocks += 1;
        assert!(layout.validate().is_err());
        let mut layout = BlockLayout::compute(1_000_000, 1000, 100).unwrap();
        layout.large_block_symbols = MAX_BLOCK_SYMBOLS + 1;
        assert!(layout.validate().is_err());
        let mut layout = BlockLayout::compute(1_000_000, 1000, 100).unwrap();
        layout.symbol_size = 0;
        assert!(layout.validate().is_err());
    }
}
