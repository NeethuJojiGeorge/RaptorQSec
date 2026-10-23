//! Destinations for decoded blocks.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::util::write_all_at;

/// Where a fetched object is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Collect the object in memory and return it in the fetch report.
    Memory,
    /// Write the object to a file (created or truncated).
    File(PathBuf),
    /// Drop the data after verification (useful for benchmarks with `random:` objects).
    Discard,
}

/// Receives decoded blocks, possibly concurrently and out of order.
pub trait BlockSink: Send + Sync {
    fn write_block(&self, offset: u64, data: &[u8]) -> io::Result<()>;

    fn finish(&self) -> io::Result<()> {
        Ok(())
    }

    /// Returns the collected object for in-memory sinks.
    fn take_data(&self) -> Option<Vec<u8>> {
        None
    }
}

pub struct MemorySink {
    data: Mutex<Vec<u8>>,
}

impl MemorySink {
    pub fn new(size: u64) -> io::Result<MemorySink> {
        let size = usize::try_from(size)
            .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "object too large"))?;
        Ok(MemorySink {
            data: Mutex::new(vec![0u8; size]),
        })
    }
}

impl BlockSink for MemorySink {
    fn write_block(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let start = offset as usize;
        self.data.lock().unwrap()[start..start + data.len()].copy_from_slice(data);
        Ok(())
    }

    fn take_data(&self) -> Option<Vec<u8>> {
        Some(std::mem::take(&mut *self.data.lock().unwrap()))
    }
}

pub struct FileSink {
    file: File,
}

impl FileSink {
    pub fn create(path: &Path, size: u64) -> io::Result<FileSink> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.set_len(size)?;
        Ok(FileSink { file })
    }
}

impl BlockSink for FileSink {
    fn write_block(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        write_all_at(&self.file, data, offset)
    }

    fn finish(&self) -> io::Result<()> {
        self.file.sync_data()
    }
}

pub struct DiscardSink;

impl BlockSink for DiscardSink {
    fn write_block(&self, _offset: u64, _data: &[u8]) -> io::Result<()> {
        Ok(())
    }
}
