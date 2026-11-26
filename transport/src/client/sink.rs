//! Destinations for decoded blocks.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::util::{read_exact_at, write_all_at};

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

    /// Whether `read_back` returns written data (the sink keeps it).
    fn can_read_back(&self) -> bool {
        false
    }

    /// Fills `buf` with the bytes written at `offset`, if the sink keeps them: lets the receiver
    /// hash blocks in object order without keeping copies of those decoded out of order.
    fn read_back(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this output keeps no data to read back",
        ))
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

    fn can_read_back(&self) -> bool {
        true
    }

    fn read_back(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let data = self.data.lock().unwrap();
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let source = data
            .get(start..start.saturating_add(buf.len()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "beyond the object"))?;
        buf.copy_from_slice(source);
        Ok(())
    }
}

pub struct FileSink {
    file: File,
}

impl FileSink {
    pub fn create(path: &Path, size: u64) -> io::Result<FileSink> {
        let file = OpenOptions::new()
            .read(true)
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

    fn can_read_back(&self) -> bool {
        true
    }

    fn read_back(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        // Written moments ago: normally served from the page cache.
        read_exact_at(&self.file, buf, offset)
    }
}

pub struct DiscardSink;

impl BlockSink for DiscardSink {
    fn write_block(&self, _offset: u64, _data: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_and_memory_sinks_read_back_what_was_written() {
        let path = std::env::temp_dir().join(format!("rqt-sink-{}.bin", std::process::id()));
        let file = FileSink::create(&path, 100).unwrap();
        let memory = MemorySink::new(100).unwrap();
        for sink in [&file as &dyn BlockSink, &memory] {
            assert!(sink.can_read_back());
            sink.write_block(40, b"block data").unwrap();
            let mut buf = [0u8; 10];
            sink.read_back(40, &mut buf).unwrap();
            assert_eq!(&buf, b"block data");
            assert!(sink.read_back(95, &mut buf).is_err());
        }
        assert!(!DiscardSink.can_read_back());
        drop(file);
        let _ = std::fs::remove_file(&path);
    }
}
