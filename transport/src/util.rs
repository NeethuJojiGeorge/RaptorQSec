//! Small helpers shared across the crate: human-friendly size/rate parsing and positional file IO.

use std::fs::File;
use std::io;
use std::time::Duration;

use anyhow::{Context, Result, bail};

/// Parses a byte size such as `1024`, `64K`, `10MiB`, `1.5G`.
///
/// Suffixes `K`, `M`, `G`, `T` (optionally followed by `i`, `B` or `iB`) are binary multiples
/// (powers of 1024).
pub fn parse_size(text: &str) -> Result<u64> {
    let (number, multiplier) = split_suffix(text, 1024.0)?;
    let value = number * multiplier;
    if !(0.0..=(u64::MAX as f64)).contains(&value) {
        bail!("size out of range: {text}");
    }
    Ok(value.round() as u64)
}

/// Parses a bit rate in bits per second such as `500M`, `1G`, `2.5Gbps`, `100k`.
///
/// Suffixes are decimal multiples (powers of 1000), as is customary for link rates.
pub fn parse_rate(text: &str) -> Result<u64> {
    let trimmed = text
        .trim()
        .trim_end_matches("bps")
        .trim_end_matches("bit/s")
        .trim_end_matches("b/s");
    let (number, multiplier) = split_suffix(trimmed, 1000.0)?;
    let value = number * multiplier;
    if !(1.0..=(u64::MAX as f64)).contains(&value) {
        bail!("rate out of range: {text}");
    }
    Ok(value.round() as u64)
}

fn split_suffix(text: &str, base: f64) -> Result<(f64, f64)> {
    let text = text.trim();
    let digits_end = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let (number, suffix) = text.split_at(digits_end);
    let number: f64 = number
        .parse()
        .with_context(|| format!("invalid number in {text:?}"))?;
    let suffix = suffix.trim();
    let suffix = suffix
        .strip_suffix("iB")
        .or_else(|| suffix.strip_suffix('B'))
        .or_else(|| suffix.strip_suffix('i'))
        .unwrap_or(suffix);
    let exponent = match suffix.to_ascii_uppercase().as_str() {
        "" => 0,
        "K" => 1,
        "M" => 2,
        "G" => 3,
        "T" => 4,
        other => bail!("unknown unit suffix {other:?} in {text:?}"),
    };
    Ok((number, base.powi(exponent)))
}

/// Parses a duration such as `25ms`, `1.5s`, `500us` or `0`. A bare number is milliseconds.
pub fn parse_duration(text: &str) -> Result<Duration> {
    let text = text.trim();
    let digits_end = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(digits_end);
    let number: f64 = number
        .parse()
        .with_context(|| format!("invalid number in duration {text:?}"))?;
    let seconds = match unit.trim() {
        "" | "ms" => number / 1e3,
        "s" => number,
        "us" | "µs" => number / 1e6,
        "ns" => number / 1e9,
        other => bail!("unknown duration unit {other:?} in {text:?} (use s, ms, us or ns)"),
    };
    Duration::try_from_secs_f64(seconds).with_context(|| format!("duration out of range: {text}"))
}

/// Formats a duration for humans, e.g. `25 ms`, `1.5 s`, `250 µs`.
pub fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs_f64();
    let (value, unit) = if seconds >= 1.0 {
        (seconds, "s")
    } else if seconds >= 1e-3 || seconds == 0.0 {
        (seconds * 1e3, "ms")
    } else {
        (seconds * 1e6, "µs")
    };
    let text = format!("{value:.3}");
    let text = text.trim_end_matches('0').trim_end_matches('.');
    format!("{text} {unit}")
}

/// Formats a bit rate for humans, e.g. `1.23 Gbit/s`.
pub fn format_rate(bits_per_second: f64) -> String {
    const UNITS: [&str; 5] = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];
    let mut value = bits_per_second;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}

/// Formats a byte count for humans, e.g. `1.50 MiB`.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Reads exactly `buf.len()` bytes at `offset` without moving a shared cursor, so a single
/// `File` can be read concurrently from several threads.
pub fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        let read = positional_read(file, buf, offset)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file shorter than expected",
            ));
        }
        buf = &mut buf[read..];
        offset += read as u64;
    }
    Ok(())
}

/// Writes all of `buf` at `offset` without moving a shared cursor.
pub fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        let written = positional_write(file, buf, offset)?;
        if written == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "failed to write"));
        }
        buf = &buf[written..];
        offset += written as u64;
    }
    Ok(())
}

#[cfg(unix)]
fn positional_read(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

#[cfg(windows)]
fn positional_read(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

#[cfg(unix)]
fn positional_write(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::write_at(file, buf, offset)
}

#[cfg(windows)]
fn positional_write(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_write(file, buf, offset)
}

/// Aborts a background task when dropped.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Compares two byte strings in time independent of their contents.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// CPU time, context switches and page faults of the calling thread so far (Linux only), for
/// diagnostics: a thread that is slow while busy either computes slowly (CPU time close to its
/// busy time) or waits (CPU time well below it: locks, page faults, preemption).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadUsage {
    pub cpu: Duration,
    /// Switches away while waiting (sleeping, blocked on a lock or I/O).
    pub voluntary_switches: u64,
    /// Switches away because the scheduler preempted it.
    pub involuntary_switches: u64,
    pub minor_faults: u64,
}

impl ThreadUsage {
    /// The calling thread's usage so far (`None` other than on Linux).
    pub fn now() -> Option<ThreadUsage> {
        #[cfg(target_os = "linux")]
        {
            let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
            // SAFETY: getrusage writes one `rusage` through the pointer, which is valid for
            // that; the value is only read when the call succeeded.
            let usage = unsafe {
                if libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()) != 0 {
                    return None;
                }
                usage.assume_init()
            };
            let time = |t: libc::timeval| {
                Duration::from_secs(t.tv_sec.max(0) as u64)
                    + Duration::from_micros(t.tv_usec.max(0) as u64)
            };
            Some(ThreadUsage {
                cpu: time(usage.ru_utime) + time(usage.ru_stime),
                voluntary_switches: usage.ru_nvcsw.max(0) as u64,
                involuntary_switches: usage.ru_nivcsw.max(0) as u64,
                minor_faults: usage.ru_minflt.max(0) as u64,
            })
        }
        #[cfg(not(target_os = "linux"))]
        None
    }

    /// Usage between `earlier` and this measurement.
    pub fn since(&self, earlier: &ThreadUsage) -> ThreadUsage {
        ThreadUsage {
            cpu: self.cpu.saturating_sub(earlier.cpu),
            voluntary_switches: self
                .voluntary_switches
                .saturating_sub(earlier.voluntary_switches),
            involuntary_switches: self
                .involuntary_switches
                .saturating_sub(earlier.involuntary_switches),
            minor_faults: self.minor_faults.saturating_sub(earlier.minor_faults),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("0").unwrap(), 0);
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("64K").unwrap(), 64 * 1024);
        assert_eq!(parse_size("10MiB").unwrap(), 10 * 1024 * 1024);
        assert_eq!(parse_size("1.5G").unwrap(), 1536 * 1024 * 1024);
        assert_eq!(parse_size("2 MB").unwrap(), 2 * 1024 * 1024);
        assert!(parse_size("12X").is_err());
        assert!(parse_size("").is_err());
    }

    #[test]
    fn rates() {
        assert_eq!(parse_rate("100").unwrap(), 100);
        assert_eq!(parse_rate("500M").unwrap(), 500_000_000);
        assert_eq!(parse_rate("2.5Gbps").unwrap(), 2_500_000_000);
        assert_eq!(parse_rate("100k").unwrap(), 100_000);
        assert!(parse_rate("0").is_err());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("25ms").unwrap(), Duration::from_millis(25));
        assert_eq!(parse_duration("25").unwrap(), Duration::from_millis(25));
        assert_eq!(parse_duration("1.5s").unwrap(), Duration::from_millis(1500));
        assert_eq!(parse_duration("500us").unwrap(), Duration::from_micros(500));
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        assert!(parse_duration("5 min").is_err());
        assert!(parse_duration("-1ms").is_err());
        assert_eq!(format_duration(Duration::from_millis(25)), "25 ms");
        assert_eq!(format_duration(Duration::from_millis(1500)), "1.5 s");
        assert_eq!(format_duration(Duration::from_micros(250)), "250 µs");
        assert_eq!(format_duration(Duration::ZERO), "0 ms");
    }

    #[test]
    fn constant_time() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
