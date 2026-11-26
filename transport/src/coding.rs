//! Thread pool for RaptorQ block encoding (server) and decoding (client).
//!
//! Coding is CPU-bound and comes in bursts: the first blocks of a transfer, blocks that reach
//! K symbols together, encoder rebuilds for top-ups. It must not occupy every CPU: the threads
//! that move packets (the sender thread, the receive thread and the emulated delivery thread)
//! are latency-critical. When they wait for a CPU, or for a lock held by a preempted coding
//! thread, for tens of milliseconds, the socket's (or the emulated) receive buffer overflows,
//! and the extra loss means more repair symbols to decode, which feeds the overload. rayon's
//! global pool has one thread per CPU, so the pool here has its own size: by default half the
//! available CPUs (on SMT machines about one per physical core). How much data the running
//! jobs touch matters as well: concurrent jobs on 1024-symbol blocks pushed the packet threads'
//! data out of the CPU cache and made every packet more expensive, with the CPUs mostly idle;
//! hence the 256-symbol default (doc/design.md, "Block size and the cache").

use std::sync::OnceLock;

static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();

/// Default number of coding threads: half the available CPUs, at least one.
pub fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |cpus| cpus.get() / 2)
        .max(1)
}

/// Sets the number of coding threads. Takes effect only before the pool's first use (the
/// first transfer); returns `false` and changes nothing afterwards.
pub fn set_threads(threads: usize) -> bool {
    let mut created = false;
    POOL.get_or_init(|| {
        created = true;
        build(threads)
    });
    created
}

/// Number of coding threads (starts the pool if needed).
pub fn threads() -> usize {
    pool().current_num_threads()
}

/// Runs `job` on a coding thread.
pub fn spawn(job: impl FnOnce() + Send + 'static) {
    pool().spawn(job);
}

fn pool() -> &'static rayon::ThreadPool {
    POOL.get_or_init(|| build(default_threads()))
}

fn build(threads: usize) -> rayon::ThreadPool {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads.max(1))
        .thread_name(|index| format!("rqt-coding-{index}"))
        .build()
        .expect("cannot start the coding threads")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_run_on_named_coding_threads() {
        let (tx, rx) = std::sync::mpsc::channel();
        spawn(move || {
            let _ = tx.send(std::thread::current().name().map(str::to_owned));
        });
        let name = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("job ran");
        assert!(name.is_some_and(|name| name.starts_with("rqt-coding-")));
        assert!(threads() >= 1);
        // The pool is running now: resizing is refused.
        assert!(!set_threads(threads() + 1));
    }

    #[test]
    fn default_leaves_cpus_for_the_packet_threads() {
        let cpus = std::thread::available_parallelism().map_or(1, |cpus| cpus.get());
        let threads = default_threads();
        assert!(threads >= 1);
        assert!(cpus == 1 || threads < cpus);
    }
}
