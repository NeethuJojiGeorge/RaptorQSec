# Notes for agents working on this repository

## Layout

* `raptorq/` — RaptorQ (RFC 6330) library, a vendored upstream crate. Keep changes minimal and
  additive; current additions are listed in `doc/design.md` ("Changes to the raptorq crate").
* `transport/` — the secure transport (library + `transport` binary). Module map in
  `doc/design.md`.
* `doc/` — specification and design docs. Update `doc/protocol.md` whenever a wire format
  changes, and `doc/security.md` for anything touching keys, nonces or authentication.

## Commands

**Ask the user before running anything that takes longer than about 30 seconds**: benchmark
runs and sweeps, the benchmark matrix, repeated test runs, and the full test suite. Say what you
want to run and roughly how long it takes. Quick builds, single unit tests and short spot
checks do not need asking.

```
cargo build -p transport                     # default member is transport
cargo test -p transport                      # unit + end-to-end tests (~10–20 s)
cargo test -p raptorq --release              # upstream suite
cargo test --release -p transport --lib full_repair_domain -- --ignored   # exhaustive PRP check
cargo clippy -p transport --all-targets      # keep warning-free
cargo fmt -p transport                       # do not reformat raptorq wholesale
cargo run --release -p transport -- bench --size 256M --loss 0.1
cargo run --release -p transport -- bench --size 256M --delay 25ms --jitter 5ms --loss 0.02
cargo bench -p transport --bench crypto      # per-operation AEAD / permutation / coding costs
```

Cost of the protection end to end (AEAD and permutation each on/off, interleaved; the feature
build goes to its own target directory):

```
cargo build --release -p transport --features insecure-bench --target-dir target\insecure
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-crypto.ps1
```

Every benchmark script has a Linux twin with the same options (`scripts/*.sh`, `--name`
instead of `-Name`, shared helpers in `scripts/common.sh`); keep the pairs in sync. Between two
machines: `scripts/remote-server.*` on the server (creates `certs/` on first run, `-Crypto`
starts one server per protection variant on ports +0/2/4/6/8), `scripts/remote-bench.*` on the
client; steps and checklist in `doc/usage.md` ("Between two machines"). In PowerShell scripts,
do not set `$ErrorActionPreference = "Stop"` around `& exe 2>&1` (Windows PowerShell 5.1
aborts on the first stderr line), and resolve defaults that use `$PSScriptRoot` in the script
body (it can be empty in parameter defaults). The Linux scripts were only exercised under Git
Bash on Windows (running the Windows binaries copied to Linux names), not on Linux itself; nor
has the Rust code been built on Linux. `transport get --repeat N` gives warm transfers between
machines, like `bench --repeat`.

When changing scheduling, feedback or rate control, run the benchmark matrix, not only plain
loopback: the loopback RTT (~0.4 ms) hides RTT- and reordering-dependent bugs.

```
cargo build --release -p transport
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-matrix.ps1 -Label mychange
```

* Compare against a baseline built from git in a separate worktree
  (`git worktree add --detach <dir> HEAD`, build there, pass `-Exe <dir>\target\release\transport.exe`)
  and run both back to back: single runs vary by about ±10% on this machine.
* Judge waste by "symbols received vs source symbols" (`beyondK`), not total overhead: total
  overhead includes the emulated loss, which varies a lot between runs with burst loss.
* The matrix also shows where the sent packets went: `loss` (observed), `rxbuf` (emulated
  receive-buffer drops: the client did not keep up) and `pre_emu` (never reached the emulator:
  dropped by the kernel). If observed loss is well above the configured loss and neither
  column accounts for it, the cause is elsewhere; look at the sender and rate debug logs.
* `scripts/trace-bench.*` (`--bench "ARGS"`, `--trace`) runs one scenario with the rate,
  sender and emulator debug logs and prints per transfer: loss, receive-buffer drops, pacer
  and idle time, the client delivery thread's backlog episodes (datagrams delivered or picked
  up ≥ 20 ms after arrival) and the controller's queue resets and caps; `--trace` adds the
  controller state every 200 ms next to those episodes. Start there when `rxbuf` is above 0
  or transfers are bimodal.
* `--log "error,transport::server::sender=debug"` prints per-transfer sender statistics
  (top-ups, timeout top-ups, idle time with every block waiting and the part of it in the
  tail, pacing time, final estimates).
* Per-block attribution: `--log "error,transport::server::sender=trace,transport::client=trace"`
  logs a `block send record` (initial budget, symbols sent, top-ups) and a `block receive
  record` (symbols received in total and when decoding succeeded) per block; join them on
  `(transfer_id, block)` to see which blocks wasted symbols and why. `transport::client=debug`
  also logs registration delays and large reordering, `transport::netem=debug` late
  deliveries of the emulator.
* Rare effects need many transfers: an artifact that hit ~5% of transfers was invisible in
  runs of 9–24 transfers. Count outliers over 50+ transfers, and compare configurations
  interleaved (A B A B ...) since machine noise is about ±10%.
* Do not restore experimental edits with `Copy-Item` (or anything that keeps the old file
  modification time): cargo then considers the file unchanged and keeps the experimental
  build. Revert through edits or `git checkout`, or touch the file afterwards. This produced
  a wrongly published jitter table once.

The workspace profile builds dependencies (and raptorq) with `opt-level = 3` even in dev/test;
unoptimized coding is far too slow for the end-to-end tests.

On Windows PowerShell every cargo invocation reports exit code 1 because cargo prints a
warning to stderr ("profiles for the non root package will be ignored", caused by profiles in
`raptorq/Cargo.toml`). Check the actual output (`test result:` lines), not the exit code.

## Invariants (do not break silently)

* Packet numbers are unique per session and direction: the server's s2c counter is the shared
  `ServerSession::next_pn` atomic (sender thread + BindAcks). Nonce = `iv XOR pn`.
* Key epoch is `pn >> KEY_EPOCH_BITS`; both peers must agree (protocol constant).
* ESIs are < 2^24 (`crypto::ESI_SPACE`); raptorq's `PayloadId::new` asserts this.
* Nothing of a data-channel datagram may change state before it authenticates (header
  parsing and the replay check only read; `replay.accept`, statistics and symbols come after
  `open_packet`). Integrity is per symbol (one symbol per AEAD-sealed packet), and it must stay
  that way: raptorq decodes a corrupted symbol into a wrong block without an error or a panic
  (`a_corrupted_symbol_decodes_to_a_wrong_block_without_panicking`). Rejected datagrams are
  counted (`RxShared::rejected`).
* Source symbols are sent once; after wrap-around only repair ESIs repeat (`SymbolOrder`).
* Raptorq source block number is always 0; the transport's 32-bit block ID is authoritative.
* The client updates `highest_pn` only *after* delivering a symbol, and feedback reads
  `highest_pn` *before* snapshotting state; the sender's top-up logic depends on this.
* `read_message` is not cancellation-safe: never put it directly in `tokio::select!`; use a
  reader task that forwards into a channel (as the existing code does).
* Wire-format changes require bumping `PROTOCOL_VERSION` (control) and/or `WIRE_VERSION`
  (data packets) and updating `doc/protocol.md`.
* `RxShared::take_stats` resets the reordering maximum; call it exactly once per `Stats`
  message.
* Loss is measured only on the settled counters (`SessionStats::settled_pn/settled_packets`);
  `highest_pn`/`packets` include reordered in-flight packets and overstate loss.
* `TransferFeedback::sequence` must increase per transfer; the sender drops snapshots that are
  not newer (datagrams can be reordered or duplicated).
* A sender may send at most `ClientHello::early_packets` (capped by its own
  `pre_feedback_packets`) data packets of a transfer before its first feedback, and the client
  must buffer at least the number it advertises for unregistered transfers.
* Tail-loss timeouts only fire while the receiver's reported `highest_pn` has stopped
  advancing (`receiver_stalled` in `on_feedback`): a receiver that is behind reports stale
  shortfalls, and timeout top-ups from them resend symbols it is about to process.
* With emulation, the client's socket reader and the emulator's delivery (decrypt/decode) must
  stay on separate threads: the emulator timestamps datagrams when they are read. The data
  downlink's delay line must keep its receive-buffer bound (`spawn_with_task(.., Some(..))`):
  without it an overloaded client becomes unbounded queueing instead of loss.
* Liveness (`check_liveness`/`transfer_liveness` in sender.rs): pause after max(1 s, 4 RTT)
  without feedback, fail after `feedback_timeout` without feedback or with sent data still
  unreported while feedback arrives (`unreported_since`, set by the first packet after
  `highest_pn` last advanced, so time with nothing to send never counts; while silent, only the
  "no feedback" verdict applies). Tail-loss timeouts back off via `timeout_rounds`.
  The rate controller must not age out bandwidth samples while app-limited.
* Rate control tells random from overflow loss by phase (`rate.rs` module docs): random loss
  only from drain phases (measured by packet-number range, so `on_stats` needs the sender's
  next packet number), overflow from cruise phases against drain phases with empirical
  standard errors. Do not compensate loss measured at or above the delivery rate, and do not
  use a plain minimum of cruise losses against it (noise makes random loss look like
  overflow and ratchets the ceiling down). `cargo test -p transport --lib rate::` simulates
  bottlenecks, random and bursty loss and bursty delivery; `print_simulated_paths` (ignored)
  prints the outcomes; `transport::rate=debug` logs the controller state every 200 ms.
* Client memory (`doc/design.md`, "Receiver"): blocks in progress draw on the shared
  `ActiveBudget` (`ClientConfig::max_active_bytes`; a block's budget is returned in
  `finish_block`, and by `TransferRx`'s `Drop` for blocks still in progress); SHA-256
  hashing reads out-of-order blocks back from the sink (`BlockSink::read_back`), copying only
  for sinks that keep nothing, which the sender's `within_run_ahead` (two windows past the
  completed prefix) bounds; late packets of finished transfers never enter the early buffer.
  `FileSink` opens its file for reading too.
* An overloaded client (design.md, "Overload") lets its receive buffer drop the excess, and
  those drops must stay visible to the sender as loss: its rate control recognizes loss that
  grows with the rate as overflow and slows down. Client-side protection (refusing new
  blocks, discarding stale datagrams, counting both as received) was tried in control
  protocols 4–5 and removed in 6: it hid the overload from the sender, held the backlog just
  under the sender's 10 ms queue signal, and cost an adaptive sender's warm transfers 14% of
  goodput (2.74–2.95 against 3.06–3.39 Gbit/s, overhead 28–44% against 3–8%); against a fixed
  rate it gained nothing. An announced rate limit (protocol 4) did not help either. Judge
  overload changes with a client slower than the sender (`--client-cost`, with and without
  emulation) under an adaptive sender as well as a fixed rate, and by "decode attempts (...
  from source symbols alone)" in the bench report: blocks that lost nothing need no decoding.
* Block size and the cache (design.md, "Block size and the cache"): the default is 256 source
  symbols per block (window 512 blocks). With 1024 symbols, concurrent encoding and decoding
  pushed the packet threads' data out of the CPU cache: every packet cost the sender and the
  client's delivery thread more (13–50% more CPU per packet with 7 coding threads, with the
  machine ≤ 24% busy), and an overloaded Linux client collapsed (5.3 → 3 Gbit/s). It was not
  CPU, waiting, the allocator or core sharing (each measured), nor coding work (the same per
  byte from 256 to 1024 symbols). Anything that raises the memory touched by concurrent
  coding jobs or by the packet threads (block size, interleave, coding threads, per-symbol
  storage, receive batch size: `udp::RECV_BATCH_BYTES`, 256 KiB, because 32 GRO messages of
  ~2.9 MB per call slowed an overloaded client by 8%) must be judged on Linux by CPU time per
  packet of the packet threads
  (`thread_cpu_ms` in the sender statistics, `cpu_pct` in the delivery thread's load line)
  and goodput under a fixed rate above the client's capacity, not by CPU usage. The window
  counts blocks: scale it with the block size.
* Every queue in `RateController` is bounded by count, not only by its time window (a client
  controls report timing and contents): append with `push_bounded` (drops the oldest first,
  so the allocation never exceeds the cap; pushing first and trimming after doubles it). The
  worst case is ~550 KiB per session (send-time records 192 KiB, settled snapshots 224 KiB);
  `state_stays_bounded` floods a controller and checks every queue.
* Rate control also bounds the standing queue by one-way delay: the sender must call
  `RateController::on_send` for every data packet (send times by packet number; reports give
  the newest packet number and the receiver's time). A queue above 10 ms (minimum over 100 ms)
  resets the bandwidth estimate to the delivered rate and drains; keep it a reset, not a
  ceiling (a ceiling plus jitter killed startup in simulation). Do not assume overflow is
  free because the code is a fountain code: drops turn blocks that need no decoding into
  full RaptorQ decodes and make the sender add repair symbols, so a receiver at its limit
  that starts dropping gets slower (Linux, fixed rate above the client, 1024-symbol blocks:
  5.0–5.3 Gbit/s without drops, 3.0–3.9 with; mostly a cache effect, see "Block size and the
  cache" above). A reset floor that kept the rate up was tried and reverted. Check
  such claims with `--fixed-rate` sweeps; the simulator's receivers do not slow down when
  they drop. Bandwidth samples span
  max(RTT, 100 ms) outside startup and phases must last at least as long (shorter samples
  follow noise and stall catch-up peaks; shorter phases average the probe away). Judge
  changes by the first 2 s too, not only steady state: `print_simulated_paths` prints both,
  and `RATE_PATH=deep|stall|1g|gaps|gaps1g|outages RATE_TRACE=<from ms>-<to ms>` with the
  ignored `trace_path` test prints the controller every 20 ms. The simulator's reports carry
  the newest packet out of the bottleneck queue; reporting all packets sent one RTT ago hides
  queues. On Windows the sender's CPU is usually the limit: an accurate estimate then makes
  drain phases throttle it (8–14% less goodput) unless the sender-limited rule (probe below
  90% of its pacing rate, no queue: pace every phase at 1.25×) applies. Startup's last round
  gives the same verdict when startup ends without overshoot
  (`startup_recognizes_a_sender_limit`): warm benchmark transfers last about one gain cycle,
  and their probes tend to fall into the unmeasured gaps. Check `paced_ms` in the sender
  statistics (warm transfers should spend ~0 ms waiting for the pacer there), and the
  simulator's `sender_bps`.
* Outages (`--loss-burst`) look like overflow to any test on totals: startup judges a round by
  its slices (`startup_overshoot`), and a too low estimate recovers by repeated probes (each
  must beat the previous one; no loss criterion). Phases with any app-limited time
  (`phase_app_limited`) are not measured: a phase spanning the gap between transfers made the
  next probe "pay off" and doubled the loss behind a 1 Gbit/s link. The simulator's gaps did
  not show it (`gaps_between_transfers_do_not_drive_probing` guards only the overall level);
  the matrix scenario `rtt50-bneck1g` did. A probe cut that way is repeated (at most 3 in a
  row) only if no probe was measured for a whole cycle (`probes_cut_by_gaps_are_repeated`):
  repeating every cut probe added overflow behind a full link. Judge outage behaviour over
  many outage patterns (`print_outage_paths`, `print_startup_under_outages`), not one seed: a
  single pattern shifts with any change of phase timing (one seed showed 1.5 → 2.3% overflow
  where 10 seeds showed 1.7 → 1.6%).
* `LossDispersion` only learns from bulk blocks (`!tail`, before any top-up, `observed` once):
  tail blocks carry margins, so their losses would look censored. It assumes bulk budgets
  carry no margin beyond the loss compensation; raising `budget_sigma` or
  `initial_extra_symbols` biases it low.
* Outage tests: `client.emulated_path()` and `Link::set_blackout`; start outages with
  `wait_for_data` (not a fixed sleep: encoding the first blocks can take seconds in test
  builds) and use small blocks (`outage_options`).
* Sender: every block in the `sendable` set holds an encoder; `encoded`, `encoding`,
  `preparing_new` and `unstarted` counters must stay consistent with the slots (see
  `release_slot`, `install_prepared`, `emit`).
* Encoding and decoding go through `coding::spawn` (own pool, default half the CPUs,
  `--coding-threads`), never `rayon::spawn`: rayon's global pool has a thread per CPU, and on
  Linux coding bursts then stalled the delivery/receive thread for 20–44 ms (CPU, or the
  transfer's state lock held by a preempted coding thread). That overflowed the receive buffer
  (15–23% extra loss with 2% configured), and the extra loss made more coding work. With 4
  coding threads instead of 16 the same scenario lost nothing extra.
* Network emulation (`netem.rs`) must stay client-side and opt-in (`ClientConfig::impairment`);
  its delay lines are unbounded without a bottleneck queue limit. Their schedule runs on the
  emulated client's delivery thread, so its cost counts as the client's: out-of-order
  datagrams go to a timing wheel (a binary heap cost ~5 points of that thread's time under
  ±5 ms jitter); `schedule_matches_a_sorted_reference_under_jitter_and_gaps` checks the order.
* The `insecure-bench` feature (switches in `crypto/insecure.rs`, checked only in
  `KeyRing::seal/open` and `SymbolOrder::esi/fill`) must stay off by default and only be set
  from the `--insecure-*` flags of `bench`, `server` and `get` (`InsecureArgs` in cli.rs).
  Without the feature the switches are `const false`. Its checks live in
  `tests/insecure_bench.rs` (own process: the switches are global), run with
  `cargo test -p transport --features insecure-bench --test insecure_bench`.

## Testing aids

* `ClientConfig::impairment` / netem flags on `bench` and `get` (`--delay`, `--jitter`,
  `--jitter-distribution`, `--jitter-time`, `--no-reorder`, `--loss`, `--loss-burst`,
  `--corrupt`, `--link-rate`, `--queue-limit`, `--downlink-only`) emulate a network path in the
  client, on both channels and both directions. `Client::emulation_stats()` (including
  reordering and corruption counts) and `Client::rtt()` expose what happened.
* Corruption (`--corrupt P`, one flipped bit per corrupted packet): the client's
  `rejected_datagrams()` (bench: "client rejected N datagrams") should equal the data packets
  among the downlink's `corrupted` (which also counts QUIC packets), and the transfer should
  cost what loss P costs. `scripts/bench-corrupt.*` compares no impairment, loss P and
  corruption P interleaved, each under the four protection settings of `bench-crypto` (needs
  the `insecure-bench` build; `--normal-exe` adds the normal one). Its corruption rows without
  the AEAD fail (block mismatch, or a corrupted packet number stalls the transfer): that is the
  comparison, not a bug, since nothing detects corruption without it. Items pushed with
  `DelayLine::push` are never corrupted; only `push_bytes` reaches the bytes.
* For bursty loss, compare "symbols received vs source symbols" over `--repeat` runs, not the
  total overhead: time-based outages make the realized loss of single runs vary widely.
* When the sender outruns the client's emulated receive path (on Linux, GRO lets the reader
  thread keep up with any sender), the emulated receive buffer (the socket's granted receive
  buffer, `--socket-buffer`) drops the overflow: look for "receive-buffer drops" in the
  emulator line. Before that bound existed, the overload queued without limit (sender idle,
  late feedback); "delay line delivered items late" (`transport::netem=debug`) and a large
  sender `idle_ms` are the signs if it ever reappears (`doc/design.md`, "Linux caveat").
  Receive-buffer drops that appear with random loss but not without it, at the same rate, point
  at the delivery thread slowed by coding work (waiting for a CPU, or its data pushed out of
  the cache by large blocks); compare `--coding-threads` and `--block-symbols` values. Kernel
  drops before the emulator show in the matrix column `pre_emu`, and on Linux in
  `RcvbufErrors` (`/proc/net/snmp`). `transport::netem=debug` logs the delivery thread's load
  every 200 ms (`delivery thread load`: shares of wall time in the emulator's schedule and in
  delivery, and on Linux the thread's CPU share, context switches and page faults;
  `trace-bench` shows the maximum per transfer): with reordering, delivery itself costs ~20%
  more (Windows: 44–48% against 35–41% of wall time at ~290,000 datagrams per second), which a
  real receiver pays too. The emulator's delivery thread spins through the last millisecond
  before each delivery time (timer precision), so at Gbit/s rates its CPU share exceeds its
  busy share.
* Per-thread costs on Linux: the sender statistics (`transport::server::sender=debug`) carry
  the sender thread's `thread_cpu_ms`, context switches and page faults per transfer
  (`util::ThreadUsage`, `getrusage(RUSAGE_THREAD)`): CPU time well below the busy time
  (elapsed − idle − paced) means waiting, equal means computing. The client's socket reader
  logs `receive thread load` every 200 ms (`transport::client::receiver=debug`; `thread=
  "receive"` without emulation, `"emulator reader"` with it): share of wall time handling
  datagrams, datagrams and stored symbols, datagrams per receive call (full batches mean it
  is behind), and on Linux CPU share and context switches. `sudo perf stat -e
  cycles,instructions,cache-references,cache-misses -- transport ...` gives the process's
  instructions per cycle and cache misses (Ubuntu blocks `perf` for normal users).
* Socket buffers: `DataSocket::bind` reads back what the OS granted (Linux reports twice the
  usable size and caps requests at `net.core.rmem_max`/`wmem_max`; Windows grants anything up
  to `MAX_SOCKET_BUFFER`, 1 GiB, beyond which C `int` sizes overflow) and warns when it got
  less. Scripts run `transport` with `--log error`, so `check_socket_buffers` in
  `scripts/common.sh` checks the limits up front, using `--socket-buffer` from the arguments
  it is given (`PROC_NET_CORE` overrides `/proc/sys/net/core` for testing).
* An overloadable client where the sender is the slower side (Windows, and Linux with
  256-symbol blocks): `--client-cost 2us` (busy wait per stored symbol on the thread that
  processes data packets, `ClientConfig::client_cost`; with or without emulation, and it
  does not turn emulation on; 2 µs gave ~3.5 Gbit/s on the Linux testbed, 3.5 µs ~2.3 on
  Windows) with `--fixed-rate` (a fixed rate ignores the client) or adaptive.
  `overloaded_client_completes_against_a_sender_that_ignores_it` (end-to-end) covers it.
  Without emulation the kernel's drops show only in `RcvbufErrors` (`/proc/net/snmp`, which
  counts GRO-coalesced packets of up to ~45 datagrams as one) and as loss in the bench
  report. `--recv-batch N` (`ClientConfig::recv_batch`) limits the messages per receive call.
* `tests/decode_order.rs` (ignored; run with `--release ... -- --ignored --nocapture`) compares
  decoding cost and failure rate for consecutive vs permuted repair ESIs.
* `netem::Link::with_seed` gives deterministic link decisions for unit tests.
* `transport::tls::generate_pki` creates throw-away CAs and certificates.
* `random:<seed>:<size>` objects are verified block by block by the client.

## Measured trade-offs

Interleaved comparisons (configurations alternated run by run), 256 MiB `random:` objects,
warm transfers for goodput. Single runs vary by about ±10%, so goodput differences below that
are noise; tail misses and "beyond K" are robust. Details and more scenarios: `doc/design.md`
("Waste and waiting investigation", "Tail misses versus overhead"). A *tail miss* is a transfer
in which a block sent in the last round trip needed a top-up (one extra round trip). The
tables below were measured with 1024-symbol blocks (the default until the block-size change);
budgets and tail margins have not been re-tuned for 256 symbols, which spend more symbols
beyond K at high loss (design.md, "Block size and the cache").

Tail miss target (`--tail-miss-probability`), 100 ms RTT, independent loss, 24 transfers each:

| Setting | 2% loss: misses / beyond K / goodput | 10% loss: misses / beyond K / goodput |
|---|---|---|
| no tail margin | 24/24 / 0.26% / 2.36 Gbit/s | 24/24 / 0.47% / 2.10 Gbit/s |
| 0.2 | 4/24 / 0.69% / 2.64 | 5/24 / 1.45% / 2.21 |
| 0.05 | 2/24 / 0.76% / 2.66 | 2/24 / 1.46% / 2.40 |
| 0.01 | 1/24 / 0.80% / 2.71 | 0/24 / 1.78% / 2.21 |
| **0.001 (default)** | 0/24 / 0.98% / 2.75 | 0/24 / 2.12% / 2.46 |

Without tail margins every transfer pays the extra round trip (14–15% less goodput). Between
0.2 and 0.001 the goodput difference is within noise (one later check had 0.001 5% lower);
0.001 buys predictability for +0.3 (2% loss) to +0.7 (10% loss) points of symbols.

1 ms outages, 2% average loss, 50 ms RTT, 20 transfers each:

| Setting | Misses | Beyond K | Goodput |
|---|---|---|---|
| binomial margin σ ≈ 4 (`--binomial-tail`) | 17/20 (64/80 pooled) | 1.5–1.9% | 2.87–3.13 |
| binomial, `--tail-budget-sigma` 8 / 12 / 16 | 16 / 9 / 7 of 20 | 1.9 / 2.1 / 3.0% | 2.75–2.81 |
| binomial, `--interleave` 16 / 32 | 16 / 15 of 20 | 1.4 / 1.3% | 2.85 / 2.50 |
| **dispersion-scaled, cap 10% (default)** | 25/80 pooled | 3.0–3.5% | 2.89–3.13 |
| dispersion-scaled, cap 25% | 5/20 | 4.5% | 2.95 |
| dispersion-scaled, miss target 0.05 | 6/20 | 3.4% | 2.75 |
| dispersion + balanced drain (removed) | 6/20 | 3.9% | 2.98 |

Dispersion scaling leaves independent loss unchanged (factor 1.00; 2% loss: 0/20 misses,
0.90 → 0.95% beyond K) and adds little under ±5 ms jitter (factor ~1.5, 0.60 → 0.62%).

Bulk budgets (`--bulk-loss-factor`, earlier round): factor 0 halves waste under 1 ms outages
(1.56 → 0.66% beyond K, same goodput) but costs ~5% goodput under independent loss, so the
default stays 1.

Data-channel protection (`scripts/bench-crypto.ps1`, AES-256-GCM): full protection costs
17–18% of goodput without loss (loopback 3.69 vs 4.43 Gbit/s unprotected; 50 ms RTT 3.47 vs
4.22) and ~10% at 10% loss (3.01 vs 3.33). AEAD alone 5–13%, permutation alone 2.5–10%.
Microbenchmarks: seal/open 242–295 ns per 1397-byte packet, permutation 40 ns per ESI; the
permutation's end-to-end effect exceeds its compute cost (unexplained, see `doc/design.md`).

Liveness: without the feedback-silence pause, an uplink outage let the server send 4487
datagrams in 0.5 s at 100 Mbit/s (its whole window would have followed); with it, fewer than
the test's limit of 300 (exact count not recorded). The liveness and rate-controller changes
showed no goodput difference against the previous commit (loopback 3.76 → 3.67, 50 ms RTT
3.53 → 3.48, 100 ms RTT 2% loss 2.66 → 2.72 Gbit/s).

## Possible future work

* Upload direction (client → server); the sender/receiver modules are role-agnostic in
  spirit but wired to server-sends/client-receives.
* An HTTPS (HTTP/2 or HTTP/3) binding of the control messages; the message types in
  `wire/control.rs` are transport-agnostic, only framing and the TLS exporter access are
  QUIC-specific.
* Throughput beyond one core: shard a session's sending over several threads (separate
  packet-number ranges or an atomic counter with per-thread batches), and multiple receive
  threads (e.g. `SO_REUSEPORT` on Linux) or batched receives on Windows (URO is off by
  default in quinn-udp).
* Goodput with loss on long paths (~2.7 Gbit/s at 100 ms RTT, warm) still trails the loss-free
  case (~3.5 Gbit/s). The tail costs one RTT inherently (completion confirmation) and a second
  one only when a tail block falls short (`tail_miss_probability`); see `doc/design.md`, "Waste
  and waiting investigation". Idea: window sized from the bandwidth-delay product instead of a
  fixed number of blocks (512, which also has to be scaled by hand with `--block-symbols`).
  These figures predate the 256-symbol default, which raised goodput by 29–44% in the matrix.
* Waste with 256-symbol blocks at high loss: 4–6% symbols beyond K at 10% loss and 100 ms
  RTT (1.7–5% with 1024 symbols), mostly tail margins (design.md, "Tail margins at 256
  symbols"): the tail was sized from the pacing rate (up to `--max-rate` in sender-limited
  mode) and source bytes, so it covered 37–58% of each transfer. Now sized from the sender's
  measured speed (`SendSpeed`) and wire bytes per block (diag21: beyond K −0.4 to −1.7 points
  in the matrix), and every top-up gets the tail margin once the tail has started
  (`tail_started`): without that, second top-ups of blocks just before the smaller tail ended
  after the last packet (half the transfers at 10% loss waited ~50 ms longer, goodput fell).
  With both (diag22, 100 ms RTT): 10% loss 3.54 against 3.49 Gbit/s, beyond K 3.2 against
  5.3%; matrix beyond K −0.7 to −1.6 points at 2–10% loss. Judge tail changes by
  `idle_tail_ms` (one RTT is inherent) and `tail_top_ups` as well as beyond K. Bulk budgets
  and top-ups cost ≤ 0.7%; the tail margin per block hits the 10% cap at 10% loss.
* Loss-free (and 2% loss) goodput came out ~3% lower with the per-block `SymbolStore` and
  the tail change together (diag21–23, every round, loopback ~7.18 against ~7.41 Gbit/s warm).
  diag23: the CPU-limited sender spent 5–8% more CPU per packet in every scenario (same
  cycles, fewer instructions, IPC 1.37 → 1.32, last-level misses unchanged) while the client
  threads got cheaper; recycling the block buffers did not change it. The per-packet speed
  meter update is gone (`SendSpeed` samples the packet-number counter at block installs).
  diag24 with a client-only build (fb28607 with `server/sender.rs` of 62bb7d6): loopback
  blamed the sender changes (~3%, even without per-packet work), rtt50 the client changes
  (~4%), perf disagreed with both. diag25 (6 rounds) made it consistent inside `bench` (+4–5%
  sender CPU per packet, the extra time in copying source symbols out of raptorq's encoder);
  with server and client as separate processes (diag26) the new server was 1.5% faster at
  rtt50 and within the run-to-run spread on loopback: mostly an artifact of `bench`'s shared
  process (design.md, "Overload").
* `bench` runs server and client in one process (one allocator, one coding pool, shared
  caches): a client-side change can change the sender's speed, by 4–5% in diag25. Judge
  sender-speed effects with separate processes (`transport server` and `transport get
  --repeat`, pinned to separate physical cores with `taskset`; usage.md, "Comparing sender
  builds on one machine") and
  client changes by the client threads' load lines; use round means as the unit (one run's
  transfers share placement), over 4–6 rounds, since a run's thread placement moves the
  sender's CPU per packet by up to ±6%.
* Overload against a fixed rate (design.md, "Overload"): a client slowed to ~3.5 Gbit/s
  loses ~20% of its goodput against a sender at a fixed 6 Gbit/s with the default 8 MiB
  socket buffer and full 32-message receive batches (2.83 against 3.55 Gbit/s adaptive),
  ~12% with the 256 KiB batch default (`RECV_BATCH_BYTES`; diag19: 3.06 against 2.88 with
  32 messages, adaptive and matrix unchanged). The loss is a higher thread cost per stored
  symbol under overload, not the ~20% of symbols beyond K (Linux drops in runs of several ms
  from a full large buffer, but discarded symbols cost only their receive call). Smaller
  default buffers cost adaptive transfers (matrix rtt50 −12% at 1M, −17% at 512K), so the
  default stays 8 MiB. Left (diag20): the kernel copying from a cold queue (load misses; gone
  with a shallow buffer, ~5% goodput) and storing symbols into raptorq's decoder on the
  receive thread (store misses: hash-set insert, `on_symbol`, `malloc`; half of that excess
  went with fewer coding threads). Symbols now go into a per-block `SymbolStore` and raptorq
  sees them only on the coding thread (diag21: 6 Gbit/s 3.16 against 2.98 Gbit/s, per stored
  symbol 2.90 against 3.23 µs; adaptive 3.62 against 3.56). Left: ~11% (3.16 against 3.62),
  mostly the cold socket queue (receive call 0.32 against 0.16 µs per datagram); the
  per-block buffers added minor page faults (now recycled, see the loss-free item above).
  Emulation at 25 ms shows a second, unidentified cause of per-block loss spread. Which
  defaults depend on the machine: design.md, "Defaults and the machine".
* Rate control: delay-based congestion signal, ECN, fairness tests with competing flows (the
  emulator's `--link-rate`/`--queue-limit` bottleneck is a starting point).
* Burst loss of ~1 ms costs about 1.5% extra symbols with high variance. Explained (not a
  bug): about half the blocks lose nothing in an outage, and their first budgets' loss
  surplus is received beyond K. `--bulk-loss-factor 0` halves it at ~5% goodput cost under
  independent loss. An adaptive factor could get both: `LossDispersion::factor()` already
  measures the burstiness (1 for independent loss, 60–100 under 1 ms outages).
* Tail margins scale with the measured loss dispersion (`server/dispersion.rs`): under 1 ms
  outages ~30% of transfers still take a top-up round trip (was ~80%), for ~+1.5 points of
  extra symbols. The rest are outages longer than the capped margin covers. A balanced drain
  of the last blocks was tried and had no effect. Idea: proactive repair symbols during the
  final round trip, when the link is otherwise idle. (The tail is now sized from the sending
  speed the sender achieves, not its pacing rate; see the 256-symbol item above.)
* Diagnostics for tails: sender debug statistics include `tail_top_ups`, `tail_blocks` (blocks
  given the tail margin), `tail_sigma`, `send_speed_mbps`, `loss_dispersion`,
  `dispersion_blocks`; trace logs `tail block topped up` (need, timeout or not) and `first
  budget reported` (the dispersion observations). In a session's first transfer the loss
  estimate starts at 0, so first budgets grow during it: classifying tail blocks by "budget
  above the transfer's smallest" counts nearly all of them; use warm transfers.
* Small objects are round-trip bound (8 MiB at 100 ms RTT: 0.3–0.5 Gbit/s); sending the first
  data with or before `Accept` already happens, so the remaining cost is the tail round trip
  and rate-controller startup.
* Emulator extensions: duplication, partial-loss Gilbert-Elliott states
  (`1-h < 100%`, `1-k > 0`), outages shared by both directions, server-side emulation.
* Path MTU discovery (today the configured payload size is validated by full-size Bind/
  BindAck, failing with a clear error if too large).
* Server resource limits (sessions per client, concurrent transfers, memory budget), and
  counting AEAD failures against an integrity limit.
* Resumable transfers / range requests (blocks are independent, so a completed-block set is
  enough state), per-block digests for streaming verification.
* QUIC-style header protection for packet numbers.
