# Notes for agents working on this repository

## Layout

* `raptorq/` — RaptorQ (RFC 6330) library, a vendored upstream crate. Keep changes minimal and
  additive; current additions are listed in `doc/design.md` ("Changes to the raptorq crate").
* `transport/` — the secure transport (library + `transport` binary). Module map in
  `doc/design.md`.
* `doc/` — specification and design docs. Update `doc/protocol.md` whenever a wire format
  changes, and `doc/security.md` for anything touching keys, nonces or authentication.

## Commands

```
cargo build -p transport                     # default member is transport
cargo test -p transport                      # unit + end-to-end tests (~20 s)
cargo test -p raptorq --release              # upstream suite
cargo test --release -p transport --lib full_repair_domain -- --ignored   # exhaustive PRP check
cargo clippy -p transport --all-targets      # keep warning-free
cargo fmt -p transport                       # do not reformat raptorq wholesale
cargo run --release -p transport -- bench --size 256M --loss 0.1
cargo run --release -p transport -- bench --size 256M --delay 25ms --jitter 5ms --loss 0.02
```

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
  stay on separate threads: the emulator timestamps datagrams when they are read.
* Sender: every block in the `sendable` set holds an encoder; `encoded`, `encoding`,
  `preparing_new` and `unstarted` counters must stay consistent with the slots (see
  `release_slot`, `install_prepared`, `emit`).
* Network emulation (`netem.rs`) must stay client-side and opt-in (`ClientConfig::impairment`);
  its delay lines are unbounded without a bottleneck queue limit.

## Testing aids

* `ClientConfig::impairment` / netem flags on `bench` and `get` (`--delay`, `--jitter`,
  `--jitter-distribution`, `--jitter-time`, `--no-reorder`, `--loss`, `--loss-burst`,
  `--link-rate`, `--queue-limit`, `--downlink-only`) emulate a network path in the client, on
  both channels and both directions. `Client::emulation_stats()` (including reordering
  counts) and `Client::rtt()` expose what happened.
* For bursty loss, compare "symbols received vs source symbols" over `--repeat` runs, not the
  total overhead: time-based outages make the realized loss of single runs vary widely.
* `netem::Link::with_seed` gives deterministic link decisions for unit tests.
* `transport::tls::generate_pki` creates throw-away CAs and certificates.
* `random:<seed>:<size>` objects are verified block by block by the client.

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
  fixed 128.
* Rate control: delay-based congestion signal, ECN, fairness tests with competing flows (the
  emulator's `--link-rate`/`--queue-limit` bottleneck is a starting point).
* Burst loss of ~1 ms costs about 1.5% extra symbols with high variance. Explained (not a
  bug): about half the blocks lose nothing in an outage, and their first budgets' loss
  surplus is received beyond K. `--bulk-loss-factor 0` halves it at ~5% goodput cost under
  independent loss. An adaptive factor (from the measured burstiness of loss, e.g. the variance
  of per-block shortfalls in feedback) could get both.
* Tail margins cost 0.5–1.2 points of extra symbols at 100 ms RTT; a smaller tail (rate × RTT
  estimate is the pacing rate, which overestimates the delivery rate under loss) would cut it.
* Small objects are round-trip bound (8 MiB at 100 ms RTT: 0.3–0.5 Gbit/s); sending the first
  data with or before `Accept` already happens, so the remaining cost is the tail round trip
  and rate-controller startup.
* Emulator extensions: duplication, corruption, partial-loss Gilbert-Elliott states
  (`1-h < 100%`, `1-k > 0`), outages shared by both directions, server-side emulation.
* Path MTU discovery (today the configured payload size is validated by full-size Bind/
  BindAck, failing with a clear error if too large).
* Server resource limits (sessions per client, concurrent transfers, memory budget), and
  counting AEAD failures against an integrity limit.
* Resumable transfers / range requests (blocks are independent, so a completed-block set is
  enough state), per-block digests for streaming verification.
* QUIC-style header protection for packet numbers.
