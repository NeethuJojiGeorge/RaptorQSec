# Design and implementation

## Source layout (`transport/src`)

| Module | Purpose |
|---|---|
| `lib.rs` | Public API re-exports |
| `cli.rs`, `main.rs` | `transport` binary: `gen-certs`, `server`, `get`, `bench` |
| `crypto/keys.rs` | Exporter-based key schedule, `PacketKey` (AES-GCM via ring), `KeyRing` (epoch keys) |
| `crypto/prp.rs` | `FeistelPrp` keyed permutation, `SymbolOrder` (per-block ESI order) |
| `wire/packet.rs` | Data-channel header/prefix encoding, seal/open helpers, size constants |
| `wire/control.rs` | Control messages and length-prefixed postcard framing |
| `layout.rs` | `BlockLayout`: partitioning of objects into blocks |
| `object.rs` | `ObjectId`, `ObjectSource` (file/memory/random), `ObjectStore` (server-side resolver) |
| `replay.rs` | Sliding replay window |
| `netem.rs` | Network emulation for benchmarks/tests: `Link` model, `DelayLine`, `ImpairedSocket` (QUIC) |
| `rate.rs` | `RateController` (fixed / adaptive) and token-bucket `Pacer` |
| `tls.rs` | rustls/quinn configuration, PEM loading, private CA generation (rcgen) |
| `udp.rs` | `DataSocket`: quinn-udp based socket with segmentation offload, batched receive |
| `server/mod.rs` | `Server`: QUIC accept loop, session and transfer handlers, data-channel receive thread |
| `server/session.rs` | `ServerSession` (Bind/challenge state), `SessionRegistry` |
| `server/sender.rs` | Per-session sender thread: block window, scheduling, budgets, pacing |
| `client/mod.rs` | `Client`: connect, binding, background tasks, `fetch` |
| `client/receiver.rs` | Receive thread, `TransferRx` (per-block decoders, parallel decoding, feedback) |
| `client/sink.rs` | Output sinks (memory, file, discard) |
| `coding.rs` | Thread pool for block encoding and decoding (sized to leave CPUs for the packet threads) |

## Threads and tasks

**Server**

* Tokio multi-thread runtime: QUIC endpoint, one task per connection (session stream), one
  task per transfer stream plus a reader task (reads are not cancellation-safe, so every
  stream reader runs in its own task and forwards messages through a channel).
* One data-channel receive thread (own current-thread runtime for socket readiness) for all
  sessions: handles Bind datagrams, demultiplexed by session ID.
* One sender thread per session (plain OS thread, crossbeam channels for commands). It builds,
  seals and sends every data packet of the session.
* Block encoding runs on the coding pool (`coding.rs`, threads `rqt-coding-N`): half the
  available CPUs by default (`--coding-threads`), shared with the client's decoding in the same
  process. Not rayon's global pool, which has a thread per CPU: coding bursts then took every
  CPU and the packet threads stalled long enough to overflow receive buffers (see "Linux
  caveat").

**Client**

* Tokio tasks: session stats reporter, keepalive/re-bind task, session stream reader, and per
  fetch a feedback loop plus a transfer-stream reader.
* One receive thread (own current-thread runtime): replay check, AES-GCM open, dispatch of
  symbols to the transfer's `TransferRx`. With network emulation, a second thread runs the
  emulated downlink and everything after it, and the receive thread only reads and admits.
* Decoding runs on the coding pool; decoded blocks are verified, written to the sink and hashed
  in order on those threads.

## Sender: window, scheduling, budgets

**Block size.** By default a block has at most 256 source symbols (~350 KB at the default
symbol size; `DEFAULT_BLOCK_SYMBOLS`, the server's `--block-symbols`, which a client may only
lower). Up to 1024 symbols were the default until concurrent encoding and decoding of such
blocks turned out to push the packet threads' data out of the CPU cache ("Block size and the
cache" under Performance).

**Window and encoders.** Per transfer up to `window_blocks` (default 512, ~177 MB at the
default block size; it counts blocks, so it has to scale with the block size) blocks are in
flight: sent or being sent, and not yet reported decoded. New blocks also start at most two windows
past the receiver's oldest incomplete block (its completed prefix), which bounds what a
receiver verifying a SHA-256 in order has to hold (see "Receiver"). A block is either *sendable* (budget left,
holds an encoder), *waiting* for feedback after its budget is spent, or *rebuilding* its
encoder. Encoders (`SourceBlockEncoder`, about `2·K·T` bytes: source plus intermediate
symbols) are limited per session to `max_encoded_blocks` (default 24):

* new blocks are encoded on rayon only a few ahead of need (`interleave_blocks` not yet
  started);
* when an encoder is needed and the limit is reached, the encoder of a waiting block is
  evicted, choosing the most recently finished one (blocks still waiting long after their last
  packet are the likeliest to need a top-up soon);
* a top-up for a block without an encoder queues a rebuild, which takes priority over new
  blocks.

Memory is thus bounded by the encoders while the window, which is only metadata on the server,
can cover the bandwidth-delay product. With the old design (32 blocks, each holding its
encoder), a 100 ms RTT path sat idle almost half the time with every block waiting for
feedback; larger windows of full encoders would have cost ~2.85 MB per block.

Per packet:

1. Pick a block uniformly at random (CSPRNG) among the `interleave_blocks` (default 8) oldest
   blocks that have budget left (a `BTreeSet` ordered by admission). Interleaving over all
   blocks made every block exhaust its budget at the same time, so the whole window waited for
   feedback together in waves; drawing from the oldest few staggers completions, and blocks
   returning for a top-up, being old, are sent first.
2. Take the next ESI from the block's `SymbolOrder` (ESIs are precomputed in batches of 32).
3. Write header, encrypted prefix and the symbol straight into the send batch
   (`SourceBlockEncoder::encode_symbol_into`, no allocation), seal in place.
4. Append to a segmentation-offload batch (≤ 64 000 bytes, ≤ OS segment limit); flush when
   full or before waiting.

**Budgets.** A new block gets `budget = ceil((K + e + σ·sqrt((K + e)·p)) / (1 − p))` symbols,
where `p` is the loss estimate. Defaults: `e = 0` extra symbols and `σ = 0` in the bulk of a
transfer, so the receiver gets exactly K symbols on average. About half of the blocks then
need a small top-up and ~1/256 fail to decode at exactly K symbols and need one more symbol;
both are hidden by the window, and the waste is a symbol or two per top-up instead of a fixed
margin on every block. `bulk_loss_factor` (default 1) scales `p` for bulk blocks' first
budgets; 0 leaves every loss to top-ups (see "Waste and waiting investigation").

**Tail blocks.** A shortfall in a block whose first budget is sent within the transfer's last
round trip cannot be hidden by later blocks: it delays completion by a round trip. The last
`tail_block_count = ceil(speed · (RTT + 20 ms) / block wire bytes) + interleave_blocks` blocks
(and every block once all have been scheduled) therefore get a tail margin, for first budgets
and top-ups. `speed` is what the sender achieves while it has something to send (`SendSpeed`:
packets per second of sending and pacing time over the last ~160 ms of it, idle time
excluded, at most the pacing rate; sampled from the packet-number counter whenever a block's
budget is set, so sending a packet costs nothing extra), and a block's wire bytes are its
loss-compensated budget in packets,
`K / (1 − p) · packet length`. The pacing rate and source bytes, used before, gave 256-symbol
blocks at 100 ms RTT the tail margin on 37–58% of every transfer (Linux: pacing rate 7.5–10
Gbit/s, the `--max-rate` cap, while the CPU-limited sender achieved ~5.2), against about a
quarter now, and those margins were most of the symbols beyond K (3.3–5.6% of 4.0–6.1% at 10%
loss; "Tail margins at 256 symbols" under Performance). Once the first tail block has been
installed (`tail_started`), every top-up gets the tail margin as well: a bulk block just before
the tail is topped up while the tail is being sent, and if that top-up (bulk-sized, no margin)
fell short, its second round ended after the transfer's last packet. The oversized tail had
hidden this by keeping bulk blocks far from the end. The margin σ is chosen so that the
probability that *any* tail block falls short is at most `tail_miss_probability` (default
0.1%): per block `0.1% / tail_blocks`, about σ = 4.1 for 43 tail blocks (normal approximation
of the binomial loss count), and never below `tail_budget_sigma = 2`.

The binomial model holds for independent loss only. Under outages a block either escapes or
loses many symbols at once, so the sender measures the spread (`LossDispersion` in
`server/dispersion.rs`): for every bulk block whose first budget has been fully reported
(feedback covers its last packet) it records the excess loss in binomial standard deviations,
`z = (lost − n p) / sqrt(n p (1 − p))`; blocks that decoded from their first budget count as
not above expectation (with loss-compensated bulk budgets they lost at most about `n p`). The
moving average of `max(0, z)²` over ~256 blocks is half the variance ratio for binomial loss;
the tail σ is multiplied by the square root of that ratio (`loss_dispersion`, at least 1, used
after 32 blocks; single excesses are capped at 20σ). The scaling adds at most
`tail_max_margin` (10%) of the block's source symbols beyond the loss-compensated budget (a
25% cap cost 1.1 more points of symbols for the same tail misses); the binomial margin is never
cut. `--binomial-tail` turns the scaling off.
Measured factors: 1.00 under independent loss, ~1.5 with ±5 ms jitter (late packets beyond the
reordering margin count as lost), 60–100 under 1 ms outages (an outage hitting while only one or
two blocks are sending costs them 170–230 symbols).

When a block has used its budget it waits. On feedback, a waiting block is topped up by
`symbol_budget(need, 1, p, σ)` once the feedback covers the block's last packet plus a
reordering margin (`last_pn + margin ≤ highest_pn`), or a tail-loss timeout
`max(2·RTT + 20 ms, 50 ms)` expired *and* the receiver's reported `highest_pn` has not advanced
for `max(RTT/4, 20 ms)`. The timeout exists for blocks whose last packets were lost with nothing
sent later to reveal it; a receiver whose `highest_pn` still advances is only behind, its
snapshot undercounts symbols it is about to process, and a timeout top-up from it resends them.
`need` comes from the receiver (`K − received`, 1 after a failed decode, 0 while decoding; K if
the block is unknown to the receiver). Blocks reported decoded leave the window.

**Reordering margin.** On a reordering path, packets sent before `highest_pn` may still be in
flight, and the receiver would count them as missing, causing over-sending. Each feedback
snapshot carries the receiver's recent reordering distance (decaying maximum of
`highest_pn − pn` over late packets) and `Stats` messages carry the per-interval maximum; the
sender uses 1.25 × the larger of the snapshot's value and its own decaying maximum (×0.98 per
`Stats`) as `margin`, similar to TCP's adaptive reordering threshold. Carrying the value in
the snapshot itself matters at session start, when the first feedback can arrive before any
`Stats` reporting reordering. Without reordering the margin is 0.

**Feedback freshness.** `Feedback` and `Stats` travel as unreliable QUIC datagrams with a
per-transfer sequence number; stale or duplicated snapshots are ignored. On ordered streams, a
lost uplink packet held back every later snapshot by about a round trip. Snapshots are
cumulative and sent every 10 ms, so losing some costs nothing: the sender keeps sending new
blocks (up to the window) and tops up waiting blocks from the next snapshot that arrives.
Measured at 100 ms RTT with 10% loss and with jitter: snapshots encode to at most ~180 bytes
(only the few partially received blocks are listed) against a ~1400-byte datagram limit, and
never fell back to the stream.

**Liveness** (`check_liveness`, every 50 ms; `transfer_liveness` decides):

* No feedback for `max(1 s, 4 RTT)`: the transfer pauses (the same mechanism as the
  pre-feedback pause) and resumes with the next snapshot. Without this, an uplink outage let
  the sender send its whole window blind, ~180 MB with the defaults, which at low rates is
  minutes of data (the outage test measured 4487 datagrams in 0.5 s without the pause; with
  it, fewer than the test's limit of 300).
* Feedback arrives but shows no progress (the data path is dead while the control channel
  works, e.g. a firewall or NAT change on the data port): tail-loss timeout top-ups back off
  ×2 per round without progress (up to ×16), instead of resending every waiting block's
  shortfall every ~2 RTT indefinitely.
* `feedback_timeout` (10 s) without feedback, or with data sent that long ago still
  unreported while feedback keeps arriving: the transfer fails with an error to the client.
  Time with nothing to send (e.g. a slow object source) does not count, only data sent and not
  reported. Once feedback has been missing long enough to pause, only the "no feedback"
  verdict applies: data unreported since just before an uplink outage (the client briefly
  busy) had made the server report "no data arriving" for lost feedback (seen as a flaky
  outage test under parallel test load).
* The client fails a fetch after `stall_timeout` (30 s) without data, and sends a final
  snapshot when all blocks are decoded, so the sender stops before `Complete` arrives on the
  ordered stream.

QUIC keepalives (5 s) and its idle timeout (30 s) still end sessions whose peer disappeared;
the timeouts above cover a control channel that stays up while transfers make no progress.

**Pre-feedback limit.** At most `min(ClientHello::early_packets, pre_feedback_packets)`
packets of a transfer (default 65536) are sent before the receiver's first feedback for it
(protocol rule, see protocol.md). Without it, a lost `Accept` at Gbit/s made the client drop
the overflow of its buffer for unregistered transfers, and the sender resent those blocks in
full (observed: up to 50% extra packets on unlucky transfers). The limit must exceed a round
trip of data: the earlier fixed 16384 packets paused every transfer for ~50–70 ms at 100 ms RTT.

**Statistics.** At debug level (`--log transport::server::sender=debug`) the sender logs, per
transfer, top-ups (feedback- or timeout-triggered), top-up symbols, time idle with every block
waiting (`idle_ms`) and the part of it after all blocks were scheduled (`idle_tail_ms`), time
waiting for the pacer, and the final rate, loss and reordering estimates. At trace level it
logs a `block send record` per block (initial budget, symbols sent, top-ups); the client logs
the matching `block receive record` (symbols received in total and when decoding succeeded).

## Receiver

`TransferRx` holds one slot per block: `Idle` → `Collecting { store, decoder }` → `Decoding {
pending }` → `Done`. Below K symbols the receive thread appends each symbol to the block's
`SymbolStore` (its bytes into a buffer reserved when the block starts, its ESI to a list: one
copy, no allocation). The K-th symbol hands the store to a coding thread for the decoding
attempt: a block with all its source symbols is assembled directly (the data is the source
symbols in ESI order), any other goes through raptorq's `SourceBlockDecoder`. Symbols
arriving meanwhile are queued and fed into a follow-up attempt if the first fails; after a
failed attempt without queued symbols the decoder (which keeps its symbols) stays in the slot
and every further symbol starts another attempt. This keeps Gaussian elimination and raptorq's
per-symbol bookkeeping (an allocation and a hash-set insert per symbol) off the receive
thread; the bookkeeping was a main source of its cache misses ("Overload").

Only authenticated symbols get this far: `RxLoop::handle` uses nothing of a datagram before
`open_packet` succeeds, and counts the datagrams it rejects (malformed header, another
session, replayed packet number, failed authentication) for `Client::rejected_datagrams`.
RaptorQ itself cannot tell a corrupted symbol: one that reached the decoder would yield a
wrong block without an error (security.md, "Data-channel protection"). With 2% of the
packets corrupted by the emulator, the client rejected exactly the corrupted data packets
(1,063 of 1,063 in a 64 MiB transfer; the downlink's count also includes QUIC packets) and
the transfer cost about what 2% loss costs (Windows spot checks with `bench-corrupt`, 3 short
runs of one warm 32 MiB transfer per variant at 2 ms RTT: 3.45–3.64 Gbit/s against 3.25–3.59
for loss, beyond K 1.49–1.81% against 1.39–1.87%; single transfers, so only a rough check).
Without the AEAD (`--insecure-no-aead`) the same corruption made every session fail, in both
ways nothing then guards against: "block 4 does not match the expected random stream" (a
corrupted symbol decoded), or "no data from the server for 5s" (a corrupted packet number moved
the replay window ahead, so it rejected the packets that followed).

Memory on the client:

* **Blocks in progress** (collected or decoding, ~350 KB each at the defaults) draw on a
  budget shared by all fetches of a client (`ClientConfig::max_active_bytes`, default
  768 MiB, about four times what a server with the default window keeps in flight). Symbols
  of a new block beyond it are dropped like lost packets (the sender tops the block up),
  counted (`RxCounters::over_budget`, "dropped for lack of buffer budget" in reports) and
  warned about once. A well-behaved server stays far below; the budget keeps a misconfigured
  one (`--window`) from making the client hold unbounded data.
* **SHA-256 verification** hashes in object order. Blocks decoded past an incomplete one used
  to wait as copies (~1.4 MB each) until it completed, and the sender's window counts only
  undecoded blocks, so while the oldest block waited for top-ups the copies grew without bound
  (a few round trips of data normally, ~75 MB at 3 Gbit/s and 100 ms). Now they are read back
  from the output when their turn comes (memory, or the file, normally from the page cache);
  only `Output::Discard` keeps copies, and the sender starts new blocks at most two windows
  past the oldest incomplete one (`within_run_ahead`; it knows that block from the feedback's
  completed prefix), which bounds them at ~350 MB.
* **Early packets** (transfers not registered yet, up to `early_packets` + 4096, ~98 MB at the
  default): late packets of finished transfers are dropped instead of buffered (the last 64
  finished transfers are remembered; before, they waited there until newer packets pushed them
  out, possibly for good), and the buffer's allocation is released once it is empty.
* Fixed: the replay window (64K packets, 8 KB). Proportional to the object: per-block
  bookkeeping (~40 bytes a block); `Output::Memory` holds the object by design. The emulator's
  delay lines hold what is in flight on the emulated path (rate × delay, e.g. ~31 MB at
  5 Gbit/s and 50 ms), as a real network would.

Feedback snapshots read `highest_pn` *before* locking the state, and the receive thread
updates `highest_pn` *after* delivering a symbol, so a snapshot always accounts for every
packet up to `highest_pn` (the sender relies on this for top-ups).

### Overload

A client that cannot keep up lets its receive buffer drop the excess: the socket's, or with
emulation the emulated one (as large as the socket's). Those drops are loss to the sender's
rate control, which recognizes loss that grows with the rate as overflow and slows down
("Random versus overflow loss" under rate control). The client itself discards nothing on
purpose and asks nothing of the sender. Two details keep an overloaded client cheap:

* **Surplus symbols**: once a block has K symbols it is being decoded; further symbols are
  discarded if those K were all source symbols (that attempt cannot fail), otherwise up to 8
  are kept for a follow-up attempt (`MAX_PENDING_SYMBOLS`).
* **Block size**: with 1024-symbol blocks the decoding that drops cause pushed the packet
  threads' data out of the cache and made an overloaded client collapse ("Block size and the
  cache" under Performance); at 256 symbols it no longer does.

Testing needs a client slower than the sender: `--client-cost` (`ClientConfig::client_cost`)
busy-waits on the thread that processes data packets for each symbol it stores, with or
without emulation. A fixed rate (`--fixed-rate`) ignores the client. Linux (kernel 5.15),
256-symbol blocks, client slowed by 2 µs, 4 warm transfers per cell (the 2nd and 3rd of a
session, 2 sessions); "received" is all symbols of the transfer per second, "beyond K" the
share of them above the source symbols:

| Path | Adaptive: goodput / received / beyond K | Fixed 6 Gbit/s | Fixed 8 Gbit/s |
|---|---|---|---|
| real (loopback, no emulation) | 3.43–3.63 / 320–337k / 0.4–0.9% | 2.84–2.91 / 312–320k / 17–21% | 2.81–2.87 / 315–321k / 20–22% |
| emulated, 100 µs delay | 3.16–3.53 / 302–336k / 2.7–3.5% | 2.63–2.87 / 261–295k / 7.5–13% | 2.53–2.85 / 254–288k / 7.7–10% |
| emulated, 25 ms delay | 2.91–3.13 / 280–296k / 2.3–4.0% | 2.38–2.44 / 248–272k / 13–21% | 2.32–2.52 / 240–278k / 12–19% |

(The sender reaches ~500,000 packets per second, ~5.6 Gbit/s, so 8 Gbit/s sends the same as
6.) An adaptive sender gets the client's capacity. Against a fixed rate the client loses
~19% of its goodput on every path.

**Real path: a full large socket buffer** (diag16–17). The receive thread is saturated under
overload (CPU 99–100%, no involuntary switches), so what counts is its time per stored
symbol. It grows with the socket buffer. Fixed 6 Gbit/s, same client, 6 warm transfers per
row (`receive thread load`; "per stored" is the thread's handling time over stored symbols,
the receive call excluded):

| `--socket-buffer` | Goodput (mean) | Beyond K | Stored per s | Per stored | Datagrams per receive call |
|---|---|---|---|---|---|
| 8M (default) | 2.66–2.90 (2.78) | 19–23% | 258,000–277,000 | 3.13–3.41 µs | ~1,420 (full batches) |
| 2M | 2.74–3.01 (2.90) | 12–16% | 264,000–289,000 | 3.04–3.34 µs | ~1,440 |
| 512K | 3.16–3.35 (3.27) | 7–9% | 305,000–322,000 | 2.94–3.08 µs | ~810 (the whole buffer) |
| 8M, adaptive sender | 3.24–3.60 (3.48) | 0–2% | 302,000–337,000 | 2.81–2.89 µs | 48–579 |

* **Drop runs**: Linux 5.15 returns a UDP socket's receive memory only per quarter of its
  buffer (`udp_rmem_release`: freed bytes accumulate until they reach `sk_rcvbuf / 4`, or the
  reader's queue runs empty) and drops every arrival while the charged memory exceeds the
  buffer. A full socket therefore alternates between accepting and dropping everything: with
  8 MiB (`sk_rcvbuf` 16 MiB, quarters of ~2,900 datagrams) ~5.8 ms of acceptance at 500,000
  packets per second, then ~3.4 ms of drops until the reader has taken the next quarter at
  315,000 per second (37% loss predicted, 33–41% observed). One block's ~410 symbols
  (interleaved with 7 other blocks) take ~6.6 ms to send, so per-block loss is bimodal. Per
  block (traces, warm transfers): with 8M the first budget's loss has a standard deviation of
  0.25 across blocks (binomial: 0.024): a third of the blocks lose under 20% and a fifth over
  55%, and the blocks that need no top-up (about half) receive ~80 symbols beyond K each (18–28
  with 512K); with 512K the deviation is 0.065 and almost no block is that far off. The
  sender's loss dispersion follows (83–112 at 8M, 9–15 at 512K).
* **But the surplus costs little**: a least-squares fit of the thread's handling time over
  its 200 ms load intervals (handling = a × stored + b × discarded symbols) gives b ≈ 0 in
  every cell (−0.7 to −0.06 µs, noise): a symbol beyond K costs only its share of the receive
  call. What makes the overloaded client slow is a higher cost per stored symbol:

  | Cell | a, per stored symbol | Receive call per datagram |
  |---|---|---|
  | 8M, adaptive | 2.84 µs | 0.17 µs |
  | 8M, fixed 6G | 3.29 µs | 0.38 µs |
  | 2M / 1M, fixed 6G | 3.18 / 3.22 µs | 0.37 / 0.30 µs |
  | 512K, fixed 6G | 3.05 µs | 0.17 µs |

  At 8M that is 3.73 µs of thread time per stored symbol (handling plus 1.16 receive calls'
  worth), against 3.01 unloaded: 268,000 stored per second predicted, 258,000–277,000
  observed. The surplus accounts for ~0.06 µs of the 0.72 µs difference.
* **Receive batches** (diag18): an overloaded client's every receive call returned a full
  batch, 32 GRO messages (~1,430 datagrams in ~2.9 MB of buffers), far beyond the core's
  256 KB L2 cache, so a datagram was evicted between its copy and its processing. Same
  binary, 8M buffer, fixed 6 Gbit/s, 6 warm transfers per row, `--recv-batch`:

  | Messages per call | Goodput (mean) | a, per stored | Receive call per datagram |
  |---|---|---|---|
  | 32 (the platform maximum) | 2.75–2.89 (2.83) | 3.28 µs | 0.37 µs |
  | 8 | 2.88–3.00 (2.97) | 3.15 µs | 0.29 µs |
  | 2 | 2.98–3.13 (3.06) | 3.18 µs | 0.29 µs |
  | 32, with a 512K buffer | 2.89–3.26 (3.11) | 3.14 µs | 0.17 µs |
  | 32 / 8, adaptive sender | 3.55 / 3.55 | 2.82 / 2.85 µs | 0.16 / 0.14 µs |

  Most of the small buffer's advantage was its smaller batches (~810 datagrams per call):
  with 2 messages per call the 8M buffer comes within 2% of it, and an adaptive sender's
  client, which gets small batches anyway, does not change. Hence the default: as many
  messages per call as fit in 256 KiB of buffers (`udp::RECV_BATCH_BYTES`; 2 with GRO's 64
  segments of 1,400 bytes, the platform's 32 without GRO, where a message holds one
  datagram). Left: the receive call still costs 0.29 µs per datagram against 0.17 with a
  shallow queue (data that waited ~50 ms), and each stored symbol ~0.3 µs more than unloaded
  even with small batches. That residual is not the symbol mix (raptorq stores source and
  repair symbols alike); one candidate is the concurrent work of overload, nearly every block
  needing a full RaptorQ decode and the sender encoding ~80% more symbols (all of them
  repair), competing for the shared cache. `perf stat -t` on the receive thread (diag19, with
  the new default) counted 4.1 last-level cache misses per 1,000 instructions under a fixed
  6 Gbit/s against 0.51 with an adaptive sender (~65 against ~8 per datagram; the adaptive
  window caught only the end of its session, so take the ratio, not the totals).
  Confirmation of the default (diag19, 6 warm transfers each): fixed 6 Gbit/s 3.00–3.12
  Gbit/s (mean 3.06) against 2.84–2.92 (2.88) with 32 messages per call; adaptive 3.47
  against 3.50; the matrix unchanged within noise (loopback 6.93 / 6.73 against 6.86 / 6.88,
  jit5 3.66 / 3.67 against 3.52 / 3.42).
* **What is left** (diag20, fixed 6 Gbit/s, 6 warm transfers per row, each cell removing one
  suspect with a runtime flag):

  | Cell | Goodput (mean) | a, per stored | Receive call per datagram |
  |---|---|---|---|
  | defaults | 3.05 | 3.16 µs | 0.28 µs |
  | `--socket-buffer 512K` (no cold queue) | 3.20 | 3.15 µs | 0.15 µs |
  | `--coding-threads 2` (little concurrent coding) | 3.23 | 3.01 µs | 0.24 µs |
  | `--interleave 4` (fewer blocks filled at once) | 3.09 | 3.00 µs | 0.28 µs |
  | adaptive sender | 3.56 | 2.84 µs | 0.15 µs |

  `perf stat -t` and `perf record -e cache-misses` on the receive thread, per datagram:
  last-level load misses ~3.0 (adaptive), ~13.7 (6 Gbit/s), ~3.8 (6 Gbit/s, 512K); store
  misses ~4.9, ~17.3, ~16.4. The load misses are the kernel copying from a cold queue (its
  share of the misses 39% at 8M, 13% at 512K): a shallow buffer removes them entirely. The
  store misses stay with any buffer; they come from storing symbols (raptorq's per-block
  hash-set insert 13–19% of the misses, `on_symbol` 13–19%, `malloc` and its helpers 8–11%,
  the copy ~4%), which go cold when many blocks are in progress, as under overload, and
  partly from coding threads competing for the cache (half the excess per stored symbol went
  with 2 coding threads). Hence the per-block `SymbolStore` (client/receiver.rs): the receive
  thread appends each symbol's bytes to a buffer reserved when the block starts and its ESI to
  a list; the coding thread builds raptorq's packets when an attempt starts, or assembles a
  block that arrived with all its source symbols directly (one sub-block: the data is the
  source symbols in ESI order). Result (diag21, against the previous build, 3 rounds, 6 warm
  transfers per cell): fixed 6 Gbit/s 3.09–3.22 Gbit/s (mean 3.16) against 2.87–3.11 (2.98),
  a per stored symbol 2.90 against 3.23 µs; adaptive 3.62 against 3.56, 2.75 against 2.83 µs.
  Under overload a stored symbol now costs only ~0.15 µs more than unloaded. The per-block
  buffer (a 346 KB allocation when a block starts, freed on a coding thread) raised the
  receive thread's minor page faults from ~7 to ~23 per 1,000 datagrams under overload (~6
  to ~11 unloaded), ~0.5% of its time by the usual cost of a fault. The buffers are now
  recycled (`ActiveBudget::take_buffer` / `put_buffer`, up to 32 spares per client, ~11 MB).
  What is left of the overload gap (3.16 against 3.62) is mostly the cold queue: 0.32 µs per
  datagram in the receive call against 0.16, for ~1.12 datagrams per stored symbol.
* **Loss-free transfers ~3% slower** with the symbol store and the tail change together
  (diag21–23, every round; "Tail margins at 256 symbols"). Without loss the sender's CPU is
  the limit, and diag23 (3 rounds, 9 warm transfers per cell) located it there: the sender
  thread's CPU per packet rose 5–8% in every scenario (loopback 1.452 → 1.520 µs, rtt50
  1.550 → 1.656, rtt100-loss2 2.052 → 2.179), with no idle or pacing time, while the client's
  threads got cheaper (receive thread 48% → 38% busy on loopback, emulated delivery thread
  76% → 67% at rtt50) and slept as often per datagram (so the sender's kernel work to wake
  them did not change). `perf stat -t` on the sender thread: same cycles, 3.5% fewer
  instructions, IPC 1.37 → 1.32, last-level cache misses unchanged. Recycling the buffers did
  not change it (1.533 µs). The sender's only per-packet change was its speed meter (an
  update per packet, ~70 instructions by the counts); it now samples the packet-number
  counter when a block's budget is set instead. diag24 (3 rounds, sender CPU per packet,
  round means as the unit since transfers of one run share a process):

  | Build | Loopback | rtt50 |
  |---|---|---|
  | base | 1.469 µs (rounds 1.503 / 1.462 / 1.442) | 1.567 (1.540 / 1.565 / 1.598) |
  | client changes only (sender of 62bb7d6) | 1.479 (1.477 / 1.472 / 1.487) | 1.629 (1.623 / 1.665 / 1.598) |
  | per-packet meter (diag23 build) | 1.505 (1.523 / 1.484 / 1.508) | 1.688 (1.692 / 1.726 / 1.645) |
  | sampling meter (current) | 1.520 (1.493 / 1.533 / 1.534) | 1.638 (1.650 / 1.655 / 1.608) |

  The scenarios disagree: on loopback the client changes cost the sender nothing and the
  sender changes ~3%, even without per-packet work; at rtt50 the client changes cost ~4%
  and the sampling meter recovered the per-packet meter's extra ~3%. `perf stat -t` (3 s
  per build) disagreed with both (the diag23 build ran as many instructions per second as
  base, the client-only and current builds 2% fewer). The current sender's per-packet code is
  the same as base's, its cache misses are unchanged, and the client's threads got cheaper:
  the remaining 2–4% is at the limit of what these runs resolve (round means spread 4–7%),
  with no mechanism found; code layout or thread placement effects are possible. On Windows
  (loss-free loopback, 2 interleaved rounds) the new build was not slower (4.26 against 4.10
  Gbit/s warm).

  Six interleaved rounds (diag25) made it unambiguous inside `bench`: sender CPU per packet
  1.446 → 1.502 µs on loopback and 1.582 → 1.665 at rtt50, every round of the new build above
  every round of base; warm goodput 7.41 → 7.13 and 5.81 → 5.52 Gbit/s. `perf record` on the
  sender thread: the same profile except the copy of source symbols out of raptorq's encoder
  (`__memmove_avx_unaligned_erms` 15.6% → 17.4%, `encode_symbol_into` 1.7% → 2.4%), unchanged
  code reading memory that had become slower to reach. The encoder keeps each source symbol
  as its own allocation, made on a coding thread; `bench` runs server and client in one
  process, sharing the allocator, the coding pool and the caches, so the client's changes
  can change where and how warm that memory is. With server and client as separate processes
  on separate physical cores (diag26, `taskset`, same new client for both servers, 4 rounds):

  | Server | Loopback: per packet (round means) / warm goodput | rtt50: per packet / warm goodput |
  |---|---|---|
  | base | 1.534 µs (1.481–1.575) / 7.00 Gbit/s | 1.683 (1.657–1.696) / 5.46 |
  | new | 1.609 (1.513–1.702) / 6.69 | 1.657 (1.637–1.679) / 5.58 |

  At rtt50 the new server is slightly faster; on loopback its round means span more than the
  difference (one round faster than base's mean), as when the sender shares a physical core
  with a busy coding thread in some runs and not in others. So the consistent loss is mostly
  an artifact of the shared process, not a cost of the new sender in a deployment.
* With emulation at 25 ms the per-block loss is spread too (standard deviation 0.15–0.19,
  surplus 14%) although the kernel drops nothing there: a second, RTT-dependent cause, not
  identified. The emulator's delivery thread also schedules every arrival, dropped or not
  (~1 µs each), and its buffer frees space per batch of 64 datagrams; it does not model the
  kernel's drop runs.

A small buffer is not free: the buffer absorbs transient backlogs (with emulated jitter and
reordering, 16 MiB absorbed backlogs that 8 MiB partly dropped, see "Linux caveat"), and the
sender's 10 ms queue signal assumes it holds more than 10 ms (512K, i.e. 1 MiB granted, holds
~2.4 ms at 3.5 Gbit/s). The matrix with `--extra "--socket-buffer ..."` (Linux, 2 rounds,
means per scenario in Gbit/s; the emulated buffer is as large as the socket's):

| Scenario | 8M | 1M | 512K |
|---|---|---|---|
| loopback (real path) | 6.78 / 6.86 | 6.93 / 6.93 | 6.88 / 6.82 |
| rtt50 | 5.11 / 5.01 | 4.53 / 4.37 | 4.11 / 4.26 |
| rtt100-loss2 | 3.44 / 3.51 | 3.37 / 3.41 | 2.61 / 2.73 |
| rtt100-loss10 | 3.13 / 2.79 | 2.93 / 3.13 | 1.61 / 2.37 |
| rtt50-burst1ms | 4.14 / 3.89 | 4.46 / 4.45 | 3.69 / 3.59 |
| rtt50-cjit-loss2 | 3.90 / 3.69 | 3.88 / 3.88 | 3.47 / 2.68 |
| rtt50-jit5-loss2 | 3.66 / 3.64 | 3.47 / 3.46 | 3.28 / 2.79 |
| bottlenecks (1G, 1G + loss, 2G deep queue) | 0.88 / 0.88 / 1.72 | same | same |

And on the real path with the slowed client, an adaptive sender's warm transfers got
3.30–3.67 Gbit/s with 8M, 2.73–3.63 with 1M (loss up to 15%) and 3.19–3.56 with 512K, against
2.68–2.89, 2.74–3.06 and 3.08–3.28 at a fixed 6 Gbit/s. A smaller default buffer trades the
adaptive case for the overloaded one, so the default stays 8 MiB; with small receive batches
(above) the overloaded client gains nearly as much without it. Shrinking the buffer only
while the kernel keeps dropping (a sender that does not react) would add at most the
remaining receive-call difference and the drop runs' surplus, a few percent by the numbers
above; not done.

Tried and removed: **client-side overload protection** (control protocols 4–5, removed in 6).
Above a backlog of half the receive buffer's capacity in time (its size over the measured
processing speed) the client started no new blocks, discarding their symbols after
decryption so that blocks in progress kept theirs, and above 90% it discarded datagrams
before decryption. Discards counted as received (so that the sender would not compensate
them as random loss) and were reported (`SessionStats::overload_drops`). The backlog came from
the emulator, or on Linux from kernel receive timestamps (`SIOCGSTAMPNS`). An A/B on the same
binary (Linux, the setup above, 2 rounds) removed it:

| Sender | Protection on: goodput / overhead | Protection off |
|---|---|---|
| fixed 4 Gbit/s (not overloaded) | 3.48–3.55 / 0% | 3.46–3.54 / 0% |
| fixed 6 Gbit/s | 2.32–2.55 / 97–125% | 2.37–2.75 / 81–113% |
| fixed 8 Gbit/s | 2.19–2.45 / 144–191% | 2.20–2.39 / 145–188% |
| adaptive, warm | 2.74–2.95 / 28–44% | 3.06–3.39 / 3–8% |

With an adaptive sender, refused datagrams counted as received hid the overload from the
sender's loss signal, and refusing held the backlog at half the buffer, just under the
sender's 10 ms queue signal: the sender never slowed, every warm transfer refused
51,000–78,000 symbols, and only 143–278 of 776 blocks arrived whole. Against a fixed rate,
refusing cost the client ~1 µs per refused datagram (against ~3 µs for a stored one with that
client cost), so it gained nothing over the buffer's drops.

Earlier variants, also gone:

* **An announced rate limit** (control protocol 4, `SessionStats::receive_limit_bps`,
  removed in 5). The client first learned its capacity by falling behind (raising the limit
  while it kept up, cutting it to 0.9× of the rate processed when the backlog passed 2 ms),
  later from the processing speed above. On the Windows testbed a fixed-rate sender that
  followed it got the client's capacity (2.24–2.39 Gbit/s against 1.92–2.14 without), but it
  depends on a sender that listens and reacts a round trip late, and on Linux it did not
  prevent the collapse: at a fixed 7–10 Gbit/s, 7 of 9 transfers following the limit fell to
  2.97–3.67 Gbit/s, against 8 of 9 ignoring it (2.88–4.08).
* **Fixed thresholds** (refusal at 5 ms, stale discard at 10 ms of backlog) fired on stalls
  the buffer absorbs (8 MiB hold 33 ms at 2 Gbit/s): in the Linux matrix at 100 ms RTT and 2%
  loss the client discarded 2.8% of the packets at ~2 Gbit/s (overhead 19%), against 1.1%
  buffer drops without any protection.
* **Refusal at 2 ms**, together with the limit: an adaptive sender's probes pass 2 ms
  routinely, and the buffer absorbs them. Refusing then turned away 1,300–3,300 symbols per
  warm transfer for nothing, and in one series warm goodput fell to 2.15–2.30 against
  2.30–2.34 unprotected.
* **Pausing the newest block in progress** when far behind (its symbols discarded until the
  backlog fell again): the stale discards nearly vanished, but blocks decoded from their
  source symbols alone did not get more common, and goodput did not change.
* On the Windows testbed (fixed thresholds at the time), the protection made no measurable
  difference against a sender at a fixed 4–8 Gbit/s ignoring the client (1.95–2.12 against
  1.92–2.14 Gbit/s), and under an adaptive sender it cut the overhead from 2.7–4.7% to
  0.2–1.7% at the same goodput: the unprotected client's buffer drops look like random loss to
  the sender, which compensates them with repair symbols.

## Rate control (`rate.rs`)

* **Fixed** (`--fixed-rate`): pace at `--max-rate`.
* **Adaptive** (default): delivery-rate based, BBR-like. Inputs are the `SessionStats`
  counters (sampled every ≥ 32 packets or ≥ 20 ms): delivery rate = Δbytes/Δt at the receiver,
  loss = 1 − Δsettled_packets/Δsettled_pn. The *settled* counters (protocol.md) only cover
  packets that trail the newest by more than the reordering depth, computed by the receiver
  from its replay bitmap; plain `packets`/`highest_pn` counted packets overtaken by reordering
  as lost until they arrived, which inflated the loss estimate (and with it every budget),
  above all at session start when the reordering backlog first builds up (measured: +2 to 12%
  extra symbols on the first transfer of a session with ±5 ms independent jitter; now 0%).
  The budget loss estimate is a moving average with a 0.5 s time constant (arithmetic mean
  over the first samples). Per-sample loss is not clamped at 0, only the result.
  * Startup sets the rate to at least 2× the (loss-compensated) delivery rate on every sample,
    and checks growth once per round trip (as in BBR): when the windowed-max delivery rate has
    not grown by 25% for three round trips it switches to probing. Judging growth per sample
    instead left startup after a fraction of an RTT on long paths (found with the emulator: a
    50 ms RTT path ran at a third of the achievable rate). Startup also ends when a round's
    loss exceeds the lowest round loss by 2 points plus three standard errors (rounds of at
    least 1000 packets, so random loss at the initial rate cannot end it): the doubled rate has
    overflowed the bottleneck. The round is judged by its *slices* (one per report, at least
    64 packets): the latest half of them (at least 3) must all show that excess, or the round
    must lose 10 points more than the lowest with at least half of its slices above. Overflow
    loses packets in every slice once the queue is full; outages hit a few. Judged by its
    total, a round with two 1 ms outages (26% of 50 ms rounds at 2% loss) ended startup: in a
    simulation 10 of 20 sessions stopped below half the capacity (down to 0.29 of 4 Gbit/s),
    now 1 of 20 (three consecutive slices hit by outages look like overflow). With fewer than
    4 slices (round trips under ~40 ms) the total decides. A standing queue also ends startup,
    in a round without bandwidth growth (see "Standing queue" below), and both overshoot exits
    reset the bandwidth estimate to the delivery rate of the last max(RTT, 100 ms). Probing
    then starts with a drain phase and two cruise phases (instead of six) before the first
    probe.
  * Then pacing gains cycle `[1.25, 0.75, 1, 1, 1, 1, 1, 1]` (phase ≥ max(RTT, 100 ms)) around
    the windowed maximum delivery rate (window max(10·RTT, 500 ms)). Once the target reaches
    the configured maximum, the sender paces at the maximum in every phase: a probe could not
    go above it to make up for the drain (which cost 3% at a 2 Gbit/s maximum), and loss below
    the path's capacity is random anyway.
  * **Probing again.** A probe phase whose packets were delivered at least 15% faster than the
    cruise phases before it (in a chain of probes: than the previous probe), without a queue,
    is followed by another probe right away (as BBRv2's ProbeBW_UP). A too low estimate (an
    early startup exit, a receiver stall, traffic that left) then grows 25% per probe and
    measurement (~150–200 ms) instead of per 800 ms cycle: a bottleneck that triples is
    reached within a second instead of ~4 s (unit test). A full path ends the chain (delivery
    stops growing, or a queue builds). Loss is no criterion: overflow cannot raise delivery,
    random loss scales with it, and an outage in a probe broke the chain. Comparing each
    probe with the last cruise rate instead of the previous probe kept a full path probing for
    good (a unit test ended at 1.5× the bottleneck). Phases in which the sender ran out of
    data at any point (a transfer's tail, the gap before the next request) are not measured at
    all (no loss, delivery or sender-limited verdict): a cruise phase spanning the gap between
    transfers delivered far below the capacity, the next probe "paid off" against it, and
    behind a full 1 Gbit/s link on Windows the observed loss doubled (3.3 → 6.8%, 10
    standing-queue drains in one 4-transfer run; with the rule 1.8–2.6% per warm transfer and
    no drains, against 2.4–2.7% before the probing changes). A probe cut short that way is
    repeated (up to 3 times in a row) if no probe was measured for a whole cycle or since
    startup: warm transfers last about one cycle, and on Linux every probe of a session fell on
    a transfer's end, leaving the estimate at 2.9 Gbit/s for a client that takes 5. In the
    simulator (transfers of 0.76–0.92 s with 100 ms gaps, capacity raised from 1 to 3 Gbit/s),
    3 of 17 transfer lengths stayed at 0.51–0.69 of the possible rate without the repeat, all
    reach 0.97 with it (`probes_cut_by_gaps_are_repeated`). Repeating every cut probe added
    probes behind a full link (simulated overflow with gaps at 1 Gbit/s 1.86 → 2.51%); with the
    cycle condition it stays at 1.86%.
  * **Bandwidth samples** span max(RTT, 100 ms) of receiver time (25 ms in startup, for fast
    growth), and phases last as long, so a probe is not averaged away with the drain after it.
    Per-report samples (~10 ms) varied by tens of percent with timestamp noise, and a receiver
    that stalls now and then (coding bursts, scheduling) delivers at its peak in any short
    window without a stall: the maximum followed those peaks (Linux: 9.6 Gbit/s samples while
    3 Gbit/s was delivered).
  * **Standing queue.** Pacing alone does not bound the data in flight (BBR has a congestion
    window, TCP a receive window): any error of the estimate above the capacity grows a queue
    at the bottleneck or in the receiver's buffer until it overflows, and deep buffers
    overflow late and sporadically, which the loss comparison below misses. The sender records
    the send time of a packet number every 0.5 ms (`RateController::on_send`; each report
    prunes the records to its newest packet, so a round trip's worth is kept, a few hundred;
    at most 8192 = 4 s, 192 KiB, if reports stop: every queue of the controller has a count
    bound besides its time window, ~550 KiB per session in the worst case); each receiver
    report states its newest packet number and the receiver's time, so report time minus send
    time is the one-way delay plus a constant clock offset (no protocol change). Its minimum
    over 10 s is the delay without a queue; the excess, as minimum over the last
    max(100 ms, RTT/2) (against jitter and the backlog of brief receiver stalls, which clears
    again), is the standing queue. Above 10 ms (above emulated jitter of ±5 ms, below what an
    8 MiB receive buffer holds at 5 Gbit/s), the bandwidth estimate is reset to the delivery
    rate of the last max(RTT, 100 ms) and the sender paces at 0.75× until the queue is gone
    (queue ÷ 0.25, at most max(500 ms, 4·RTT)); the next decision waits for reports on packets
    sent after the drain. It is a reset, not a ceiling: a false alarm costs only the
    estimate's samples. (A first version set a ceiling and, in a simulation with ±5 ms delay
    drift, ended startup on jitter and stayed at 0.44 of 2 Gbit/s.) In startup a queue
    (20 ms filter) holds the rate and ends startup in a round without growth. Drain phases
    whose packets met a queue are not used as random-loss samples. Two details that cost a
    transfer each when missing: queue decisions wait until the delivery window holds no idle
    time (a reset right after the pause between transfers took the rate down to 652 Mbit/s on a
    2 Gbit/s path for a whole transfer), and a delay sample needs a report whose newest packet
    number advanced since the previous report (reports before the first packet carry 0, which
    may be sent only later and faked a minimum 36 ms too low, i.e. a permanent queue).
  * **Overloading the receiver costs throughput.** Loss is cheap for a fountain code in round
    trips, not in CPU: a block whose source symbols all arrive needs no decoding
    (`raptorq` returns them directly), a single missing one needs a full RaptorQ decode
    (~3.5 ms per 1.4 MB block, ~0.7 s of CPU per 256 MiB), and the sender adds repair symbols
    (loss compensation, top-ups). When the receiver is the limit, its drops make it slower,
    which makes it drop more. Linux, fixed rate (`--fixed-rate`), unprotected variant, 50 ms
    RTT, 2 runs × 3 transfers per rate, with 1024-symbol blocks (the default then; the slowdown
    came from their cache footprint, not from the decoding's CPU time, and 256-symbol blocks
    remove it: "Block size and the cache" under Performance):

    | Fixed rate | Transfers without drops | Transfers with drops |
    |---|---|---|
    | 3 / 4 / 5 Gbit/s | 2.70 / 3.47 / 4.20 Gbit/s | none |
    | 6 Gbit/s | 4.67–5.00 | 2.64 (17.6% dropped) |
    | 7–10 Gbit/s | 4.78–5.29 | 3.00–3.91 (3.7–13.5% dropped) |

    At 7 Gbit/s the client processed ~515,000 packets/s in a transfer without drops and
    ~328,000 in one with 12% dropped, busier than before (93–97% against 88%), while the
    sender sent 21% more packets (34,701 top-up symbols). With ±5 ms jitter and 2% loss
    (always decoding) goodput peaked at 2.6–2.8 Gbit/s at 3–3.5 Gbit/s and fell to 2.4–2.6
    with 6–13% drops at 4–5. So the receiver is a bottleneck that must not overflow. A reset
    to the best of several recent delivery windows (instead of the latest) was tried, on the
    assumption that overflow costs only discarded packets; it kept the rate up while the
    client collapsed (Linux: estimate 5.28 Gbit/s with 2.54 delivered, 10.7% dropped) and was
    reverted. The simulator cannot show this: its receivers keep their capacity whatever they
    drop.
  * After a probe that fell short of its rate because the sender ran out of data (a
    transfer's end), the drain phase is skipped: the gap emptied whatever the probe queued,
    and the next transfer began at 0.75× of the estimate for 100 ms.
  * **Sender-limited.** Once the estimate is accurate, a sender whose own speed (CPU) is the
    limit paces at about that speed: drain phases at 0.75× and cruise phases at exactly the
    estimate (which the sender's speed varies around) slowed it for nothing. On Windows the
    sender then waited for the pacer 5% of the time and warm goodput with loss or jitter fell
    8–14% (the old controller's noise-inflated estimate kept even drain phases above what the
    CPU could send). When a probe phase sends less than 90% of its pacing rate (packet numbers
    × the receiver's average packet size) and the queue is below 2 ms, every phase paces at
    1.25×; a queue or a probe that reaches its rate again ends it. (Comparing the probe's
    packet rate with the cruise phase's instead misfired whenever the target dropped between
    the two.) Startup gives the same verdict when it ends without overshoot (growth stopped,
    no loss excess, no queue) and its last round sent below 90% of the doubled rate: the first
    probe can be a transfer away. Warm benchmark transfers on Windows last ~0.8 s, as long as a
    gain cycle, so probes kept falling into the gaps between transfers, which are not measured
    (see "Probing again"); the sender then waited for the pacer 50–150 ms per warm transfer
    (0 ms with the startup verdict). Before, the gap probes themselves set the verdict: their
    sending rate included the gap.
  * **Random versus overflow loss.** Loss costs a fountain code only its bandwidth, so loss
    never slows the sender down as such; random loss is compensated (`rate / (1 − random
    loss)`, capped at 50%), so a lossy path stays full. What must not be compensated is
    overflow loss (a full bottleneck queue, an overloaded receiver): sending above the
    capacity cannot raise goodput. The two differ in how they depend on the rate, and the gain
    cycle provides the experiment:
    * Each phase's packet-number range is recorded (the sender passes its next packet number
      with every `Stats`), and once the receiver's settled counters cover it, its loss is
      measured exactly between the first and last snapshot inside it (at least 64 packets).
      The receiver refreshes its settled counters every 512 packets or 5 ms, so phases are
      measurable down to low rates.
    * **Random loss** is the lowest loss of the drain phases (gain 0.75) of the last 5 s:
      below capacity, nothing overflows. Before any drain phase (startup), the lowest loss of
      intervals of ≥ max(RTT, 100 ms), as before.
    * **Overflow:** when the cruise phases (gain 1; at least 3, up to 6) lose more than the
      drain phases by 1 point plus three standard errors of the difference, the pacing target
      is capped at the cruise phases' delivery rate (total bytes over total time) divided by
      (1 − mean drain loss). Standard errors come from the phases' own spread when larger than
      binomial, so bursty random loss widens the margin instead of triggering it. While
      capped, each set of 6 cruise phases that still loses more than 0.5 points above random
      moves the ceiling halfway to the capacity measured then (a single noisy measurement
      would otherwise persist below the detection threshold). A probe phase without excess
      loss raises the ceiling to what it delivered, if that is 10% above the ceiling (at most
      +25% per probe); the ceiling is dropped once it exceeds the uncapped target.
    * Before, the lowest loss of 100 ms intervals served as the random floor. Overflow loss
      was present in every interval (drain phases are shorter than the intervals), so it was
      learned as random and compensated, and the windowed-maximum bandwidth follows noisy or
      bursty delivery peaks: behind a 1 Gbit/s bottleneck without any random loss the sender
      paced 6–33% above it (6–12% loss, 3–9% symbols beyond K); on Linux an overloaded
      emulated client lost ~24% of the packets.
    * Unit simulations (fluid model: bottleneck FIFO, reports one RTT late carrying the
      newest packet out of the queue, ±2 ms timestamp noise): see "Rate control under
      overflow" in the performance section.
  * Samples taken while the sender was idle (app-limited) can only raise the estimate, and
    old samples are not aged out while idle (as in BBR). Before, the first sample after an
    idle period longer than the window (between transfers, or during a feedback pause)
    became the maximum, collapsing the rate to the minimum and recovering by only 1.25× per
    gain cycle (unit test: 400 Mbit/s fell to 1 Mbit/s after 2 s idle).
* The QUIC control connection uses quinn's BBR congestion controller. With the default (Cubic),
  random loss on the uplink collapsed the client's congestion window and delayed feedback,
  costing ~20% throughput at 10% loss and 100 ms RTT.
* A client's `max_rate_bps` caps the session rate while its transfer is active.
* `Pacer`: token bucket, burst = max(64 KiB, 2 ms of data); waits ≥ 2 ms are spent in the
  command `select!`, shorter ones in `thread::sleep`.

## Changes to the `raptorq` crate

Kept minimal, all additive:

* `SourceBlockEncoder::encode_symbol_into(esi, &mut [u8])`: allocation-free generation of any
  single encoding symbol (source or repair) into a caller buffer, plus
  `source_symbol_count()` and `symbol_size()`. The existing `repair_packets` path allocates
  per symbol and recomputes the systematic constants (each a linear scan of the 477-entry
  table, about ten per symbol); the encoder now caches them in a private `SymbolParameters`
  field. A test checks equality with `source_packets`/`repair_packets`.
* `SourceBlockDecoder::received_symbol_count()` and `source_symbol_count()`; the client uses
  the former for a decoder kept after a failed attempt (it counts that decoder's symbols
  towards K).

Block numbers: raptorq's `PayloadId` has an 8-bit source block number. The transport always
uses 0 there and carries its own 32-bit block ID.

## Performance

Release build, Windows, loopback, AES-256-GCM, 1400-byte UDP payloads (T = 1352),
256 MiB `random:` object, K = 1024 (`transport bench`):

| Loss (server → client only) | Goodput | Packets sent / source symbols − 1 | Minimum possible |
|---|---|---|---|
| 0% | 2.7–3.3 Gbit/s | 0.20% | 0% |
| 10% | 2.55 Gbit/s | 12.50% | 11.1% |
| 30% | 2.04 Gbit/s | 45.68% | 42.9% |
| 10%, K = 8192 | 2.00 Gbit/s | 11.47% | 11.1% |

All blocks decoded on the first attempt. Throughput on loopback is bounded by a single sender
thread and a single receive thread (per-datagram receive on Windows, where quinn-udp does not
batch receives); see AGENTS.md for scaling ideas.

### Block size and the cache

With 1024-symbol blocks, a client at its limit on Linux (i7-10700K: 8 cores, 16 threads,
16 MB L3) collapsed from ~5.3 to ~3 Gbit/s once it started discarding, and in the protection
benchmark the unprotected variant was the slowest (−10% against full protection, bimodal).
Both came from the same cause: the packet threads (the sender thread, the client's receive or
delivery thread) got slower per packet whenever several blocks were being encoded or decoded
at the same time, because those jobs pushed the packet threads' data out of the cache. The
measurements that located it (Linux, unprotected data channel, 50 ms RTT, 256 MiB, 3
transfers per run; `transport::netem=debug` reports the delivery thread's busy time, and on
Linux its CPU time, context switches and page faults; the sender's per-transfer statistics
report the same for its thread):

| Step | Finding |
|---|---|
| Coding threads, fixed 3 Gbit/s, 2% loss (every block decodes, no overload) | Delivery thread's own work per datagram (medians per transfer): 0.86–1.03 µs with 1 coding thread, 1.03–1.06 with 2, 1.10–1.14 with 3, 1.21–1.48 with 4, 1.31–2.24 with 7. Without loss 0.82–0.89 µs with 1 or 7: decoding as such costs the delivery thread nothing |
| Overload by coding threads (fixed 7–10 Gbit/s, 1024 symbols) | 3 threads: 4.78–5.93 Gbit/s; 7 (the default): 3.09–4.92. Matrix: 3 threads faster in every scenario not limited by a bottleneck (+14 to +31%), including lossless loopback, so fewer threads did not slow encoding |
| CPU | ≤ 24% of the machine in use: no CPU saturation |
| Waiting | Thread CPU time equal to busy time (ratio 0.99–1.07 for the sender, ~1.04 for the delivery thread under overload), almost no preemption: the threads compute slower, they do not wait. With 7 coding threads the sender needed 13–50% more CPU per packet for the same work |
| Allocator | glibc tunables that stop arena trimming and memory maps (`GLIBC_TUNABLES`): no change; TLB shootdowns only ~1,000/s |
| Core sharing | Sender, reader and delivery threads pinned to cores of their own (siblings idle), everything else elsewhere: no better, the sender even slower (2.5–2.8 against 1.9–2.2 µs per packet) |
| Coding work by block size (single thread, Windows laptop: algorithmic, not machine-specific) | RaptorQ setup plus decoding with 2% loss: 3,920 / 3,948 / 4,108 µs per MB for 256 / 512 / 1024 symbols: the same work per byte within 5% |
| Block size, 7 coding threads | Sender CPU per packet at 3 Gbit/s with 2% loss: 1.86–2.24 µs (1024), 1.43–1.57 (512), 1.36–1.37 (256). Fixed 10 Gbit/s: 3.63–5.13 Gbit/s (1024), 4.48–6.03 (512), 5.40–5.45 with nothing discarded (256). Halving the interleave at 1024 symbols helped at 3 Gbit/s only |
| Hardware counters (`perf stat`, fixed 10 Gbit/s) | 7 threads, 1024 symbols: 0.63 instructions per cycle, 312 M cache misses; 3 threads: 0.86, 205 M; 7 threads, 256 symbols: 1.02, 111 M |

Each block being encoded or decoded works through all of its symbols plus intermediate ones,
1.5–3 MB at 1024 symbols. The sender reads from the encoders of 8 interleaved blocks (~11 MB)
and the client writes into a similar number of decoders: at 1024 symbols the packet threads'
data alone exceeds the 16 MB L3, and every concurrent job adds to it. At 256 symbols all of it
shrinks fourfold. Fewer coding threads helped for the same reason (fewer jobs at once), but
limiting threads would cap encoding on machines where it is the limit; the block size does
not change the work per byte. The hardware counters cover the whole process, and the slow
configuration also had more work (collapsed transfers), so they are consistent with this
explanation rather than proof of it on their own.

Matrix with the window scaled to the same bytes in flight (`--block-symbols 1024 --window
128`, `512 --window 256`, `256 --window 512`), goodput in Gbit/s:

| Scenario | 1024 | 512 | 256 | Symbols beyond K (1024 / 512 / 256) |
|---|---|---|---|---|
| loopback | 5.00 | 5.90 | 6.69 | 0 |
| rtt50 | 3.72 | 4.39 | 4.79 | 0 |
| rtt100-loss2 | 2.25 | 2.77 | 3.23 | 3.9 / 2.4 / 2.0% |
| rtt100-loss10 | 2.09 | 2.37 | 3.00 | 1.5 / 2.6 / 6.1% |
| rtt50-burst1ms | 2.86 | 3.44 | 3.69 | 3.7 / 4.6 / 4.9% |
| rtt50-cjit-loss2 | 2.61 | 3.15 | 3.61 | 0.7 / 2.0 / 1.4% |
| rtt50-jit5-loss2 | 2.32 | 2.80 | 3.29 | 0.7 / 0.8 / 1.3% |
| bottleneck scenarios | 0.87–1.71 | same | same | similar |

The protection benchmark at 50 ms RTT with 256 symbols: full protection 5.11 Gbit/s (4.44 at
1024), AEAD only 5.15, permutation only 5.39, none 5.41 (sd 0.06; it was 3.98 and bimodal).
At a fixed 6–10 Gbit/s the 256-symbol client was not overloaded at all (4.7–7.7 Gbit/s, every
block decoded from its source symbols alone): the sender is the limit again.

With the new defaults (protocol 5, same machine) the matrix gave 6.85 (loopback), 5.07
(rtt50), 3.21 (rtt100-loss2), 2.90 (rtt100-loss10), 4.32 (burst1ms), 3.96 (cjit-loss2) and
3.56 Gbit/s (jit5-loss2), as with the flags or better. The protection benchmark, all
scenarios, full protection against none: loopback 7.38 / 9.64 Gbit/s (−23%), 10% loss 5.03 /
6.05 (−17%), rtt50 5.68 / 7.35 (−23%), with AEAD only and permutation only in between.

256 symbols became the default (window 512). The cost is in extra symbols at high loss (6.1%
beyond K at 10% loss against 1.5%, overhead 17.9% against 12.7%): small blocks give per-block
budgets and tail margins more relative variance to cover. Most of it was the tail's size
("Tail margins at 256 symbols" below); the tables in the sections below were measured with
1024-symbol blocks unless they say otherwise.

### Tail margins at 256 symbols

Per-block traces (Linux, 100 ms RTT, 2 rounds × 4 transfers per cell, `block send record` /
`block receive record` joined per block; warm transfers; a block counts as tail when its first
budget exceeds the transfer's bulk budget):

| Cell | Beyond K | From tail margins | Bulk first budgets | Top-ups | Tail blocks |
|---|---|---|---|---|---|
| 256 symbols, 10% loss | 4.0–6.1% | 3.3–5.6% | 0.4–0.6% | ~0.1% | 283–447 of 776 |
| 1024 symbols, 10% loss | 1.7–5.0% | 1.4–4.8% | 0.2–0.4% | ~0.05% | 61–139 of 194 |
| 256 symbols, 2% loss | 2.5–3.1% | 2.1–2.9% | 0.1–0.3% | ~0.1% | 340–447 of 776 |

Bulk budgets and top-ups cost little at either size. The tail cost more at 256 symbols for two
reasons: each tail block's margin is twice as large relative to K (σ · sqrt(n p (1 − p)) / K
grows as 1 / sqrt(K); at 10% loss 25–27 symbols, the 10% cap of `tail_max_margin`, against
47–55 of 1024), and the tail held 37–58% of the transfer instead of about one round trip of
blocks. The sender sized it from its pacing rate, 7.5–10 Gbit/s (the `--max-rate` cap: a
sender limited by its own CPU never meets the queue or loss that would hold the rate down)
while it achieved ~5.2 Gbit/s while busy, and from source bytes per block instead of the
packets its budget takes (26% more at 10% loss). Both are now measured: the sending speed
(`SendSpeed`, logged as `send_speed_mbps`) and `K / (1 − p)` packets per block; the sender
statistics log `tail_blocks` per transfer. Windows spot check (one run each, 100 ms RTT, 10%
loss, 3 transfers): beyond K 3.6–4.7% → 2.5–2.8%, no tail top-ups in either, sending speed
3.6–4.0 Gbit/s against a pacing rate of 5.6–5.9.

Linux (diag21, same scenarios, 2 rounds × 4 transfers, against the previous build): the tail
held 187–206 blocks at 10% loss and 207–226 at 2% (sending speed 4.6–5.2 Gbit/s), and the
matrix's symbols beyond K fell by 0.4–1.7 points (rtt100-loss10 4.74 / 4.91% → 3.27 / 3.10%,
rtt100-loss2 2.66 / 2.44 → 1.76 / 1.72, burst1ms 4.96 / 4.99 → 4.09 / 3.59, cjit 1.69 / 1.56
→ 1.33 / 1.30). Goodput did not rise: at 10% loss 4 of 8 transfers waited 147–163 ms at the
end instead of ~100 (one round trip, inherent), with top-ups counted in the tail for blocks
that had been topped up before (second rounds), and matrix rtt100-loss10 fell from 3.00 /
2.99 to 2.67 / 2.90 Gbit/s, burst1ms from 4.25 / 4.28 to 4.03 / 3.95. Hence the tail margin
for every top-up once the tail has started (above). Windows spot check with it (4 transfers,
10% loss): 145–162 tail blocks, end waits 92–101 ms, no tail top-ups, beyond K 2.7–3.0%.

Linux (diag22, 100 ms RTT, 3 rounds × 4 transfers, 9 warm transfers per cell; "late" = end
wait above 125 ms):

| Build | 10% loss: goodput (mean) / beyond K / late | 2% loss: goodput (mean) / beyond K / late |
|---|---|---|
| old tail (pacing rate, source bytes) | 2.56–3.76 (3.49) / 5.27% / 1 of 9 | 3.75–4.11 (3.94) / 2.63% / 0 |
| smaller tail (diag21) | 2.54–3.57 (3.28) / 3.58% / 1 of 9 | 3.57–3.88 (3.74) / 1.69% / 0 |
| smaller tail, top-ups with margin | 3.42–3.59 (3.54) / 3.23% / 1 of 9 | 3.75–3.97 (3.83) / 1.76% / 0 |

Matrix, new against the old tail (2 rounds): beyond K rtt100-loss10 3.26 / 3.30 against 4.88 /
4.34%, rtt100-loss2 1.72 / 1.85 against 2.38 / 2.66, burst1ms 4.01 / 3.93 against 4.80 /
7.40, jit5 1.27 / 1.31 against 2.81 / 1.80; goodput rtt100-loss10 2.98 / 3.09 against 3.20 /
2.81. At 10% loss the waste fell by ~2 points at unchanged goodput (and steadier transfers).
Without loss and at 2% the new build was ~3% slower in every round (warm transfers over
diag21 and diag22: loopback ~7.18 against ~7.41 Gbit/s, rtt50 ~5.59 against ~5.83), where
the tail cannot matter (no top-ups, no late ends): see the per-block buffers under
"Overload".

Final matrix with every change of this round (diag25, 2 rounds, against the build before
them; means including first transfers): goodput loopback 6.76 / 6.65 against 6.70 / 6.73,
rtt50 4.98 / 4.97 against 5.00 / 4.95, rtt100-loss10 3.10 / 3.01 against 3.20 / 3.01,
rtt100-loss2 3.15 / 3.33 against 3.38 / 3.44, burst1ms 4.23 / 4.05 against 4.08 / 4.41,
bottlenecks unchanged; beyond K rtt100-loss10 3.33 / 3.23% against 7.26 / 4.61%,
rtt100-loss2 1.72 / 1.79 against 2.68 / 2.54, burst1ms 4.03 / 4.13 against 5.27 / 4.91, cjit
1.34 / 1.32 against 1.69 / 1.61, jit5 1.32 / 1.33 against 2.91 / 2.50.

### Defaults and the machine

The performance defaults were measured on two machines (Linux i7-10700K: 256 KB L2 per core,
16 MB L3; Windows i7-11850H: 1.25 MB L2, 24 MB L3), so the size of each gain is theirs. Each
default was chosen so that it does not need re-tuning per machine: it is either below every
current cache level it targets, scales with the machine, or depends on the path rather than
the machine.

| Default | What it depends on | On another machine |
|---|---|---|
| 256 source symbols per block | Memory touched by the coding jobs and the packet threads, against the shared last-level cache | Coding work per byte does not depend on the block size (within 5% from 256 to 1024 symbols, a property of the algorithm), so a larger cache only forgoes the fewer extra symbols that larger blocks need at high loss (1.5% against 6.1% beyond K at 10% loss). Only a much smaller cache (a few MB of last-level cache) could call for smaller blocks (`--block-symbols`, window scaled with it) |
| Receive batch of 256 KiB (`udp::RECV_BATCH_BYTES`) | L2 cache per core | At or below the L2 of current x86 and ARM server cores (256 KB to 2 MB); a larger L2 makes the limit unnecessary but costs only a few more system calls (none measurable in the matrix). Without GRO, and on Windows (one datagram per call), it changes nothing |
| Coding threads: half the CPUs | CPU count | Scales by itself; the reason for not using all of them (stalls and cache pressure on the packet threads) is not specific to one machine |
| Socket buffer of 8 MiB | The data rate: it should hold more than the sender's 10 ms queue signal at the client's rate. Linux grants twice the request, 8–16 MiB of datagrams depending on per-packet overhead: ~20–40 ms at 3.5 Gbit/s, 7–13 ms at 10 Gbit/s | Raise it for clients above ~6 Gbit/s (`--socket-buffer`, and `net.core.rmem_max` on Linux). Smaller buffers cost adaptive transfers, larger ones cost an overloaded client (a full queue goes cold in the cache), so not without a reason |
| Window of 512 blocks (~177 MB in flight) | The bandwidth-delay product | The path, not the machine: 10 Gbit/s at 140 ms RTT already needs more (`--window`) |
| Rate control, budgets, tail margins | RTT, loss pattern, statistics | Independent of the machine; a sender limited by its own CPU is recognized at run time (sender-limited mode). Budgets and tail margins are still to re-tune for 256 symbols |
| Linux receive memory returned per quarter of the buffer (drop runs, "Overload") | The kernel | The same in 5.15 and 6.12 (`forward_threshold = sk_rcvbuf >> 2`); no default relies on it |

What differs between machines is how much an overloaded client loses (cache size, memory
bandwidth), not whether the transport works: the receiving end discards the excess either
way. To check a new kind of machine, compare the matrix with these docs and a slowed client
against a fixed rate (`--client-cost 2us --fixed-rate --max-rate 6G` against the adaptive
sender, with `transport::client::receiver=debug`): the receive thread's time per stored symbol
should rise by no more than ~10% under overload, and `sudo perf stat -t` on `rqt-client-rx`
shows whether cache misses are what grows.

### Cost of the data-channel protection

Per operation (`cargo bench -p transport --bench crypto`, criterion, release, AES-NI; 1397-byte
data packets, T = 1352, K = 1024):

| Operation | Time | Runs on |
|---|---|---|
| seal one packet, AES-128-GCM / AES-256-GCM | 242 / 285 ns (5.4 / 4.6 GiB/s) | sender thread |
| open one packet, AES-128-GCM / AES-256-GCM | 254 / 295 ns (5.1 / 4.4 GiB/s) | client receive thread |
| ESI permutation, batches of 32 (as the sender uses it) | 40 ns per ESI (single calls 196 ns) | sender thread |
| encode one source / repair symbol | 23 / 247 ns | sender thread |
| encoder setup per block (plan cached) | 1.56 ms, 1.5 µs per source symbol | coding threads |
| decode a block with 10% repair symbols | 3.8 ms, 3.7 µs per symbol | coding threads |

At ~3.8 Gbit/s on loopback (~340k packets/s) the sender thread has ~2.9 µs per packet:
AES-256-GCM sealing is ~10% of that and the permutation ~1.4%; opening is a similar share of
the client's receive thread.

End to end (`scripts/bench-crypto.ps1`, build with the `insecure-bench` feature, AES-256-GCM,
5 rounds interleaved, 10 warm transfers per cell, standard deviations 0.09–0.35 Gbit/s):

| Scenario | AEAD + permutation | AEAD only | permutation only | neither | normal build |
|---|---|---|---|---|---|
| loopback | 3.69 Gbit/s | 4.06 (+10.0%) | 4.15 (+12.6%) | 4.43 (+20.1%) | 3.87 (+5.0%) |
| loopback, 10% loss | 3.01 | 3.08 (+2.5%) | 3.17 (+5.4%) | 3.33 (+10.6%) | 2.93 (−2.4%) |
| 50 ms RTT | 3.47 | 3.67 (+5.7%) | 3.81 (+9.7%) | 4.22 (+21.5%) | 3.32 (−4.3%) |

* Full protection costs 17–18% of goodput without loss (the unprotected variant is 20–22%
  faster) and ~10% at 10% loss, where RaptorQ work (repair symbols, decoding) takes a larger
  share of each packet's CPU time.
* The AEAD accounts for 5–13%, in line with its share of the per-packet budget above.
* Switching off the permutation gains more (up to 10%) than computing it costs (~1.4%). The
  natural order presumably also makes other work cheaper, e.g. encoding source symbols in
  memory order instead of jumping within each block; not verified.
* The normal build (no switch checks) differs from the feature build with everything on by
  −4.3% to +5.0%, with mixed signs: within noise, so the checks themselves cost nothing
  measurable.

**Linux caveat: emulated scenarios with a fast sender.** On a Linux machine (i7-10700K,
kernel 5.15) the variants without the permutation were sometimes 20–25% *slower* at 10% loss
(4 GiB transfers: 2.9–3.2 instead of 3.8 Gbit/s), and always without AEAD and permutation.
Cause: the sender became faster than the client's emulated receive path, and the overload
queued up inside the emulator instead of being dropped:

* With emulation, the client reads the socket on one thread and decrypts and decodes on another
  (see "Network emulation"). On Linux the socket is read with UDP receive offload (GRO), many
  datagrams per system call, so the reader keeps up with any sender and moves everything into
  the emulator's delay line, which is unbounded. On Windows the reader takes one datagram per
  system call and is itself the limit, so excess packets overflow the kernel socket buffer and
  are dropped, as on a real host. Without emulation there is no delay line either.
* Removing the permutation (40 ns per packet, more in practice) and the AEAD (~290 ns on each
  end) tips the balance: the sender then outruns the delivery thread, which copies each packet
  twice and keeps the emulator's heap. Full protection keeps the sender the slower side.
* The backlog grows to hundreds of milliseconds: feedback arrives that late, the sender fills
  its 128-block window and idles (1–2 s per 4 GiB transfer, against ~10 ms), the rate estimate
  climbs to the 10 Gbit/s cap, and at the end ~30 blocks still in flight need top-ups through
  the queue (`idle_tail_ms` ~240 instead of ~5).

Evidence (`transport::netem=debug`): every slow transfer coincided with "delay line delivered
items late" events (247–322 per session) and sender idle above 0.9 s; fast ones had 0–4 events
and 7–28 ms idle. Without loss (`--link-rate 100G`, emulator on) the same queueing appeared in
the fast variants (51–188 events, up to 1.3 s idle) but cost little goodput, because the client
was the limit anyway. On Windows the same variant had no late deliveries. Ruled out: decoding
cost and failure rate with consecutive repair ESIs (`tests/decode_order.rs`: 3.5–3.6 ms per
block and ~1% failures at K either way), repair-symbol generation (same work for any ESI), and
CPU saturation alone (a Windows run pinned to 4 cores kept the normal order). Plain loopback
results and all Windows results are unaffected.

Fix: the emulated data downlink now models the client's receive buffer (the size the OS
granted for `socket_buffer`, `--socket-buffer`, default 8 MiB): datagrams past their delivery
time wait there for the delivery thread, and arrivals beyond it are dropped and counted
(`receive-buffer drops` in the emulator line), as a kernel drops for an application that does
not keep up. An overloaded client then shows up as loss instead of as queueing delay.

That exposed the next problem: on the Linux machine the emulated scenarios then lost a fifth
of all packets (e.g. 100 ms RTT with 2% loss: 41% overhead, 7.8% beyond K), because the rate
controller compensated overflow loss as if it were random and paced above what the client
could take. The rate controller now tells the two apart (see "Rate control" and "Rate control
under overflow" below), and the delay line uses a FIFO when delivery times arrive in order,
which cuts the emulator's own per-datagram cost at long delays.

Linux rerun after these changes (`bench-matrix.sh`, 4 transfers per scenario): the bottleneck
scenarios are fine (1 Gbit/s, with and without 2% loss: 2.1% beyond K, 4.2% observed loss with
2% configured), and lossless emulated paths lose nothing at 4–5 Gbit/s. **Random loss is
still not resolved**: observed loss (pooled from overhead and beyond K) was ~15% with 2%
configured at 100 ms RTT, ~23% with 10%, ~16% with ±5 ms independent jitter and 2%, but only
~3.4% with correlated jitter and 2%; beyond K 3.5–8.6% (Windows 0.7–3%). The same client takes
4.7 Gbit/s without loss, so pacing above its capacity alone does not explain loss at
~2.5 Gbit/s. Windows cannot reproduce it: there the sender never reaches its pacing target
(`paced_ms` 0–3 of 750 ms, target 4.9 Gbit/s, delivered 3.4–4.1), so its own CPU limits the
rate. Also, a warm 256 MiB transfer at 100 ms RTT lasts ~7 round trips, about one gain cycle,
which leaves the overflow detection little time. The matrix scripts now show where the packets
went (`loss`, `rxbuf`, `pre_emu`).

**Diagnosis: the coding threads starved the packet threads.** Linux, 100 ms RTT with 2% loss
unless noted, 4 transfers of 256 MiB per run, kernel counters around each run (`Udp:
RcvbufErrors` in `/proc/net/snmp`, drops in `/proc/net/softnet_stat`), rayon's global pool of
16 threads except in G:

| Run | Receive-buffer drops per transfer | Observed loss | Goodput | User CPU |
|---|---|---|---|---|
| A adaptive | 29,978 / 0 / 55,110 / 59,772 | 14.3 / 2.0 / 22.5 / 23.4% | 1.38 / 2.64 / 1.98 / 1.95 Gbit/s | 23.9 s |
| B adaptive, no loss | 0 | 0% | 1.85 / 4.06 / 4.02 / 4.13 | 7.7 s |
| C 50 ms RTT, 2% | 5,234 / 0 / 4,599 / 20,118 | 4.4 / 2.0 / 4.1 / 10.7% | 1.93 / 2.94 / 2.88 / 2.47 | 22.3 s |
| D fixed 2.5 Gbit/s | 0 | 2.0% | 2.04–2.10 | 13.0 s |
| E fixed 4 Gbit/s | 17,073 / 0 / 0 / 33 | 9.4 / 2.1 / 2.0 / 2.0% | 2.24 / 2.67 / 2.67 / 2.56 | 18.9 s |
| F fixed 4 Gbit/s, no loss | 0 | 0% | 3.12–3.24 | 6.9 s |
| **G adaptive, 4 coding threads** | **0** | **2.0%** | 1.64 / 3.15 / 3.00 / 3.08 | 12.9 s |
| H 50 ms RTT, no loss, no protection | 25,401 / 7,809 / 23,320 / 0 | 11.0 / 3.6 / 10.1 / 0% | 2.08 / 4.22 / 3.30 / 5.13 | 13.1 s |

The kernel dropped nothing; all extra loss was the emulated receive buffer. In A the delay line
was 20–44 ms late ("delivered items late", ~6,000 datagrams each time) throughout the transfers
with drops and not at all in transfer 2, which had none.

* Without loss every block arrives complete and raptorq copies it out; with any loss each block
  needs a real decode (here ~6–8 ms of CPU: user time 7.7 → 12.9 s for the 776 blocks of a run).
  Server encoding and client decoding shared rayon's global pool, one thread per logical CPU.
  When a burst of blocks needed coding, the pool took every CPU, and the delivery thread waited
  for one, or for the transfer's state lock held by a preempted coding thread, for tens of
  milliseconds: the receive buffer overflowed.
* Drops make blocks lose more, so decodes need more repair symbols, and top-ups need encoder
  rebuilds: more coding work, more stalls. Once in that state a transfer stayed there (A: 3 of
  4 transfers; user CPU 23.9 s against 12.9 s with 4 coding threads).
* With 4 coding threads the same scenario had no drops and the best goodput of all lossy runs.
  Fixed pacing at 2.5 Gbit/s also stayed clean, at 4 Gbit/s only the first transfer overflowed.
* The rate controller amplified it. After each stall the delivery thread catches up at full
  speed, and those delivery samples (up to 9.6 Gbit/s while ~3 Gbit/s was delivered) set the
  windowed-maximum bandwidth, so the sender paced at its 10 Gbit/s cap. The first drain phase
  after startup lost 49%, all of it overflow, and became the random-loss floor until the next
  drain phase (compensation ×2).
* Windows (the same 8-core/16-thread topology) showed no late deliveries. Its sender is slower
  (see above), which limits how much coding work runs at once; whether its scheduler also
  favors the packet threads was not examined.

Fix: encoding and decoding run on their own pool (`coding.rs`), by default half the available
CPUs (8 of 16 here; `--coding-threads` overrides it), so the packet threads always find a CPU.
This applies beyond the emulator: without emulation the client's receive thread delivers the
symbols itself and takes the same state lock. On Windows (interleaved, 2 rounds × 4 transfers,
8 against 16 coding threads) nothing got slower: warm goodput loopback 3.77 → 4.05 Gbit/s,
50 ms RTT 3.64 → 3.74, 100 ms RTT with 2% loss 2.84 → 2.91, with 10% loss 2.54 → 2.63 (and
768 receive-buffer drops → 0, the only drops of the run), the other scenarios within noise;
behind the 1 Gbit/s bottleneck beyond K was 2.2–3.2% either way (it varies that much between
runs of the same build).

Linux with 8 coding threads against 16 (`bench-matrix.sh`, receive-buffer drops in % of the
packets sent): 100 ms RTT with 2% loss 13.1 → 6.0%, with 10% loss 3.1 → 0.5%, 1 ms outages
2.5 → 0.35%, correlated jitter 2.0 → 1.05%. Not fixed: independent ±5 ms jitter (13.3%; most
datagrams then take the delay line's heap, so the emulated client is slower) and the
unprotected variant at 50 ms RTT (`bench-crypto.sh`: 22.5% slower than full protection, some
transfers at 5.1 Gbit/s and others at 2.9–3.6). In both the emulated client is genuinely slower
than the sender, and the transport should then send at the client's rate without extra loss.
It did not, because nothing bounded the queue (see "Standing queue" in "Rate control"):
reproduced on Windows with a 2 Gbit/s bottleneck and a 15 MB queue (`--delay 25ms --link-rate
2G --queue-limit 11000`): 14.5 / 2.3 / 1.2% loss in three transfers, bandwidth estimate
2.10–2.26 Gbit/s on the 2.0 link, startup up to 4.5 Gbit/s, the loss-based ceiling never set.
With the queue-delay limit and windowed bandwidth samples: 4.4 / 0 / 0% (beyond K 2.87 / 1.08 /
0.21% instead of 4.75 / 4.22 / 2.56%), with 2% random loss 5.75 / 1.99 / 2.00%; only the first
transfer's startup still overflows.

On Linux, with the queue-delay limit, windowed samples and the outage changes (`bench-matrix.sh`,
8 coding threads; receive-buffer drops in % of the packets sent, before → after): 100 ms RTT
with 2% loss 6.0 → 1.10%, with 10% loss 0.5 → 0.25%, 1 ms outages 0.35 → 0%, correlated jitter
1.05 → 0%, independent ±5 ms jitter 13.3 → **6.78%** (observed loss 8.77% for 2% configured,
beyond K 4.08%; Windows 0.64%). The bottlenecks and the deep queue behave as on Windows
(observed loss 2.71 / 4.52 / 0.68%, no receive-buffer drops). With 16 coding threads the drops
rise again (3.32 / 0.08 / 0.53 / 1.35 / 9.62%). `bench-crypto.sh` at 50 ms RTT: unprotected
10.0% slower than full protection (17.1% with 16 coding threads), still bimodal: transfers at
2.7–3.2 Gbit/s among others at 4.0–5.4. In the simulator, receiver stalls overflow whatever
the random loss, and random loss does not hide the overflow (`print_receiver_stalls`).

`scripts/trace-bench.sh` on Linux, 50 ms RTT, ±5 ms jitter, 2% loss, 2 runs × 4 transfers per
variant (receive-buffer drops per transfer):

| Variant | Drops per transfer | Mean | Backlog episodes ≥ 20 ms |
|---|---|---|---|
| as in the matrix | 0–11% | 4.1% | 0–3 per transfer, up to 50 ms |
| `--no-reorder` (same jitter, delivery in order) | 0–1.2% | 0.25% | almost none |
| `--coding-threads 4` | 0–14% | 7.3% | as above |
| `--socket-buffer 16M` | 0% | 0% | still 0–2 per transfer, up to 41 ms |

* Not the coding threads: with 4 instead of 7 it was no better. `bench` runs server and
  client in one process, sharing one pool of 7–8 threads on 8 cores / 16 hardware threads.
* Reordering makes the emulated client slower, and the backlogs are no single stalls: the
  larger episodes span 10,000–76,000 late datagrams (up to ~250 ms of traffic) at 25–50 ms
  lateness. The 16 MiB
  buffer absorbs them; 8 MiB holds ~22 ms at 3 Gbit/s. The controller's queue estimate
  (minimum over 100 ms) reaches its 10 ms limit only after the buffer is full, and in the
  sender-limited mode the sender runs at its own speed (pacing 4.9–5.4 Gbit/s), above what the
  client takes with reordering (~3). The drops then raise the loss estimate (to 4–11%), the
  loss dispersion (from ~1 to 80–290) and the top-ups (up to 31,637 symbols per transfer
  instead of ~400): up to 27% more packets for the client to process.
* On Windows, the delivery thread's load (~290,000 datagrams per second; see "Network
  emulation") is 47–52% of wall time without reordering and 57–65% with it: the delay line's
  heap accounted for ~5 points (17–18% against 11–12% for the schedule; 13% with the timing
  wheel that replaced it), and delivery itself (decryption, decoding) for ~8 (44–48% against
  35–41%), which a real receiver of reordered datagrams pays too.
* The bimodal unprotected runs: in the slow session, startup ended at 2.68 Gbit/s on drops
  (the client takes ~5), and all three probes fell on transfer ends (each transfer finished
  while the sender probed), unmeasured. The estimate stayed at 2.9–3.1 Gbit/s for the rest of
  the session, the sender waited for the pacer 511–557 ms per transfer, and each transfer began
  in a drain phase. Hence the probe retry (see "Probing again" in "Rate control").

Open: the controller still reacts to a client's backlog only after ~100 ms (the queue filter),
too late for an 8 MiB buffer at Gbit/s rates when the sender outruns the client. Possible next
steps (not done): the client reports how full its receive buffer got (a protocol change), or
a faster second queue rule (risks false alarms under ±5 ms jitter).

### Rate control under overflow

Overflow loss (a full bottleneck queue, an overloaded receiver) is not compensated any more;
random loss still is (see "Rate control"). Unit simulations (`rate.rs`, fluid model: 1000-packet
bottleneck queue, statistics one RTT late with ±2 ms timestamp noise; last 20 s of 30 s;
`print_simulated_paths`):

| Simulated path | Overflow (before → after) | Delivered after |
|---|---|---|
| 1 Gbit/s bottleneck | 65% → 1.8% | 0.998 Gbit/s |
| 1 Gbit/s bottleneck, 10% random loss | 62% → 2.0% | 0.899 Gbit/s (of 0.9 possible) |
| 1 Gbit/s bottleneck, 2% loss in 10 ms outages | – → 2.2% | 0.963 Gbit/s (of 0.98) |
| no bottleneck (2 Gbit/s maximum), 10% random loss | 0% → 0% | 1.80 Gbit/s (paced at the maximum) |
| bursty delivery: 3 Gbit/s for 10 ms per 100 ms, else 1 Gbit/s | 84% → 5.1% | 1.11 Gbit/s (of 1.2 average) |

The rest is mostly probing (one phase in eight at 1.25×), as with BBR; for the bursty path ~5%
is the minimum even when pacing exactly at its average. The drain floor takes the lowest drain
loss, so bursty random loss is under-compensated by up to its average (as before).

Windows, interleaved before/after (2 rounds × 4 transfers of 256 MiB; goodput of the warm
transfers, the other columns over all transfers including the cold first one):

| Scenario | Warm goodput | Beyond K | Overhead | Loss |
|---|---|---|---|---|
| loopback | 3.88 → 3.93 Gbit/s | 0.00 → 0.00% | 0.00 → 0.00% | 0 → 0% |
| 50 ms RTT | 3.75 → 3.83 | 0.00 → 0.00% | 0.00 → 0.00% | 0 → 0% |
| 100 ms RTT, 2% loss | 2.81 → 2.84 | 0.98 → 0.99% | 3.04 → 3.08% | 1.99 → 2.03% |
| 100 ms RTT, 10% loss | 2.46 → 2.48 | 2.76 → 2.98% | 14.19 → 14.44% | 10.01 → 10.01% |
| 50 ms RTT, 2% in 1 ms outages | 3.28 → 3.20 | 3.15 → 3.11% | 4.74 → 5.28% | 1.51 → 2.03% |
| 50 ms RTT, ±5 ms correlated jitter, 2% | 2.98 → 2.96 | 0.69 → 0.73% | 2.73 → 2.79% | 1.99 → 2.01% |
| 50 ms RTT, ±5 ms jitter, 2% | 2.92 → 2.95 | 0.66 → 0.65% | 2.72 → 2.69% | 2.01 → 1.99% |
| 50 ms RTT, 1 Gbit/s bottleneck | 0.91 → 0.92 | **4.59 → 2.43%** | **12.54 → 6.01%** | **6.93 → 3.25%** |
| same with 2% random loss | 0.91 → 0.91 | **4.75 → 2.86%** | **15.82 → 9.24%** | **9.37 → 5.75%** |

Random-loss scenarios are unchanged within noise (standard deviations 0.07–0.36 Gbit/s); at
10% loss the rate stays fully compensated. Behind the bottleneck, overflow loss and waste
roughly halved; goodput was already at the link's limit (~0.92 Gbit/s of object data on a
1 Gbit/s link after headers), so it barely moves. The remaining ~3% overflow is more than
simulated: these numbers include each session's first transfer with startup, and real delivery
samples are noisier.

With the standing-queue limit and windowed bandwidth samples, the simulator was made more
realistic first: reports carry the newest packet *out of the queue* (a queue delays them as it
delays real ones), and paths can stall or drift. Old controller → new, overflow in steady state
(last 20 s of 30 s) and in the first 2 s (startup included; transfers of a few hundred MiB last
about that long), and the delivered rate:

| Simulated path | Steady overflow | First 2 s overflow | Steady delivered | First 2 s delivered |
|---|---|---|---|---|
| 1 Gbit/s, 1000-packet queue | 2.67 → 1.14% | 11.4 → 6.4% | 0.999 → 0.998 G | 0.903 → 0.867 G |
| same, 10% random loss | 3.11 → 1.14% | 13.7 → 6.1% | 0.900 → 0.898 | 0.811 → 0.778 |
| same, 2% loss in 10 ms outages | 1.54 → 1.88% | 8.8 → 11.9% | 0.958 → 0.967 | 0.860 → 0.853 |
| 2 Gbit/s, 11,000-packet queue | 0.57 → 0% | 14.5 → 0.9% | 2.000 → 2.000 | 1.756 → 1.669 |
| same, 2% random loss | 0.56 → 0% | 14.3 → 0.8% | 1.960 → 1.960 | 1.719 → 1.634 |
| receiver at 6 Gbit/s stalling 20 ms per 100 ms (avg 4.8) | 0.35 → 0.98% | 14.3 → 1.2% | 4.761 → 4.646 | 4.174 → 3.840 |
| no bottleneck, 2 Gbit/s maximum, 10% random loss | 0 → 0% | 0 → 0% | 1.800 → 1.800 | 1.574 → 1.518 |
| same, delay drifting ±5 ms, 2% loss | 0 → 0% | 0 → 0% | 1.960 → 1.960 | 1.754 → 1.662 |
| 1 Gbit/s, delay drifting ±5 ms, 2% loss | 2.31 → 1.48% | 24.5 → 7.7% | 0.979 → 0.968 | 0.897 → 0.851 |
| sender limited to 3 Gbit/s, no bottleneck, 2% loss | – → 0% | – → 0% | – → 2.940 (all it can) | – → 2.406 |
| same, 2.8 Gbit/s bottleneck, 11,000- / 1000-packet queue | – → 0 / 1.98% | – → 0 / 2.3% | – → 2.800 / 2.745 | – → 2.30 / 2.28 |

("Old" was measured by disabling the new mechanisms in the same simulator, before its packet
numbers were rounded up to whole packets; the 10 ms outages vary with that: they are random.)

Costs: the first 2 s deliver 1–8% less (startup samples over 25 ms instead of per report grow
the rate more slowly: per-report samples gave 4–17% more but up to 20% overflow), and a 100 ms
probe at 1.25× exceeds an 11 ms queue, so shallow queues still overflow ~1–2% in steady state.

Windows, interleaved against the previous commit (2 rounds × 4 transfers of 256 MiB; warm
goodput, the other columns over all transfers including the cold first one), after the
sender-limited rule and before the two transfer-start fixes above:

| Scenario | Cold goodput | Warm goodput | Beyond K | Loss |
|---|---|---|---|---|
| loopback | 3.18 → 3.10 Gbit/s | 3.82 → 3.95 | 0 → 0% | 0 → 0% |
| 50 ms RTT | 2.34 → 2.18 | 3.71 → 3.62 | 0 → 0% | 0 → 0% |
| 100 ms RTT, 2% loss | 1.56 → 1.54 | 2.82 → 2.77 | 1.07 → 0.88% | 1.97 → 1.99% |
| 100 ms RTT, 10% loss | 1.46 → 1.51 | 2.56 → 2.56 | 2.69 → 1.91% | 10.04 → 9.94% |
| 50 ms RTT, 2% in 1 ms outages | 1.80 → 1.98 | 3.20 → 3.08 | 3.28 → 2.96% | 1.95 → 1.94% |
| 50 ms RTT, ±5 ms correlated jitter, 2% | 2.12 → 1.98 | 2.96 → 2.87 | 0.66 → 0.61% | 1.99 → 2.01% |
| 50 ms RTT, ±5 ms jitter, 2% | 2.03 → 1.93 | 2.91 → 2.86 | 0.62 → 0.59% | 2.01 → 1.98% |
| 50 ms RTT, 1 Gbit/s bottleneck | 0.83 → 0.82 | 0.91 → 0.90 | 3.39 → 2.81% | **6.05 → 3.39%** |
| same, 2% loss | 0.84 → 0.81 | 0.91 → 0.90 | 3.12 → 2.71% | 6.67 → 5.15% |
| 50 ms RTT, 2 Gbit/s, 15 MB queue | 1.43 → 1.42 | 1.75 → 1.66 (one transfer at 1.00) | **3.87 → 0.79%** | **5.14 → 0.72%** |

Warm goodput is within noise (standard deviations 0.05–0.23 Gbit/s), with a slight lean below
in the jittery and lossy scenarios (2–4%); cold transfers are up to 7% slower (startup). The
1.00 Gbit/s transfer was the reset across the pause between transfers, fixed since: 12 more
transfers on that path ran at 1.79–1.83 Gbit/s warm with 0% loss (cold 1.41–1.42, 0.7–4%).
The first comparison, before the sender-limited rule, had warm goodput 8–14% lower with loss or
jitter.

**Outages in startup.** With 1 ms outages a startup round could show a loss excess from
outages alone and end startup early (`loss_overshoot`, no queue) at a fraction of the capacity,
e.g. 1.6 Gbit/s on Windows; the probe cycle then took several 800 ms cycles to recover, so some
sessions' first transfers ran at 1.1–1.5 Gbit/s and the second was still slow (paced_ms up to
3.1 s per transfer). It cost more than before the standing-queue change: the loss exit resets
the estimate to the delivered rate, and phases last 100 ms instead of 50 ms. Requiring a round
without bandwidth growth for the loss exit too (as for the queue exit) doubled the simulated
first-2-s overflow with bursty delivery (7.7 → 13.9%): a receiver bursting its delivery fakes
growth. Instead the round is judged by its slices, and probes that pay off are repeated (both
in "Rate control"). The simulator models these outages now (Poisson starts, exponential
lengths, 1 ms mean, inside 10 ms steps; `print_outage_paths` averages 10 patterns, since one
shifts with any change of phase timing). Old → new, 2% loss in 1 ms outages:

| Simulated path | Steady overflow | Steady delivered | First 2 s overflow | First 2 s delivered |
|---|---|---|---|---|
| 1 Gbit/s bottleneck | 1.70 → 1.62% | 0.952 → 0.950 G | 4.73 → 5.73% | 0.809 → 0.827 G |
| 2 Gbit/s, 11,000-packet queue | 0 → 0% | 1.916 → 1.914 | 1.11 → 2.52% | 1.478 → 1.556 |
| no bottleneck (4 Gbit/s maximum) | 0 → 0% | 3.917 → 3.918 | 0 → 0% | **2.189 → 2.959** |

Startup now runs up to the bottleneck instead of stopping early on an outage, which costs some
early overflow where there is one. The other simulated paths are unchanged within 1 point
(steady and first 2 s), the bursty-delivery path included (first 2 s 7.7 → 8.6%).

Windows, 50 ms RTT with 2% loss in 1 ms outages, 20 sessions per build alternated (first two
transfers of 256 MiB each), without → with the changes (slices, probing again, unmeasured gap
phases, startup's sender-limited verdict):

| | First transfer | Second transfer | First < 1.6 Gbit/s | Second < 2.5 Gbit/s | Waiting for the pacer (1st / 2nd) |
|---|---|---|---|---|---|
| without | 1.48 Gbit/s | 2.52 Gbit/s | 10 of 20 | 8 of 20 | 1010 / 253 ms |
| with | **2.00** | **3.07** | **0 of 20** | **0 of 20** | 367 / 1 ms |

(Before the gap rule and the startup verdict, an earlier run had 1.95 / 2.99 Gbit/s, 1 and 2
slow sessions, and waited 427 / 4 ms; with the gap rule alone the second transfer waited
51 ms, see "Sender-limited".) Symbols beyond K 2.42 → 3.56%: slow sessions waste less (their
tails hold fewer blocks), which lowers the average without the changes; the old build's fast
first transfers wasted ~2.3%, the new ones ~3.7%. Part of that (~0.3 points, estimated) is
the tail sized from the pacing rate (`tail_block_count`), which in sender-limited mode is
1.25× the estimate (4.9 Gbit/s while ~3.3 were sent); the tail is now sized from the speed
the sender achieves ("Tail margins at 256 symbols"). No receive-buffer or queue drops in
either build: the faster sender does not overrun the client; observed loss above 2% is the
outages' variance (~14 outages per 0.7 s transfer, about ±0.75 points per transfer).

Windows matrix, interleaved without → with the same changes (2 rounds × 4 transfers of
256 MiB; cold = first transfer of each round, warm = the others; beyond K and loss over all):

| Scenario | Cold goodput | Warm goodput | Beyond K | Loss |
|---|---|---|---|---|
| loopback | 3.19 → 3.14 Gbit/s | 3.91 → 3.80 | 0 → 0% | 0 → 0% |
| 50 ms RTT | 2.20 → 2.23 | 3.52 → 3.54 | 0 → 0% | 0 → 0% |
| 100 ms RTT, 2% loss | 1.53 → 1.51 | 2.76 → 2.74 | 0.92 → 1.06% | 2.02 → 2.03% |
| 100 ms RTT, 10% loss | 1.47 → 1.47 | 2.51 → 2.51 | 1.83 → 1.96% | 9.96 → 10.00% |
| 50 ms RTT, 2% in 1 ms outages | **0.76 → 1.98** | **2.59 → 2.99** (sd 0.62 → 0.16) | 2.62 → 3.23% | 2.00 → 2.21% |
| 50 ms RTT, ±5 ms correlated jitter, 2% | 1.88 → 1.93 | 2.72 → 2.84 | 1.05 → 0.61% | 2.01 → 2.01% |
| 50 ms RTT, ±5 ms jitter, 2% | 1.87 → 1.89 | 2.81 → 2.78 | 0.60 → 0.64% | 2.01 → 2.00% |
| 50 ms RTT, 1 Gbit/s bottleneck | 0.81 → 0.80 | 0.90 → 0.91 | 2.90 → 2.70% | 3.43 → 2.96% |
| same, 2% loss | 0.81 → 0.80 | 0.90 → 0.90 | 2.72 → 2.58% | 5.11 → 4.73% |
| 50 ms RTT, 2 Gbit/s, 15 MB queue | 1.42 → 1.42 | 1.83 → 1.80 | 0.83 → 0.81% | 0.76 → 0.70% |

Only the outage scenario changes beyond noise: the old build's slow sessions (cold 0.60 and
0.92 Gbit/s, warm down to 1.56) are gone. Before the gap rule, the same comparison had the
1 Gbit/s bottleneck's loss doubled (3.30 → 6.80%, see "Probing again").

### With emulated latency and jitter

Same setup, adaptive rate control, network emulation in both directions
(`transport bench --size 256M --delay … --jitter … --loss …`). "Overhead" is
`packets sent / source symbols − 1`; "before" is the first version of the transport, before the
fixes the emulator motivated (per-RTT startup, unbiased loss estimate, reordering margin, BBR on
the control connection).

| One-way delay | Jitter | Loss (each direction) | Goodput | Overhead | Before |
|---|---|---|---|---|---|
| 0 | – | 0 | 3.2–3.4 Gbit/s | 0.20% | same |
| 10 ms | – | 0 | 2.52 Gbit/s | 0.21% | 2.47 Gbit/s |
| 25 ms | – | 0 | 1.80 Gbit/s | 0.22% | 736 Mbit/s |
| 25 ms | ±5 ms uniform | 0 | 1.83 Gbit/s | 1.23% | 742 Mbit/s, 4.06% |
| 25 ms | ±5 ms, `--no-reorder` | 0 | 1.79 Gbit/s | 0.20% | 740 Mbit/s |
| 50 ms | – | 0 | 1.36–1.39 Gbit/s | 0.20% | 442 Mbit/s |
| 50 ms | ±10 ms uniform | 2% | 626 Mbit/s | 3.53% | 423 Mbit/s, 10.7% |
| 50 ms | – | 10% | 846 Mbit/s | 12.45% | – |
| 50 ms | – | 10% downlink only | 1.50 Gbit/s | 12.58% | – |
| 50 ms | ±10 ms uniform | 10% | 405 Mbit/s | 14.78% | – |

Observations:

* Throughput falls with RTT mainly because each block waits about one RTT for feedback before
  its top-up, so the 32-block window covers fewer bytes per RTT; `--window` trades memory for
  throughput on long paths.
* Reordering cost 0.4–2.5% overhead with the reordering margin (4% without).
* Loss on the uplink (control channel) cost throughput: feedback rode on ordered QUIC
  streams, so a lost uplink packet delayed all later feedback by about one RTT (head-of-line
  blocking). Fixed later by sending feedback as QUIC datagrams (see "Optimization round").

### Burst loss and correlated jitter

Measured with the version before the optimization round below.
`transport bench --size 256M --delay 25ms …`, emulation in both directions, 4 transfers per
row unless noted. "Received beyond K" is `symbols received / source symbols − 1`: what the
sender over-delivered, independent of how many packets the network dropped (the bench prints
it). Ranges are over the repeated transfers; the realized loss of time-based bursts varies a
lot between transfers because each one sees only a few outages.

| Loss (2% average) | Received beyond K | Realized loss | Goodput (first transfer) |
|---|---|---|---|
| independent | +0.67 … +0.78% | 1.99–2.03% | 1.54 Gbit/s |
| bursts of 10 packets (1 run) | +0.77% | 2.12% | 1.72 Gbit/s |
| bursts of 100 packets | +1.09 … +1.81% | 1.8–3.0% | 1.64 Gbit/s |
| 1 ms outages | +0.43 … +4.39% | 1.2–2.6% | 1.35 Gbit/s |
| 10 ms outages | +0.32 … +4.29% | 0.2–7.6% | 1.46 Gbit/s |
| 50 ms outages (1 run) | +0.28% | 3.42% | 1.56 Gbit/s |

| Jitter (2 transfers each) | Reordering seen by the emulator | Received beyond K | Goodput (1st / 2nd) |
|---|---|---|---|
| ±5 ms independent | 98% of packets, by up to 10 ms | +0.43 … +2.50% | 2.00 / 2.17 Gbit/s |
| ±5 ms, `--jitter-time 20ms` | none | +0.20% | 1.89 / 2.62 Gbit/s |
| σ 5 ms normal, `--jitter-time 20ms` | none | +0.20% | 2.03 / 2.60 Gbit/s |
| ±10 ms, `--jitter-time 5ms` (jitter > τ) | 34–38%, by up to 10–13 ms | +0.43 … +0.56% | 1.90 / 2.38 Gbit/s |
| ±5 ms, τ 20 ms, 2% loss in 1 ms outages | none | +0.66 … +0.90% | 1.50 / 2.20 Gbit/s |

(This jitter table was first published with numbers from a stale build that still contained an
experimental loss-estimator change: restoring a file with `Copy-Item` kept its old
modification time, so cargo did not recompile it. The values above were re-measured with a
clean build of that version.)

Observations:

* Bursts shorter than the interleaving depth behave like independent loss: random block
  selection spreads a 10-packet burst over ~10 of the 32 blocks in the window.
* Bursts of ~100 packets to a few milliseconds cost roughly 0.5–3 extra percent of symbols with
  high variance. An outage takes symbols from every block in the window at once, so all of
  them fall short together and are topped up in the same round, each with its own safety
  margin. Smoothing the loss estimate used for budgets (EWMA weight capped at 5% instead of
  50%) made no measurable difference for bursts.
* Very long outages (≫ RTT) appear to cost little extra (single run: +0.28%): the whole
  window stalls, feedback reports the exact shortfall, and top-ups resume afterwards.
* Correlated jitter removes reordering without hurting throughput. Independent jitter still
  wasted up to 2.5%: reordering inflated the loss estimate (fixed in the optimization round).

### Optimization round

Measured with an explicit matrix (`scripts/bench-matrix.ps1`, 4 transfers per scenario,
256 MiB `random:` objects, emulation in both directions, means including the first transfer
of each session, which also runs the rate controller's startup). "Before" is the version
above, built from git in a separate worktree and run with the same matrix; loopback and 50 ms
rows are from a back-to-back pair of runs (single runs on this machine vary by about ±10%).

| Scenario | Goodput before → after | Received beyond K | Total overhead |
|---|---|---|---|
| loopback | 3.48 → 4.12 Gbit/s | 0.20 → 0.00% | 0.20 → 0.00% |
| 50 ms RTT | 2.55 → 3.52 Gbit/s | 0.23 → 0.00% | 0.23 → 0.00% |
| 100 ms RTT, 2% loss | 1.47 → 2.08 Gbit/s | 0.71 → 0.26% | 2.77 → 2.30% |
| 100 ms RTT, 10% loss | 1.11 → 2.09 Gbit/s | 2.72 → 0.52% | 14.07 → 11.68% (minimum 11.11%) |
| 50 ms RTT, 2% loss in 1 ms outages | 2.02 → 3.11 Gbit/s | 1.37 → 1.47% | 3.35 → 3.47% |
| 50 ms RTT, ±5 ms correlated jitter, 2% loss | 2.00 → 2.77 Gbit/s | 0.72 → 0.27% | 2.80 → 2.32% |
| 50 ms RTT, ±5 ms independent jitter, 2% loss | 1.36 → 2.52 Gbit/s | 1.43 → 0.31% | 3.51 → 2.34% |

Changes, in the order they were found (each verified with the matrix before keeping it):

1. **Oldest-first interleaving** (`interleave_blocks = 8`): with uniform interleaving over all
   32 blocks, budgets ran out simultaneously and the window waited for feedback in waves
   (50 ms RTT: 2.45 → 3.28 Gbit/s).
2. **Feedback as QUIC datagrams**: uplink loss had stalled ordered feedback streams
   (100 ms RTT, 10% loss: 1.17 → 1.91 Gbit/s together with 1).
3. **Large window with encoder eviction**: idle time with every block waiting dropped from
   ~46% to near zero at 100 ms RTT while server memory fell from ~91 MB to ~66 MB.
4. **Lean budgets with a tail margin**: 0 extra symbols and σ = 0 in the bulk, σ = 2 in the
   tail. Without loss the receiver now gets exactly K symbols per block; at 10% loss the total
   overhead is within 0.6 points of the theoretical minimum.
5. **Pre-feedback limit**: fixed transfers that resent up to 50% after a lost `Accept`.
6. **Reordering-proof loss measurement** (settled counters, reordering depth in each feedback
   snapshot, 0.5 s moving average): removed the remaining waste under independent jitter
   (first transfer of a session: up to +12% → 0%).

Tried and not kept:

* Larger fixed windows of full encoders (64–160): same throughput as the eviction design but
  2–5× the memory.
* A smoothed loss estimate as a remedy for burst-loss waste: no effect on bursts. It does help
  under reordering and is part of change 6.

Remaining limits:

* Burst loss of ~1 ms still costs about 1.5% extra symbols with high variance. The suspected
  cause (every top-up carries its own margin) turned out wrong; see "Waste and waiting
  investigation" below.
* Small objects are dominated by round trips: an 8 MiB object at 100 ms RTT completes at
  0.3–0.5 Gbit/s whatever the margins.
* Goodput at 100 ms RTT with loss (~2.1 Gbit/s) is below loss-free 50 ms (~3.5 Gbit/s); each
  top-up round still keeps a block in the window for an extra RTT. (Investigated below: the
  waiting was mostly the pre-feedback pause and the tail.)

### Waste and waiting investigation

Two questions: is the high variance of waste under ~1 ms outages a bug, and what makes
transfers wait for top-ups? Method: per-block records from both ends (initial budget, symbols
sent and top-ups at the sender; symbols received in total and at decoding at the receiver,
joined on `(transfer, block)`), idle time split into bulk and tail, and outlier counts over
48–64 transfers per configuration, since the rare effects below hit ~5% of transfers.

**No packet is critical.** Any K symbols (rarely K + 1) decode a block, so it does not matter
*which* packets are lost, only *how many* per block. A block waits only when fewer than K of
its symbols arrive; it then needs a top-up, which costs a round trip unless other blocks keep
the link busy meanwhile.

**Burst variance is expected.** With 1 ms outages at 2% average loss, 103–107 of 194 blocks of
a transfer lost *nothing*, yet each had been given the average-loss surplus (~2%) in its first
budget, all of it received beyond K. Waste in those blocks was 1.37–1.49% of K; topped-up
blocks added only 0.07–0.10%. Under independent loss every block loses about the average, so
the surplus is used (0.24–0.29% total). How many blocks an outage hits depends on where the
few outages of a transfer fall, hence the variance. The cure is not adding loss to first
budgets in the bulk (`--bulk-loss-factor 0`, waste 1.56% → 0.66% with less variance), which
costs ~5% throughput under independent loss because most blocks then need a top-up.

**An emulator artifact, and a transport weakness it exposed.** About 5% of transfers with
±5 ms jitter and 2% loss wasted 2–17% (3 of 48; one session decayed 6.2 → 2.3 → 0.6%). Cause:
the client's single receive thread read the socket, ran the emulator and decoded. When it fell
briefly behind, datagrams queued in the socket; the emulator timestamps datagrams when read, so
it admitted a backlog of thousands at once and the jitter shuffled the whole burst, reordering
by 10,000–16,000 packets and delivering up to 55 ms late (a real ±5 ms path reorders by ~10 ms).
The sender's tail-loss timeout then fired on blocks whose symbols were merely queued and
resent them from stale feedback (98 timeout top-ups, 60,000 symbols in one transfer), and the
reordering inflated the loss estimate for the rest of the session. Fixes: a separate emulator
delivery thread (above), and the timeout now requires the receiver's `highest_pn` to have
stalled, which also protects real slow receivers. After both: 0 of 64 transfers above 1%
(maximum 0.49%).

**Waiting.** With every block waiting for feedback (`idle_ms`) at 100 ms RTT, 256 MiB:

| | idle in bulk | idle in tail |
|---|---|---|
| no loss, before | 60–70 ms | ~100 ms (1 RTT) |
| 2% or 10% loss, before | 70 ms | ~200 ms (2 RTT) |
| 2% or 10% loss, after | ~0–30 ms | ~100 ms in most transfers |

* The bulk idle was the pre-feedback limit: 16384 packets last ~50 ms at 3.4 Gbit/s, less than
  a round trip, so every transfer paused until its first feedback. The client now advertises
  its buffer (`early_packets`, default 65536); loss-free 100 ms RTT went from 3.31 to
  3.54–3.62 Gbit/s.
* One RTT of tail idle is inherent: the sender learns that the last block decoded a round trip
  after sending it.
* The second RTT under loss was a top-up round for the last blocks, whose first budgets had no
  margin. Tail sizing (above) gives the last round trip of blocks a margin that makes a
  shortfall unlikely across all of them.

Trade-offs, measured interleaved (configurations alternated round by round, 5 rounds, warm
transfers 2–3 of each session only; machine noise is about ±10% between separate runs):

| 100 ms RTT | no tail margin | miss probability 5% | miss probability 20% (default) |
|---|---|---|---|
| 2% loss: goodput / beyond K | 2.58 Gbit/s / 0.26% | 2.69 Gbit/s / 0.87% | 2.85 Gbit/s / 0.73% |
| 10% loss: goodput / beyond K | 2.27 Gbit/s / 0.51% | 2.64 Gbit/s / 1.74% | 2.71 Gbit/s / 1.75% |

| 50 ms RTT, 2% loss in 1 ms outages (miss probability 5%) | goodput | beyond K |
|---|---|---|
| `--bulk-loss-factor 1` (default) | 3.02 Gbit/s | 1.56% (1.06–2.61) |
| `--bulk-loss-factor 0` | 2.99 Gbit/s | 0.66% (0.30–1.04) |

(Under independent loss, factor 0 cost ~5% goodput at 100 ms RTT for ~0.1 points less waste.)

* Tail margins buy 4–16% goodput for 0.5–1.2 points of extra symbols: tail blocks are about a
  fifth of a 256 MiB transfer at 100 ms RTT (more for smaller objects), each with ~2.6σ. On
  links where every byte counts, `--tail-miss-probability 1000 --tail-budget-sigma 0` turns
  them off.
* `--bulk-loss-factor 0` suits bursty links (half the waste, same goodput); the default stays
  1 for independent loss.

Full matrix after this round (`scripts/bench-matrix.ps1`, same scenarios as "Optimization
round"; means include the cold first transfer, the warm transfers 2–4 are listed separately):

| Scenario | Goodput mean (previous round) | Warm transfers | Received beyond K (previous) |
|---|---|---|---|
| loopback | 3.81 (4.12) Gbit/s | 3.84–3.96 | 0.00% (0.00%) |
| 50 ms RTT | 3.48 (3.52) Gbit/s | 3.60–3.76 | 0.00% (0.00%) |
| 100 ms RTT, 2% loss | 2.66 (2.08) Gbit/s | 2.95–2.99 | 0.68% (0.26%) |
| 100 ms RTT, 10% loss | 2.48 (2.09) Gbit/s | 2.72–2.78 | 1.44% (0.52%) |
| 50 ms RTT, 2% loss in 1 ms outages | 2.76 (3.11) Gbit/s | 2.65–3.08 | 1.85% (1.47%) |
| 50 ms RTT, ±5 ms correlated jitter, 2% loss | 2.90 (2.77) Gbit/s | 3.06–3.10 | 0.55% (0.27%) |
| 50 ms RTT, ±5 ms independent jitter, 2% loss | 2.73 (2.52) Gbit/s | 2.90–3.02 | 0.46% (0.31%) |

Loss on long paths gained 19–28% goodput, paid for with tail margins (+0.3–0.9 points beyond
K). The loopback and burst rows are within the machine's run-to-run noise (±10%); the burst
row's goodput is lower in this run but was equal to the previous version in the interleaved
comparison above.

### Tail misses versus overhead

A *tail miss* is a transfer in which some tail block needed a top-up, delaying completion by
about a round trip (counted by the sender as `tail_top_ups`; `idle_tail_ms` shows the delay).
Sweep with interleaved configurations, 4 transfers × 6 rounds per cell, warm goodput:

| 100 ms RTT | tail misses | idle in tail (median / max) | beyond K | warm goodput |
|---|---|---|---|---|
| 2% loss, no tail margin | 24/24 | 207 / 325 ms | 0.26% | 2.36 Gbit/s |
| 2% loss, p = 0.2 | 4/24 | 107 / 110 ms | 0.69% | 2.64 Gbit/s |
| 2% loss, p = 0.05 | 2/24 | 107 / 110 ms | 0.76% | 2.66 Gbit/s |
| 2% loss, p = 0.01 | 1/24 | 105 / 114 ms | 0.80% | 2.71 Gbit/s |
| 2% loss, p = 0.001 (default) | 0/24 (0/44 with a repeat) | 105 / 110 ms | 0.98% | 2.75 Gbit/s |
| 10% loss, no tail margin | 24/24 | 209 / 412 ms | 0.47% | 2.10 Gbit/s |
| 10% loss, p = 0.2 | 5/24 | 106 / 222 ms | 1.45% | 2.21 Gbit/s |
| 10% loss, p = 0.05 | 2/24 | 106 / 219 ms | 1.46% | 2.40 Gbit/s |
| 10% loss, p = 0.01 | 0/24 | 106 / 248 ms | 1.78% | 2.21 Gbit/s |
| 10% loss, p = 0.001 (default) | 0/24 | 106 / 221 ms | 2.12% | 2.46 Gbit/s |

* Under independent loss the binomial model is accurate: the observed miss rate matches the
  target (p = 0.2: 9/48; p = 0.05: 4/48). Going from p = 0.2 to 0.001 costs +0.3 points of
  symbols at 2% loss and +0.7 at 10%. Its average goodput effect is small and below this
  machine's noise: a miss costs one RTT (~13% of a 256 MiB transfer at 100 ms RTT) in ~20% of
  transfers, i.e. ~2–3% on average; the sweep measured +4%, a later interleaved check −5%.
  What p = 0.001 buys is predictability: no transfer took the extra round trip (0/68).
  Without tail margins every transfer pays it: 14–15% less goodput.
* The occasional 2-RTT tail at 10% loss without any tail top-up comes from bulk blocks whose
  top-ups chain into the last round trip; tail misses themselves are gone.

Bursty loss (50 ms RTT, 2% loss in 1 ms outages) breaks the binomial model:

| 1 ms outages | tail misses | idle in tail (median) | beyond K | warm goodput |
|---|---|---|---|---|
| σ ≈ 4 (p = 0.001) | 17/20 | 91 ms | 1.47% | 2.87 Gbit/s |
| σ = 8 | 16/20 | 62 ms | 1.92% | 2.75 Gbit/s |
| σ = 12 | 9/20 | 54 ms | 2.14% | 2.81 Gbit/s |
| σ = 16 | 7/20 | 56 ms | 3.04% | 2.78 Gbit/s |
| σ ≈ 4, interleave 16 | 16/20 | 88 ms | 1.44% | 2.85 Gbit/s |
| σ ≈ 4, interleave 32 | 15/20 | 74 ms | 1.28% | 2.50 Gbit/s |

An outage of ~270 packets lands on the ~8 interleaved blocks, ~34 symbols each, so per-block
loss varies about 6× more than binomial (standard deviation ~28 symbols instead of ~4.6).
Deeper interleaving shrinks a block's share of each outage but spreads the block over
proportionally more outages, reducing the spread only by √I while bunching completions
(lower goodput). Bringing the median tail to one round trip takes σ ≈ 12 (+0.7 points beyond
K); its goodput gain at this RTT is below the measurement noise.

**Dispersion-scaled tail margins** (the default since; see "Tail blocks" above). Interleaved
against the binomial margins, 20 transfers per cell, two runs pooled where marked:

| Scenario | binomial: misses / beyond K | dispersion: misses / beyond K | idle in tail (max) |
|---|---|---|---|
| 1 ms outages, 50 ms RTT (4 runs pooled) | 64/80 / 1.6–1.9% | 25/80 / 3.0–3.5% | 136–217 → 114–188 ms |
| 2% independent loss, 100 ms RTT | 0/20 / 0.90% | 0/20 / 0.95% | unchanged |
| 10% independent loss, 100 ms RTT | 3/20 / 1.87% | 1/20 / 2.38% (within noise) | unchanged |
| ±5 ms jitter, 2% loss, 50 ms RTT | 0/20 / 0.60% | 2/20 / 0.62% | 122 → 67 ms |

Goodput was unchanged within noise in every scenario. Under bursts the measured factor is
60–100 (tail σ 30–40, margins at the 10% cap). The remaining misses come from the long end of
the outage lengths: e.g. one ~2 ms outage spread over four adjacent tail blocks took ~137
symbols from each, 3–20 more than their capped margins. Raising the cap to 25% cost 1.1 more
points without fewer misses at this sample size.

Tried and not kept: a "balanced drain" that picks the last blocks of a transfer in proportion
to their remaining budgets so they finish together (suspecting outages concentrated on the
final, lonely blocks): 6/20 misses with it, 7/20 without, same goodput.

Regression check of this round's other changes (liveness, rate-controller idle handling),
interleaved against the previous commit, 4 rounds × 2 warm transfers, same tail setting:
loopback 3.76 → 3.67, 50 ms RTT 3.53 → 3.48, ±5 ms jitter with 2% loss 2.86 → 2.68, 100 ms RTT
with 2% loss 2.66 → 2.72 Gbit/s (standard deviations 0.07–0.22): no difference beyond noise.
A non-interleaved matrix run had shown all scenarios 5–12% lower, which was machine noise.

## Testing

* Unit tests in every module (`cargo test -p transport --lib`): permutation bijection and
  independence, key schedule and AEAD tamper checks, replay window, layouts, framing, object
  store path safety, random stream random access, rate controller convergence (including
  long-RTT startup and reordering noise), bind flow, out-of-order decoding, emulator model
  (jitter distributions, reordering, loss, bottleneck serialization and tail drop) and delay
  line timing accuracy.
* `transport/tests/end_to_end.rs`: real server and client over loopback — random objects with
  and without emulated loss, files to disk with small blocks, in-memory objects by name and
  digest, empty/tiny objects, concurrent fetches, mutual TLS and token enforcement, untrusted
  server certificates, adaptive rate with AES-128-GCM, latency + normal jitter + loss in both
  directions, an emulated bottleneck, burst loss with correlated jitter, encoder eviction and
  rebuild under loss (tiny encoder budget), the pre-feedback pause (limit lowered to 50
  packets on the server, and separately advertised as 50 by the client), and an overloaded
  client (`client_cost` 40 µs, ~0.3 Gbit/s, 1 MiB buffer) against a sender at a fixed
  400 Mbit/s. These were checked by
  mutation: injecting a panic into the rebuild and resume paths makes them fail, and the
  client-advertised variant passes again when the server ignores `early_packets`.
* Outage tests switch the emulator's `Link::set_blackout` once data flows: an uplink outage
  pauses sending and the transfer resumes; a permanent uplink outage makes the server give up
  ("no feedback"); a downlink outage with feedback still flowing makes it give up ("no data
  arriving"); and the client's stall timeout. Disabling the pause or the no-data check makes
  the corresponding test fail. They use 256-symbol blocks: in test builds raptorq computes the
  encoding plan for K = 1024 in ~6 s, once per encoder started before the first finishes.
* Ignored exhaustive test: `cargo test --release -p transport --lib full_repair_domain -- --ignored`.

## Network emulation (`netem.rs`)

Used by `bench`, `get` and tests to emulate a path without touching interfaces (details and
flags in usage.md). The client creates an `EmulatedPath` with one `Link` per direction; each
`Link` (behind a mutex) decides loss and delivery time for every datagram entering that
direction, so the control and data channels share loss, bottleneck queue and reordering state:

* **QUIC control channel**: the client endpoint is built with
  `Endpoint::new_with_abstract_socket` around `ImpairedSocket`, an `AsyncUdpSocket` wrapper.
  `try_send` pushes datagrams onto the uplink `DelayLine` (never blocks); a reader task feeds
  received datagrams into the downlink `DelayLine`, whose output channel `poll_recv` drains.
* **Data channel**: the client's receive thread only reads the socket and pushes copies of
  received datagrams into a downlink `DelayLine`, which runs on a separate delivery thread
  (`spawn_delivery_thread`) whose callback runs the normal decrypt/decode path; Binds go
  through an uplink `DelayLine`. The emulator timestamps datagrams when they are read, so
  reading must not wait behind decoding (see "Waste and waiting investigation"). Datagrams
  past their delivery time wait in an emulated receive buffer as large as the socket's
  granted receive buffer (`DataSocket::recv_buffer_size`) until
  the delivery thread takes them (batches of 64); arrivals beyond it are dropped
  (`receive_drops`), so a client that cannot keep up loses packets as with a real socket
  instead of queueing them without bound (see "Linux caveat").
* `DelayLine`: a tokio task holding datagrams until their delivery time, ordered by (delivery
  time, sequence): datagrams in order go to a FIFO (without jitter, all of them), the rest to
  a timing wheel (100 µs slots; the earliest slot is sorted when it falls due, so the order
  is exact), and delivery merges both. A min-heap took a logarithmic, cache-unfriendly step
  per datagram with ~10,000 waiting under ±5 ms jitter at Gbit/s rates, on the emulated
  client's delivery thread: 17–18% of its time against 13% with the wheel and 11–12% without
  jitter (Windows, ~290,000 datagrams per second; `print_schedule_cost` measures 91 against
  55 ns per datagram with warm caches). Bounded lines (the client's downlink) log their
  delivery thread's load every 200 ms at debug level (`delivery thread load`: shares of wall
  time in the schedule and in delivery). Timers are
  armed 1 ms early to offset tokio's rounding up to the next millisecond. On Windows,
  `TimerResolution` holds `timeBeginPeriod(1)` while emulation is active: measured tokio sleep
  lateness was ~13 ms with the default 15.6 ms tick and ~1.6 ms with 1 ms resolution.
* Delay lines are unbounded unless a bottleneck with a queue limit is configured; emulation is
  a testing aid and should not be enabled in production.
* **Corruption** (`LinkProfile::corrupt`): after admission, `Link::corruption` decides with
  probability `corrupt` to flip one bit at a uniformly random position (netem's model), counted
  as `corrupted`. `DelayLine::push` cannot reach an item's bytes and never corrupts;
  `push_bytes` (items implementing `AsMut<[u8]>`: the QUIC socket's datagrams, the data
  channel's downlink and the Binds) applies the flip before queueing. No random number is
  drawn without corruption, so seeded links decide loss and delay as before.
* **Burst loss** (`LinkProfile::loss_burst`): a Gilbert model (bad state loses everything, good
  state nothing) parameterized by average loss and mean burst length. `BurstLength::Packets`
  switches state per datagram; `BurstLength::Time` alternates exponentially distributed bad
  and good periods in real time (memoryless, so after long idle gaps the state is simply
  resampled from the stationary distribution).
* **Correlated jitter** (`LinkProfile::jitter_correlation` τ): an Ornstein–Uhlenbeck process
  sampled every τ (knot correlation e⁻¹) with variance-preserving interpolation between knots.
  The value is standard normal at every instant, so uniform jitter maps it through the normal
  CDF and normal jitter scales it. A first version evaluated the Ornstein–Uhlenbeck process at
  every packet; the unit test showed it still reordered by ~4 ms at 250k packets/s because the
  process is rough at millisecond scale, hence the smooth interpolated form, which has delay
  slope ≈ jitter/τ and does not reorder unless jitter ≳ τ.
* netem's per-packet correlation percentages are intentionally not implemented (see usage.md).
* `LinkStats` counts reordered datagrams and the largest overtaking distance, so the bench
  output shows how much reordering a configuration really produced.
