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
| `rate.rs` | `RateController` (fixed / adaptive) and token-bucket `Pacer` |
| `tls.rs` | rustls/quinn configuration, PEM loading, private CA generation (rcgen) |
| `udp.rs` | `DataSocket`: quinn-udp based socket with segmentation offload, batched receive |
| `server/mod.rs` | `Server`: QUIC accept loop, session and transfer handlers, data-channel receive thread |
| `server/session.rs` | `ServerSession` (Bind/challenge state), `SessionRegistry` |
| `server/sender.rs` | Per-session sender thread: block window, scheduling, budgets, pacing |
| `client/mod.rs` | `Client`: connect, binding, background tasks, `fetch` |
| `client/receiver.rs` | Receive thread, `TransferRx` (per-block decoders, parallel decoding, feedback) |
| `client/sink.rs` | Output sinks (memory, file, discard) |

## Threads and tasks

**Server**

* Tokio multi-thread runtime: QUIC endpoint, one task per connection (session stream), one
  task per transfer stream plus a reader task (reads are not cancellation-safe, so every
  stream reader runs in its own task and forwards messages through a channel).
* One data-channel receive thread (own current-thread runtime for socket readiness) for all
  sessions: handles Bind datagrams, demultiplexed by session ID.
* One sender thread per session (plain OS thread, crossbeam channels for commands). It builds,
  seals and sends every data packet of the session.
* Block encoding runs on the rayon pool.

**Client**

* Tokio tasks: session stats reporter, keepalive/re-bind task, session stream reader, and per
  fetch a feedback loop plus a transfer-stream reader.
* One receive thread (own current-thread runtime): replay check, AES-GCM open, dispatch of
  symbols to the transfer's `TransferRx`.
* Decoding runs on the rayon pool; decoded blocks are verified, written to the sink and hashed
  in order on those worker threads.

## Sender: window, scheduling, budgets

Per transfer the sender keeps up to `window_blocks` (default 32) encoded blocks. Encoding
(`SourceBlockEncoder::new`, which uses raptorq's cached encoding plans) is done ahead of time
on rayon; finished encoders join the window.

Per packet:

1. Pick a slot uniformly at random (CSPRNG) from the *sendable* set: active blocks whose
   `sequence < budget`. The set is maintained incrementally (O(1) add/remove).
2. Take the next ESI from the block's `SymbolOrder` (ESIs are precomputed in batches of 32).
3. Write header, encrypted prefix and the symbol straight into the send batch
   (`SourceBlockEncoder::encode_symbol_into`, no allocation), seal in place.
4. Append to a segmentation-offload batch (≤ 64 000 bytes, ≤ OS segment limit); flush when
   full or before waiting.

**Budgets.** A new block gets `budget = ceil((K + 2 + σ·sqrt((K + 2)·p)) / (1 − p))` symbols,
where `p` is the smoothed loss estimate and σ = 1: enough that K + 2 symbols arrive with
≈84% probability (RaptorQ decodes K + h symbols with probability ≈ 1 − 256^−(h+1)).
When a block has used its budget it waits. On feedback, a waiting block is topped up by
`symbol_budget(need, 1, p, σ)` once the feedback covers the block's last packet
(`last_pn ≤ highest_pn`) or a tail-loss timeout `max(2·RTT + 20 ms, 50 ms)` expired. `need`
comes from the receiver (`K − received`, 1 after a failed decode, 0 while decoding; K if the
block is unknown to the receiver). Blocks reported decoded leave the window and free a slot.

This keeps the pipe full (other blocks are sent while one waits) while bounding waste: at
most the σ-margin plus a couple of symbols per block, rather than an RTT's worth of symbols
per block as with blind sending until acknowledgement.

## Receiver

`TransferRx` holds one slot per block: `Idle` → `Collecting(decoder)` → `Decoding { pending }`
→ `Done`. Below K symbols, symbols are inserted into raptorq's `SourceBlockDecoder` on the
receive thread (cheap). The K-th symbol moves the decoder to a rayon worker for the decoding
attempt; symbols arriving meanwhile are queued and fed into a follow-up attempt if the first
fails. This keeps the receive thread from blocking on Gaussian elimination.

Feedback snapshots read `highest_pn` *before* locking the state, and the receive thread
updates `highest_pn` *after* delivering a symbol, so a snapshot always accounts for every
packet up to `highest_pn` (the sender relies on this for top-ups).

## Rate control (`rate.rs`)

* **Fixed** (`--fixed-rate`): pace at `--max-rate`.
* **Adaptive** (default): delivery-rate based, BBR-like. Inputs are the `SessionStats`
  counters (sampled every ≥ 32 packets or ≥ 20 ms): delivery rate = Δbytes/Δt at the receiver,
  loss = 1 − Δpackets/Δhighest_pn.
  * Startup doubles the rate each sample until the windowed-max delivery rate stops growing
    by 25% for three samples.
  * Then pacing gains cycle `[1.25, 0.75, 1, 1, 1, 1, 1, 1]` (phase ≥ max(RTT, 40 ms)) around
    the windowed maximum delivery rate (window max(10·RTT, 500 ms)).
  * The minimum loss over the last 5 s is treated as random (non-congestive) loss and
    compensated (`rate / (1 − loss_floor)`, floor capped at 50%), so random loss does not
    throttle the transfer, while congestion caps the delivery rate itself.
  * Samples taken while the sender was idle (app-limited) can only raise the estimate.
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
* `SourceBlockDecoder::received_symbol_count()` and `source_symbol_count()`, used to decide
  when to hand a decoder to a worker without triggering a synchronous decoding attempt.

Block numbers: raptorq's `PayloadId` has an 8-bit source block number. The transport always
uses 0 there and carries its own 32-bit block ID.

## Performance

Release build, Windows, loopback, AES-256-GCM, 1400-byte UDP payloads (T = 1352),
256 MiB `random:` object, K = 1024 (`transport bench`):

| Simulated loss | Goodput | Packets sent / source symbols − 1 | Minimum possible |
|---|---|---|---|
| 0% | 2.7–3.3 Gbit/s | 0.20% | 0% |
| 10% | 2.55 Gbit/s | 12.50% | 11.1% |
| 30% | 2.04 Gbit/s | 45.68% | 42.9% |
| 10%, K = 8192 | 2.00 Gbit/s | 11.47% | 11.1% |

All blocks decoded on the first attempt. The ESI permutation costs ≈47 ns per symbol.
Throughput on loopback is bounded by a single sender thread and a single receive thread
(per-datagram receive on Windows, where quinn-udp does not batch receives); see AGENT.md for
scaling ideas.

## Testing

* Unit tests in every module (`cargo test -p transport --lib`): permutation bijection and
  independence, key schedule and AEAD tamper checks, replay window, layouts, framing, object
  store path safety, random stream random access, rate controller convergence, bind flow,
  out-of-order decoding.
* `transport/tests/end_to_end.rs`: real server and client over loopback — random objects with
  and without (simulated) loss, files to disk with small blocks, in-memory objects by name and
  digest, empty/tiny objects, concurrent fetches, mutual TLS and token enforcement, untrusted
  server certificates, adaptive rate with AES-128-GCM.
* Ignored exhaustive test: `cargo test --release -p transport --lib full_repair_domain -- --ignored`.
