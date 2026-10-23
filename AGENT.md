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
cargo test -p transport                      # unit + end-to-end tests (~15 s)
cargo test -p raptorq --release              # upstream suite
cargo test --release -p transport --lib full_repair_domain -- --ignored   # exhaustive PRP check
cargo clippy -p transport --all-targets      # keep warning-free
cargo fmt -p transport                       # do not reformat raptorq wholesale
cargo run --release -p transport -- bench --size 256M --loss 0.1
```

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

## Testing aids

* `ClientConfig::simulated_loss` / `--simulate-loss` / `bench --loss` drop received datagrams
  before processing (random loss model).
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
* Rate control: delay-based congestion signal, ECN, fairness tests with competing flows.
* Path MTU discovery (today the configured payload size is validated by full-size Bind/
  BindAck, failing with a clear error if too large).
* Server resource limits (sessions per client, concurrent transfers, memory budget), and
  counting AEAD failures against an integrity limit.
* Resumable transfers / range requests (blocks are independent, so a completed-block set is
  enough state), per-block digests for streaming verification.
* QUIC-style header protection for packet numbers.
