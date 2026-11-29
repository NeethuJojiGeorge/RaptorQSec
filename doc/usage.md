# Usage

Build: `cargo build --release -p transport` (binary `target/release/transport`).
Logging goes to stderr; set `--log debug` or `RUST_LOG`.

Every command accepts `--coding-threads N`: threads for RaptorQ encoding and decoding (default
half the CPUs; `bench` runs server and client in one process, so they share them). More threads
than that let coding bursts occupy every CPU, and the threads that send and receive packets
then stall long enough to overflow receive buffers (measured on Linux: see "Linux caveat" in
`doc/design.md`). `bench` and `get` print the number in use.

## Certificates

```
transport gen-certs --out-dir certs --name server.example.com --name 203.0.113.10
```

Writes a private CA (`ca.pem`, `ca.key`), a server certificate for the given names
(`server.pem`, `server.key`) and a client certificate (`client.pem`, `client.key`,
`--client-name` sets its common name). Defaults: `localhost`, `127.0.0.1`, `::1`. Any other
PKI works as well (PEM certificates, PKCS#8/PKCS#1/SEC1 keys).

## Server

```
transport server --listen 0.0.0.0:4433 --data-port 4434 \
    --cert certs/server.pem --key certs/server.key \
    --client-ca certs/ca.pem --token "$TOKEN" \
    --root /srv/files --max-rate 2G
```

| Option | Meaning |
|---|---|
| `--listen` | QUIC control address (UDP) |
| `--data-port` | UDP data-channel port on the same IP |
| `--client-ca` | Require client certificates from this CA (mutual TLS) |
| `--token` | Require this token (repeatable). Without `--client-ca`/`--token` anyone may connect |
| `--root` | Serve files below this directory as `name:<relative/path>` |
| `--no-index` | Do not hash files at startup (`sha256:` then finds only already-hashed files) |
| `--no-file-hash` | Do not compute SHA-256 of files (clients cannot verify end to end) |
| `--no-random`, `--max-random-size` | Disable or bound `random:` objects |
| `--max-rate`, `--initial-rate`, `--fixed-rate` | Rate control (bits/s, e.g. `500M`, `10G`) |
| `--max-udp-payload` | Largest datagram (default 1400; symbols are 45 bytes smaller) |
| `--socket-buffer` | Send/receive buffer of the data socket, 64K to 1G (default 8M; `bench` uses it on both ends). Linux grants at most `net.core.rmem_max`/`wmem_max`; the transport warns when it got less |
| `--block-symbols` | Max source symbols per block (default 256, ≤ 56403). Larger blocks spend fewer symbols beyond K at high loss but are slower: concurrent encoding and decoding of large blocks pushes the packet threads' data out of the CPU cache (design.md, "Block size and the cache") |
| `--window` | Blocks per transfer in flight, i.e. sent but not yet reported decoded (default 512, ~177 MB at the default block size); should cover the bandwidth-delay product, so scale it with `--block-symbols` |
| `--max-encoders` | Block encoders held in memory per session (default 24, at least 2 × `--interleave`) |
| `--interleave` | Each packet is drawn at random from this many oldest blocks with budget left (default 8; 0 = all) |
| `--extra-symbols` | Symbols beyond K in a block's first budget (default 0) |
| `--budget-sigma` | Budget safety margin of bulk blocks in standard deviations of the expected losses (default 0) |
| `--bulk-loss-factor` | Fraction of the estimated loss rate added to bulk blocks' first budgets (default 1; 0 relies on top-ups for all losses) |
| `--tail-miss-probability`, `--tail-budget-sigma` | Tail blocks (sent in the transfer's last round trip) get a margin chosen so that the chance any of them needs a top-up round trip is at most this probability (default 0.001), and at least `--tail-budget-sigma` standard deviations (default 2) |
| `--binomial-tail` | Size tail margins for independent loss only. By default they are scaled by the measured spread of per-block losses, which is much larger under bursty loss (outages) |
| `--tail-max-margin` | Largest tail margin added for bursty loss, as a fraction of a block's source symbols (default 0.1; the margin for independent loss is never cut) |
| `--feedback-timeout` | Give up a transfer (the client gets an error) after this long without feedback from the client, or with data sent this long ago still unreported by its feedback (default 10s). Sending pauses already after max(1 s, 4 RTT) without feedback and resumes when it returns |
| `--prp-rounds` | Feistel rounds of the ESI permutation (default 12) |
| `--aead` | Allowed algorithms (`aes-256-gcm`, `aes-128-gcm`) |
| `--no-gso` | Disable UDP segmentation offload |

Open both UDP ports in firewalls. Server memory per session is bounded by the encoders:
about `2 × max_encoders × block_symbols × symbol_size` (≈ 17 MB with the defaults). Blocks
waiting for feedback keep only metadata; if one needs a top-up after its encoder was evicted,
the encoder is rebuilt. The client holds a partially received block (up to
`block_symbols × symbol_size`) for each block in flight that it has not decoded yet.

`--interleave` trades throughput against loss-burst spreading. Smaller values stagger block
completions so fewer blocks wait for feedback at once (higher throughput on long paths). But
each block's packets are then denser in time, so a burst of consecutive losses hits fewer
blocks harder (more top-ups), and an on-path attacker dropping a contiguous run of packets
hits at most `--interleave` blocks rather than the whole window. Block and ESI identities stay
encrypted either way.

## Client

```
transport get name:dir/file.iso -o file.iso --server server.example.com:4433 \
    --ca certs/ca.pem --cert certs/client.pem --key certs/client.key --token "$TOKEN"
transport get sha256:<64 hex digits> -o copy.bin ...
transport get random:42:10G ...            # verified, not stored
```

Without `-o` the object is verified and discarded. Options: `--server-name` (certificate name,
default: host of `--server`), `--max-rate`, `--block-symbols`, `--max-udp-payload`, `--aead`,
`--early-packets` (packets buffered while a transfer's `Accept` is delayed, default 65536 ≈
90 MB worst case; the server sends no more than this before the client's first feedback),
`--stall-timeout` (fail when no data arrives for this long, default 30s), `--socket-buffer`
(data socket buffers, default 8M; with emulation also the emulated receive buffer), and the
network emulation flags below.

Sizes accept binary suffixes (`64K`, `10M`, `1.5G`); rates decimal ones (`500M` = 500 Mbit/s);
durations `s`, `ms`, `us` (a bare number is milliseconds).

## Benchmark

```
transport bench --size 1G --repeat 3 [--fixed-rate --max-rate 2G] [--block-symbols 4096] \
    [--delay 25ms --jitter 5ms --loss 0.01 --link-rate 500M]
```

Runs server and client in one process on loopback with mutual TLS and prints goodput,
overhead (`packets sent / source symbols − 1`), observed loss and, with emulation, the
emulator's per-direction counters and the measured RTT; datagrams the client rejected
(corrupted, replayed or forged) when there are any. `--stall-timeout` (default 30s) fails a
transfer when no data arrives for that long.

The benchmark scripts exist for Windows (PowerShell) and Linux (bash 4.3+; `scripts/common.sh`
holds shared helpers). They take the same options, as `-Name` and `--name` respectively:

| Windows | Linux | What |
|---|---|---|
| `scripts\bench-matrix.ps1` | `scripts/bench-matrix.sh` | `bench` over a matrix of emulated paths |
| `scripts\bench-crypto.ps1` | `scripts/bench-crypto.sh` | cost of the AEAD and the permutation (below) |
| `scripts\bench-corrupt.ps1` | `scripts/bench-corrupt.sh` | corrupted packets against the same rate of loss, with and without the AEAD and the permutation (below) |
| `scripts\trace-bench.ps1` | `scripts/trace-bench.sh` | one scenario with the rate-controller and emulator logs, summarized per transfer (diagnosis) |
| `scripts\remote-server.ps1` | `scripts/remote-server.sh` | server side of a two-machine benchmark |
| `scripts\remote-bench.ps1` | `scripts/remote-bench.sh` | client side of a two-machine benchmark |

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-matrix.ps1 -Label main
bash scripts/bench-matrix.sh --label main
```

Each script's header (or `--help`) documents its options.

### Comparing sender builds on one machine

`bench` shares one process (allocator, coding threads, caches) between server and client, so
a client-side change can move the sender's speed by several percent (design.md, "Overload").
To compare servers, run them as separate processes on separate physical cores, with the same
client for every server (Linux; here core *i* is CPUs *i* and *i*+8):

```
transport gen-certs --out-dir /tmp/rqt-certs
taskset -c 0-3,8-11 ./server-build --log "error,transport::server::sender=debug" server \
    --listen 127.0.0.1:4433 --data-port 4434 \
    --cert /tmp/rqt-certs/server.pem --key /tmp/rqt-certs/server.key &
taskset -c 4-7,12-15 ./client-build --log error get random:1:256M --server 127.0.0.1:4433 \
    --ca /tmp/rqt-certs/ca.pem --repeat 4 [--delay 25ms]
kill %1
```

Compare the sender statistics' `thread_cpu_ms` per packet with round means (one server run
per round) over 4–6 interleaved rounds: thread placement moves a run by up to ±6%.

### Between two machines

`bench` runs both ends in one process. Between machines, `transport server` runs on one and
`transport get` on the other; `get --repeat N` fetches N times in one session, so transfers
after the first are measured with the rate controller already adapted to the path, like
`bench --repeat`. The `remote-*` scripts wrap this, interleave variants and scenarios, and
summarize:

1. Build the same commit on both machines (`cargo build --release -p transport`). The
   operating systems may differ.
2. On the server machine, start the server. The first run creates certificates for the names
   or addresses clients will connect to:
   ```
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\remote-server.ps1 -Names 192.168.1.10,server.lan
   bash scripts/remote-server.sh --names 192.168.1.10,server.lan
   ```
3. Copy `certs/ca.pem`, `certs/client.pem` and `certs/client.key` to `certs/` on the client
   machine (`client.key` is secret; e.g. `scp`).
4. On the client machine:
   ```
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\remote-bench.ps1 -Server 192.168.1.10 [-Size 64M] [-Scenarios "real=;loss2=--loss 0.02"]
   bash scripts/remote-bench.sh --server 192.168.1.10 [--size 64M] [--scenarios "real=;loss2=--loss 0.02"]
   ```
   Scenarios add `get` flags, typically the client's network emulation on top of the real
   path; `real=` (the default) uses the path as it is. The summary has warm and cold goodput
   in Mbit/s, symbols received beyond K, total overhead and observed loss.

For the cost of the protection between machines, build the `insecure-bench` variant on both
(below), start the server with `-Crypto` / `--crypto` (one server per variant on ports
4433, 4435, 4437, 4439, plus 4441 with `-NormalExe`) and run the client with `-Crypto`
(`-Normal` adds the normal build).

Checklist:

* **Firewall:** the server needs inbound UDP on its QUIC port and data port (4433–4434;
  4433–4442 with `-Crypto`). The scripts print the commands. The client needs no inbound rule:
  the server only answers the client's own packets.
* **NAT:** a client behind NAT works (its address is validated by Bind, kept alive every
  10 s). A server behind NAT needs both UDP ports forwarded.
* **MTU:** the default 1400-byte UDP payloads need a path MTU of 1428 bytes (IPv4) or 1448
  (IPv6). Through tunnels (WireGuard, many VPNs) pass `--max-udp-payload 1200` to the client
  (`-Extra` / `--extra`); a too large payload fails at connect, when the data channel's Bind
  is validated.
* **Certificate names:** the client's `--server` must be one of the names given at generation
  (else `--server-name`). Delete `certs/` to regenerate.
* **IPv4/IPv6:** the scripts' default bind address `0.0.0.0` accepts IPv4 only, and the client
  connects to the first address its `--server` name resolves to. A name that resolves to IPv6
  first (`localhost` often does) then times out; use the IPv4 address, or start the server with
  `-Bind ::` / `--bind ::` (dual-stack on Linux by default, IPv6 only on Windows).
* **Leftover servers:** Ctrl+C or `-StopAfter` / `--stop-after` stop the script's servers. If
  the PowerShell script is killed instead, its servers keep running
  (`Get-Process transport | Stop-Process`).
* **Socket buffers:** the transport requests 8 MiB send and receive buffers for its data
  socket (`--socket-buffer`). Linux silently caps requests at `net.core.rmem_max`/`wmem_max`
  (often 208 KiB), which at Gbit/s rates drops packets whenever a thread is briefly busy; raise
  the limits to at least the requested size, e.g. for the default
  `sudo sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608` (add them to
  `/etc/sysctl.conf` to keep them). `transport` warns when it got less than requested (at the
  default log level), and the Linux scripts check before running. Windows has no such limit:
  it grants what is requested (checked up to 1 GiB), so there is nothing to set.
* **Versions:** both ends must run the same protocol version (checked at connect); build the
  same commit.

Mixing Windows and Linux is supported: the wire format is platform-independent (big-endian
data packets, postcard-encoded control messages over QUIC). The platforms differ in
performance only, e.g. Windows receives one datagram per system call (no UDP receive
offload), which can make a Windows client's receive thread the bottleneck sooner.

### Cost of the data-channel protection

Per-operation costs (packet seal/open with AES-128/256-GCM, ESI permutation, and RaptorQ
encoding/decoding for comparison):

```
cargo bench -p transport --bench crypto
```

End to end, a build with the `insecure-bench` feature adds two `bench` flags that switch the
protection off: `--insecure-no-aead` (packets in clear text, not authenticated) and
`--insecure-no-permutation` (ESIs in natural order). Build it in its own target directory so
the normal binary stays untouched, and compare all four combinations interleaved:

```
cargo build --release -p transport --features insecure-bench --target-dir target\insecure
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-crypto.ps1 [-Rounds 5] [-OnlyList loopback] [-NormalExe target\release\transport.exe]

cargo build --release -p transport --features insecure-bench --target-dir target/insecure
bash scripts/bench-crypto.sh [--rounds 5] [--only loopback] [--normal-exe target/release/transport]
```

Such builds also add the flags to `server` (`--insecure-no-aead`, `--insecure-no-permutation`)
and `get` (`--insecure-no-aead`; the permutation is the sender's choice). Without the AEAD both
ends must agree, otherwise the data channel's Bind fails at connect after 10 s ("no BindAck
received", whose stated causes, blocked UDP or a too large payload, do not apply then). Never
use such a build for real transfers; normal builds do not have the flags.

### Corrupted packets

`--corrupt P` (emulation, below) flips one bit in a share P of the packets in each direction.
The data channel's AEAD rejects them before their symbol is used, so they cost what lost
packets cost; the bench report then shows `client rejected N datagrams` next to the emulator's
`N corrupted`. `bench-corrupt` runs, interleaved on the same emulated paths (2 and 50 ms RTT),
no impairment, loss P and corruption P (default 2%), each under the four protection settings of
`bench-crypto` (AEAD and permutation each on or off). It needs the `insecure-bench` build
(above), which runs every row; `-NormalExe`/`--normal-exe` adds the normal build. The table
gives each row's warm goodput relative to full protection under the same impairment
(`vs_full`) and to the same protection without impairment (`vs_clean`), symbols beyond K,
observed loss, rejected datagrams per transfer and failed sessions. Without the AEAD nothing
detects corruption, so those corruption rows fail (a decoded block does not match, or a
corrupted packet number stalls the transfer until `--stall-timeout`, 5 s in the script), and
the first error of each is printed. The default (3 rounds) takes about 7 minutes:

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bench-corrupt.ps1 [-Rate 0.02] [-Rounds 3] [-OnlyList rtt50] [-NormalExe target\release\transport.exe]
bash scripts/bench-corrupt.sh [--rate 0.02] [--rounds 3] [--only rtt50] [--normal-exe target/release/transport]
```

## Network emulation (netem-like)

`bench` and `get` can emulate a network path inside the client process, similar to Linux
`tc qdisc ... netem`, without configuring interfaces or needing privileges. The client applies
the impairments to *every* datagram it sends and receives, on both the QUIC control channel and
the UDP data channel, so feedback and RTT estimates see the same path as the data. With `get`
the emulation is added on top of the real network to a real server.

| Flag | netem equivalent | Meaning |
|---|---|---|
| `--delay 25ms` | `delay 25ms` | One-way delay per direction (RTT grows by twice this) |
| `--jitter 5ms` | `delay 25ms 5ms` | Delay variation |
| `--jitter-distribution uniform\|normal` | `distribution normal` | Uniform in `delay ± jitter` (default, as netem) or normal with σ = jitter (clamped at 0) |
| `--jitter-time 20ms` | (see below) | Correlation time: the delay drifts smoothly instead of being independent per packet |
| `--no-reorder` | (netem reorders) | Keep packets in order despite jitter |
| `--loss 0.01` | `loss 1%` | Average loss probability (`--simulate-loss` is an alias) |
| `--loss-burst 50pkt` / `5ms` | `loss gemodel` | Lose packets in bursts (Gilbert model) with this mean burst length, in packets or as outage duration |
| `--corrupt 0.01` | `corrupt 1%` | Flip one bit at a random position in this share of the delivered packets (the AEAD and QUIC reject them like lost ones) |
| `--link-rate 100M` | `rate 100mbit` | Bottleneck rate in bits/s |
| `--queue-limit 1000` | `limit 1000` | Packets that may wait for the bottleneck before tail drop |
| `--downlink-only` | netem on one host | Impair only server → client (default: both directions) |
| `--client-cost 3.5us` | (none) | Extra work (busy waiting) per symbol the client stores: a slower client, so that a sender can overload it. Testing aid; works without emulation too (does not turn it on) |
| `--recv-batch 8` | (none) | Messages per receive call on the client's data socket (each up to 64 coalesced datagrams with GRO); default: as many as fit in 256 KiB (2 with GRO, 32 without on Linux); `--recv-batch 32` restores the platform maximum. Testing aid |

Per direction the model is: loss on entry → bottleneck FIFO (serialization at `--link-rate`,
tail drop beyond `--queue-limit`) → delay + jitter; an admitted packet is corrupted with
probability `--corrupt` (counted as `corrupted` in the emulator line, delivered all the same).
Unlike netem, `--queue-limit` counts only packets waiting for the bottleneck, not packets in
the delay stage, so large delay × rate products do not cause drops. Timing precision is about
1 ms (the emulator raises the Windows timer resolution to 1 ms while active). Duplication is
not emulated.

Datagrams are timestamped when the emulator reads them from the socket, so with emulation the
client uses one thread that only reads and admits datagrams and another that delivers, decrypts
and decodes them. With a single thread, a briefly overloaded client left datagrams queued in
the socket, and the emulator admitted thousands of them at once and reordered them across the
whole backlog (up to ~50 ms instead of the configured ±5 ms). If the reader itself falls
behind (`transport::netem=debug` logs late deliveries), results are not representative.

When the delivering thread is the one that falls behind (a sender faster than the client can
decrypt and decode; on Linux, where the reader takes many datagrams per system call), arrived
datagrams wait in an emulated receive buffer as large as the receive buffer the OS granted
the client's socket (`--socket-buffer`, default 8 MiB), and the overflow is dropped like a
kernel drops it, shown as `receive-buffer drops`. Without this
bound the backlog grew without limit and turned client overload into hundreds of milliseconds
of delay. Receive-buffer drops with a sender that is not faster than usual point at a
delivery thread slowed by concurrent encoding and decoding (waiting for a CPU, or its data
pushed out of the cache by large blocks): compare `--coding-threads` and `--block-symbols`
settings.

A client that falls behind lets its receive buffer drop the excess; the server's rate control
sees that as loss and slows down (design.md, "Overload"). To try it where the client is
faster than the sender (Windows, or Linux with the default block size), slow the client down
with `--client-cost`; a fixed rate ignores the client, an adaptive one adjusts:

```
transport bench --size 256M --repeat 3 --delay 25ms --client-cost 2us --fixed-rate --max-rate 6G
transport bench --size 256M --repeat 3 --client-cost 2us --fixed-rate --max-rate 6G   # no emulation
```

**Burst loss** (`--loss-burst`) keeps the average loss at `--loss` but concentrates it in
bursts: in a *bad* state every packet is lost, in a *good* state none (netem's `gemodel` with
`1-h = 100%`, `1-k = 0`).

* `--loss-burst 50pkt`: bursts of 50 consecutive packets on average, whatever the packet rate.
* `--loss-burst 5ms`: outages lasting 5 ms on average, separated by good periods of mean
  `5 ms × (1 − loss) / loss`. At Gbit/s rates a millisecond is a few hundred packets, so this
  is the natural way to describe link outages. The two directions have independent outages.

With few long outages per transfer, single runs vary a lot (the realized loss of a 1 s
transfer with 10 ms outages at 2% can be anywhere from 0 to 5%); use `--repeat` and compare
the "symbols received vs source symbols" figure, which measures the transport's waste
independently of how much was lost.

**Correlated jitter** (`--jitter-time τ`): without it, every packet draws its own jitter, so
packets microseconds apart can differ by `2 × jitter` and are reordered heavily (netem
behaviour). With it, the delay follows a smooth random process: it keeps the configured
distribution and spread, but neighbouring packets see almost the same delay, it is correlated
≈ 0.56 after τ and ≈ 0.2 after 2τ, and it changes at a rate of about `jitter / τ`. Packets are
then not reordered unless the jitter is comparable to τ (e.g. `--jitter 5ms --jitter-time 20ms`
never reorders; `--jitter 10ms --jitter-time 5ms` reorders by up to ~14 ms). This resembles
queueing delay that grows and shrinks over tens of milliseconds.

netem's per-packet `CORRELATION` percentages (`delay 100ms 10ms 25%`, `loss 1% 25%`) are
deliberately not provided: the netem manual notes they are not a true statistical correlation,
and since they act from one packet to the next, their time scale shrinks to microseconds at
Gbit/s packet rates.

Each bench report shows, per direction, packets offered, lost, queue drops and how many packets
were reordered (and by how much at most), plus receive-buffer drops when there were any.

Examples:

```
transport bench --size 256M --delay 25ms --jitter 5ms                 # 50 ms RTT, heavy reordering
transport bench --size 256M --delay 25ms --jitter 5ms --jitter-time 20ms   # drifting delay, in order
transport bench --size 256M --delay 25ms --loss 0.02 --loss-burst 1ms --repeat 4   # 1 ms outages
transport bench --size 256M --delay 50ms --jitter 10ms --loss 0.02    # long, jittery, lossy
transport bench --size 64M --delay 10ms --link-rate 100M --queue-limit 200   # bottleneck
transport get random:1:1G --delay 40ms --jitter-distribution normal --jitter 8ms ...
```

The first transfer of a session includes the rate controller's startup; with `--repeat`, later
transfers start at the learned rate and are usually faster.

Library: set `ClientConfig::impairment = Some(Impairment::symmetric(LinkProfile { .. }))` (or
`Impairment { downlink, uplink }` for asymmetric paths; `ClientConfig::client_cost` for a
slower client); `Client::emulation_stats()` returns the per-direction counters and
`Client::rtt()` the measured RTT.

## Library

```rust
use std::sync::Arc;
use transport::*;

let store = ObjectStore::new(Some(std::path::Path::new("/srv/files")))?;
store.insert_memory("hello.txt", b"hello".to_vec());
let mut config = ServerConfig::new(listen, data_listen, chain, key);
config.client_ca = Some(vec![ca_cert.clone()]);
let server = Server::bind(config, Arc::new(store)).await?;
tokio::spawn(server.run());

let mut config = ClientConfig::new(server_addr, "localhost", vec![ca_cert]);
config.identity = Some((client_chain, client_key));
let client = Client::connect(config).await?;
let report = client
    .fetch(&ObjectId::Name("hello.txt".into()), Output::Memory, &FetchOptions::default())
    .await?;
assert_eq!(report.data.unwrap(), b"hello");
client.close().await;
```

`transport::tls::generate_pki` creates an in-memory CA and certificates for tests.
