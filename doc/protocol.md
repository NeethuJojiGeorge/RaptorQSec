# Protocol specification (version 1)

All integers are big-endian unless stated otherwise. Source of truth: `transport/src/wire/`.

## 1. Control channel

QUIC (RFC 9000) with TLS 1.3 only, ALPN `rqt/1`. 0-RTT is not used. Keep-alive every 5 s,
idle timeout 30 s.

* The server authenticates with an X.509 certificate validated by the client against its
  configured trust anchors and the expected server name.
* If the server is configured with a client CA, it requires a client certificate chaining to
  it (mutual TLS). Independently, it may require a bearer token in `ClientHello`.

### Framing

Every message on a stream is `length (u32) || body`, where `body` is the
[postcard](https://docs.rs/postcard) encoding of one of the enums below and
`length <= 1 MiB`. Enum and struct definitions are in `wire/control.rs`; the field order there
defines the encoding.

### Streams

* **Session stream**: the first bidirectional stream opened by the client. Carries
  `SessionClientMsg` (client → server) and `SessionServerMsg` (server → client) for the life
  of the session. Closing it ends the session.
* **Transfer streams**: every further client-opened bidirectional stream carries exactly one
  transfer: `TransferClientMsg` / `TransferServerMsg`.

### Session messages

| Message | Direction | Fields |
|---|---|---|
| `Hello(ClientHello)` | C→S | `version`=1, `auth_token: Option<String>`, `aead: Vec<AeadAlgorithm>` (preference order), `max_udp_payload: u16` |
| `Hello(ServerHello)` | S→C | `version`, `session_id: u64` (random, non-zero), `data_port: u16`, `aead` (chosen), `max_udp_payload` (negotiated, `<=` client's) |
| `Error { message }` | S→C | Session rejected (version, authentication, no common AEAD). |
| `BindConfirm { challenge: [u8; 16] }` | C→S | Echo of a BindAck challenge (§3). |
| `DataPathReady { client_addr }` | S→C | The data channel to `client_addr` is validated. |
| `Stats(SessionStats)` | C→S | Every feedback interval (default 10 ms): `highest_pn`, `packets`, `bytes` (cumulative authenticated server→client datagrams), `timestamp_us` (receiver clock). |

The data channel uses UDP port `data_port` at the IP address of the QUIC server.

### Transfer messages

| Message | Direction | Fields |
|---|---|---|
| `Request(TransferRequest)` | C→S | `object: ObjectId`, `max_rate_bps: Option<u64>`, `block_symbols: Option<u32>` |
| `Accept(TransferAccept)` | S→C | `transfer_id: u32`, `layout: BlockLayout`, `sha256: Option<[u8; 32]>` |
| `Reject { reason }` | S→C | Unknown object, disallowed object, ... |
| `Feedback(TransferFeedback)` | C→S | Receiver state (below). |
| `Complete { verified }` | C→S | All blocks decoded; verification result. |
| `Cancel` | C→S | Abort. |
| `Done { packets_sent }` | S→C | Final message; the server has stopped sending. |
| `Error { message }` | S→C | Server-side failure (e.g. read error). |

`ObjectId` is one of `Name(String)`, `Sha256([u8; 32])`, `Random { seed: u64, size: u64 }`.
Names are `/`-separated paths relative to the server root; `.`/`..`/prefix components are
rejected and resolved paths must stay below the root.

`BlockLayout` = `object_size: u64`, `symbol_size: u16` (T), `num_blocks: u32` (Z),
`large_block_symbols: u32` (KL), `small_block_symbols: u32` (KS), `num_large_blocks: u32` (ZL).
Blocks `0..ZL` have KL source symbols, the rest KS; KL ≤ 56403, KL − KS ≤ 1 (RFC 6330
`Partition[]`), and `ZL·KL + (Z−ZL)·KS = ceil(F/T)`. Block `b` covers object bytes starting at
`T · (KL·min(b, ZL) + KS·max(0, b−ZL))`; the last block is zero-padded to `K·T` for coding.
Each block is a RaptorQ source block with one sub-block, alignment 1, source block number 0.
The client validates the layout. The server picks `T = floor((max_udp_payload − 45) / 8) · 8`
and `KL ≤ min(requested block_symbols, server limit)`.

`TransferFeedback` (idempotent snapshot of the full receiver state):

* `highest_pn`: highest authenticated packet number whose symbol was processed before the
  snapshot was taken;
* `completed_prefix`: all blocks below it are decoded;
* `completed: Vec<u32>`: decoded blocks ≥ `completed_prefix`;
* `progress: Vec<BlockProgress { block, received, need }>`: every block that has received
  symbols but is not decoded. `need` is the number of additional symbols needed before the
  next decoding attempt: `K − received` below K, `1` after a failed attempt, `0` while a
  decoding attempt is running. Blocks absent from both lists have received nothing.

Feedback is sent every feedback interval (10 ms) and additionally on progress events (block
decoded or decoding failed), at most every 2 ms.

## 2. Data channel packets

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-------+-------+-----------------------------------------------+
|ver=1  | type  |              session_id (64)                  |
+-------+-------+                                               +
|               |              packet_number (64)               |
+-+-+-+-+-+-+-+-+                                               +
|               |                                               |
+-+-+-+-+-+-+-+-+-----------------------------------------------+
|          AEAD ciphertext (variable) ...                       |
+---------------------------------------------------------------+
|          AEAD tag (128)                                       |
+---------------------------------------------------------------+
```

* Header (17 bytes, cleartext, used as AEAD associated data): `(1 << 4) | type`,
  `session_id`, `packet_number`.
* `packet_number` (pn): per session and direction, starts at 0, incremented for every packet;
  never reused.
* AEAD: AES-128-GCM or AES-256-GCM (negotiated), key epoch `e = pn >> 24`,
  nonce = `iv_e XOR (0^32 || pn)` (see security.md for the key schedule).

| Type | Value | Direction | Plaintext |
|---|---|---|---|
| Data | 1 | S→C | `transfer_id (u32) \|\| block_id (u32) \|\| esi (u32, < 2^24) \|\| symbol (T bytes)` |
| Bind | 2 | C→S | zero padding |
| BindAck | 3 | S→C | `challenge (16 bytes) \|\| zero padding` |

Data packets have a constant size of `45 + T` bytes in a session. The default UDP payload of
1400 bytes gives T = 1352.

Receivers process a datagram as: parse header → check `session_id` → replay check (sliding
window of 4096 packet numbers) → AEAD open → mark pn as seen → handle. Invalid datagrams are
dropped silently.

## 3. Data-channel binding (address validation)

```
client                                   server
  |-- Bind (c2s pn=0, padded) ------------>|  authenticated → new challenge
  |<-- BindAck {challenge} (same size) ----|  sent to the Bind's source address
  |== BindConfirm {challenge} ============>|  (session stream)
  |<= DataPathReady {client_addr} =========|  data packets may now flow to client_addr
```

* The client sends a Bind every 100 ms until a BindAck arrives (default timeout 10 s). Bind
  datagrams are padded to the negotiated `max_udp_payload`; the BindAck has the same size, so
  both directions are tested with full-size datagrams and the exchange cannot amplify.
* The server answers authenticated Binds from addresses other than the validated one with a
  fresh random challenge (at most one per 20 ms, 8 pending, 30 s lifetime).
* The server sends data only to an address whose challenge was echoed over the authenticated
  control channel (return-routability check). After validation, Binds from the validated
  address are keepalives (every 10 s) and get no reply; a Bind from a new address (NAT
  rebinding) triggers re-validation.

## 4. Transfer flow

```
client                                              server
  |== Request {object, ...} =========================>|  resolve object, compute layout
  |<= Accept {transfer_id, layout, sha256} ===========|
  |<-- Data (block b, esi e) -------------------------|  window of W encoded blocks,
  |<-- Data ... --------------------------------------|  randomly interleaved
  |== Feedback {highest_pn, completed, progress} ====>|  top up / retire blocks
  |   ... decode blocks, write, verify ...            |
  |== Complete {verified} ===========================>|  stop sending
  |<= Done {packets_sent} ============================|
```

Data for a transfer may arrive before `Accept` is processed; the client buffers up to 4096
such authenticated packets for 5 s.

### Symbol order (normative for senders, informative for receivers)

Receivers use the ESI from the packet and need not know the order. For block `b` of transfer
`t` with K source symbols, the n-th symbol sent has ESI

* `π_S(n)` for `n < K`, where `π_S` is a keyed permutation of `[0, K)`;
* `K + π_R((n − K) mod (2^24 − K))` for `n ≥ K`, where `π_R` is a keyed permutation of
  `[0, 2^24 − K)`.

Source symbols are therefore sent exactly once, and repair ESIs repeat only after all
`2^24 − K` have been used. The permutation construction is specified in security.md.
