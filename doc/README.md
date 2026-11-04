# RaptorQ secure transport

The `transport` crate moves objects from a server to a client with the RaptorQ fountain
code (`raptorq` crate in this workspace) over UDP, protected by keys from an authenticated
TLS 1.3 session.

| Document | Contents |
|---|---|
| [usage.md](usage.md) | CLI: certificates, server, client, loopback benchmark, library API |
| [protocol.md](protocol.md) | Wire specification: control messages, data packets, message flows |
| [security.md](security.md) | Threat model, key schedule, ESI permutation, address validation, limits |
| [design.md](design.md) | Architecture, threads, symbol scheduling, feedback, rate control, raptorq changes, performance |

## Overview

```
 client                                                     server
 ──────                                                     ──────
 QUIC endpoint  ═══ control channel: QUIC + TLS 1.3 ═══►   QUIC endpoint (4433/udp)
                    (mutual TLS / token, negotiation,
                     transfer requests, feedback)
 data socket    ◄── data channel: UDP, AES-GCM ─────────   data socket (4434/udp)
                    (RaptorQ symbols, encrypted IDs)
```

* **Control channel**: QUIC with TLS 1.3 (rustls via quinn). The server always presents a
  certificate; clients authenticate with a client certificate (mutual TLS) and/or a bearer
  token. QUIC was chosen over HTTPS/TCP because the data channel needs UDP anyway (an HTTPS
  fallback would not improve reachability), QUIC saves a round trip during setup, and its
  streams avoid TCP head-of-line blocking, which matters for feedback on lossy paths.
* **Session keys**: both peers derive the data-channel keys from the TLS exporter of the
  authenticated connection (RFC 8446 §7.5), bound to a server-chosen session ID. No key is
  sent over the wire.
* **Data channel**: each UDP datagram carries one RaptorQ encoding symbol. The transfer ID,
  block ID and encoding symbol ID (ESI) are encrypted together with the symbol under
  AES-128-GCM or AES-256-GCM; only a session ID and the packet number (the nonce) are in
  clear, and both are authenticated.
* **Out-of-order symbols**: each block's ESIs are transmitted in an order given by a keyed
  pseudo-random permutation (AES-based Feistel network with cycle walking): source symbols
  first in permuted order, then repair symbols in permuted order over `[K, 2^24)`, wrapping
  around only within the repair space. Blocks are interleaved by a CSPRNG and all data
  packets of a session have the same size, so an on-path attacker cannot tell which block or
  symbol a packet carries and therefore cannot drop packets selectively to hurt decoding.
* **Blocks beyond RFC 6330 limits**: objects are split into up to 2^32 blocks identified by
  the transport's own 32-bit block ID; every block is coded as an independent RaptorQ source
  block with source block number 0.
* **Objects**: `name:<path>` (files under a server root, or named in-memory objects),
  `sha256:<hex>` (content addressing) and `random:<seed>:<size>` (a deterministic ChaCha8
  stream the client regenerates to verify every block — for benchmarks).

## Quick start

```powershell
cargo build --release -p transport
.\target\release\transport gen-certs --out-dir certs
.\target\release\transport server --cert certs\server.pem --key certs\server.key `
    --client-ca certs\ca.pem --root .\files
.\target\release\transport get name:some\file.bin -o out.bin --server 127.0.0.1:4433 `
    --server-name localhost --ca certs\ca.pem --cert certs\client.pem --key certs\client.key
.\target\release\transport bench --size 256M --loss 0.1
.\target\release\transport bench --size 256M --delay 25ms --jitter 5ms --loss 0.01   # emulated WAN
```

`bench` and `get` include a netem-like network emulator (delay, jitter, reordering, loss,
bottleneck rate and queue) applied inside the client to both channels; see
[usage.md](usage.md#network-emulation-netem-like).
