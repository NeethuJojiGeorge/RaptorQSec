# Usage

Build: `cargo build --release -p transport` (binary `target/release/transport`).
Logging goes to stderr; set `--log debug` or `RUST_LOG`.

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
| `--block-symbols` | Max source symbols per block (default 1024, ≤ 56403) |
| `--window` | Encoded blocks in flight per transfer (default 32) |
| `--prp-rounds` | Feistel rounds of the ESI permutation (default 12) |
| `--aead` | Allowed algorithms (`aes-256-gcm`, `aes-128-gcm`) |
| `--no-gso` | Disable UDP segmentation offload |

Open both UDP ports in firewalls. Memory per transfer is roughly
`2 × window × block_symbols × symbol_size` (≈ 90 MB with the defaults).

## Client

```
transport get name:dir/file.iso -o file.iso --server server.example.com:4433 \
    --ca certs/ca.pem --cert certs/client.pem --key certs/client.key --token "$TOKEN"
transport get sha256:<64 hex digits> -o copy.bin ...
transport get random:42:10G ...            # verified, not stored
```

Without `-o` the object is verified and discarded. Options: `--server-name` (certificate name,
default: host of `--server`), `--max-rate`, `--block-symbols`, `--max-udp-payload`, `--aead`,
`--simulate-loss <fraction>` (drops received datagrams, for testing).

Sizes accept binary suffixes (`64K`, `10M`, `1.5G`); rates decimal ones (`500M` = 500 Mbit/s).

## Benchmark

```
transport bench --size 1G --loss 0.1 --repeat 3 [--fixed-rate --max-rate 2G] [--block-symbols 4096]
```

Runs server and client in one process on loopback with mutual TLS and prints goodput,
overhead (`packets sent / source symbols − 1`) and observed loss.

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
