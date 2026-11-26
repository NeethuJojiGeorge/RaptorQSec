//! Control-channel messages, exchanged over QUIC bidirectional streams.
//!
//! Every message is framed as a 4-byte big-endian length followed by a
//! [postcard](https://docs.rs/postcard)-encoded enum value.
//!
//! * The first stream opened by the client is the *session stream*
//!   ([`SessionClientMsg`] / [`SessionServerMsg`]).
//! * Every further client-opened stream carries exactly one transfer
//!   ([`TransferClientMsg`] / [`TransferServerMsg`]).

use std::net::SocketAddr;

use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::crypto::AeadAlgorithm;
use crate::layout::BlockLayout;
use crate::object::ObjectId;

/// QUIC/TLS application protocol name.
pub const ALPN: &[u8] = b"rqt/1";
/// Control protocol version (4: `SessionStats` carries the receiver's limit and overload
/// drops).
pub const PROTOCOL_VERSION: u32 = 4;
/// Upper bound on the encoded size of a single control message.
pub const MAX_MESSAGE_LEN: usize = 1 << 20;
/// Default number of data packets of not yet registered transfers a client buffers (and
/// advertises in `ClientHello::early_packets`). Data may overtake a delayed `Accept`; a sender
/// sends at most the advertised number of packets of a transfer before it receives the
/// receiver's first `Feedback` for it. Sized to cover more than one round trip at Gbit/s
/// rates, so the limit does not stall normal transfers.
pub const DEFAULT_EARLY_PACKETS: u32 = 65536;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub version: u32,
    /// Optional shared-secret token, checked in addition to (or instead of) client certificates.
    pub auth_token: Option<String>,
    /// Acceptable data-channel AEAD algorithms in order of preference.
    pub aead: Vec<AeadAlgorithm>,
    /// Largest UDP payload the client wants to receive.
    pub max_udp_payload: u16,
    /// Data packets of an unregistered transfer the client buffers; the server sends at most
    /// this many packets of a transfer before the client's first feedback for it.
    pub early_packets: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub version: u32,
    /// Session identifier; carried in every data-channel packet and mixed into key derivation.
    pub session_id: u64,
    /// UDP port of the server's data channel (same IP address as the QUIC endpoint).
    pub data_port: u16,
    /// Selected data-channel AEAD algorithm.
    pub aead: AeadAlgorithm,
    /// Negotiated UDP payload size used for every data packet in this session.
    pub max_udp_payload: u16,
}

/// Receiver statistics, used by the sender for loss estimation and rate control.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionStats {
    /// Highest authenticated server-to-client packet number.
    pub highest_pn: u64,
    /// Authenticated server-to-client packets received so far.
    pub packets: u64,
    /// UDP payload bytes of those packets.
    pub bytes: u64,
    /// Receiver timestamp (microseconds since the receiver started).
    pub timestamp_us: u64,
    /// Largest reordering distance (`highest_pn - pn` of a late packet) observed since the
    /// previous `Stats` message, in packets.
    pub reorder_distance: u64,
    /// A packet number far enough below `highest_pn` that reordering no longer changes which
    /// packets up to it arrive (non-decreasing).
    pub settled_pn: u64,
    /// Authenticated packets received with packet numbers up to `settled_pn`; loss measured
    /// with these counters has no reordering artifacts.
    pub settled_packets: u64,
    /// The rate the receiver can take now, in bits per second (0: no limit). It measures what
    /// it processed while falling behind and raises the limit again while it keeps up; the
    /// sender paces at most at this rate.
    pub receive_limit_bps: u64,
    /// Data packets the receiver discarded unprocessed because it was overloaded, so far: those
    /// that waited too long in its receive buffer, and symbols of new blocks it did not start.
    /// They arrived, so `packets`, `bytes` and the settled counters include them, and loss
    /// measured with those counters is the path's alone.
    pub overload_drops: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum SessionClientMsg {
    Hello(ClientHello),
    /// Echoes a BindAck challenge, proving that the client receives packets at that address.
    BindConfirm {
        challenge: [u8; 16],
    },
    Stats(SessionStats),
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum SessionServerMsg {
    Hello(ServerHello),
    /// The data channel to `client_addr` has been validated.
    DataPathReady {
        client_addr: SocketAddr,
    },
    Error {
        message: String,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct TransferRequest {
    pub object: ObjectId,
    /// Optional cap on the sending rate (bits per second) for this transfer.
    pub max_rate_bps: Option<u64>,
    /// Preferred number of source symbols per block (bounded by the server's limit).
    pub block_symbols: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct TransferAccept {
    pub transfer_id: u32,
    pub layout: BlockLayout,
    /// SHA-256 of the object, if the server knows it.
    pub sha256: Option<[u8; 32]>,
}

/// Receiver state of one block that has received symbols but is not decoded yet.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockProgress {
    pub block: u32,
    /// Distinct symbols received.
    pub received: u32,
    /// Additional symbols needed before the next decoding attempt (0 while decoding).
    pub need: u32,
}

/// Receiver state of a transfer. Feedback is idempotent: each message describes the complete
/// current state, so lost or reordered feedback is harmless.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct TransferFeedback {
    /// Increases with every snapshot of a transfer; the sender ignores snapshots that are not
    /// newer than one it already processed (datagrams may be reordered).
    pub sequence: u64,
    /// Highest authenticated packet number when this snapshot was taken.
    pub highest_pn: u64,
    /// Recent reordering distance (decaying maximum of `highest_pn - pn` over late packets):
    /// packets up to this far below `highest_pn` may still be in flight.
    pub reorder_distance: u64,
    /// All blocks below this index are decoded.
    pub completed_prefix: u32,
    /// Decoded blocks at or above `completed_prefix`.
    pub completed: Vec<u32>,
    /// Blocks with received symbols that are not decoded yet.
    pub progress: Vec<BlockProgress>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum TransferClientMsg {
    Request(TransferRequest),
    Feedback(TransferFeedback),
    /// All blocks decoded; `verified` reports whether end-to-end verification succeeded.
    Complete {
        verified: bool,
    },
    Cancel,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum TransferServerMsg {
    Accept(TransferAccept),
    Reject {
        reason: String,
    },
    /// Final message: the server stopped sending.
    Done {
        packets_sent: u64,
    },
    Error {
        message: String,
    },
}

/// Client-to-server snapshots sent as unreliable QUIC datagrams (RFC 9221), one per datagram,
/// without length prefix. Both are idempotent: a lost datagram is superseded by the next one,
/// and ordered streams would let one lost packet delay all later snapshots (head-of-line
/// blocking). Messages too large for a datagram are sent on their stream instead.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum ControlDatagram {
    Stats(SessionStats),
    Feedback {
        transfer_id: u32,
        feedback: TransferFeedback,
    },
}

impl ControlDatagram {
    pub fn encode(&self) -> Result<Vec<u8>> {
        postcard::to_allocvec(self).context("encoding control datagram")
    }

    pub fn decode(datagram: &[u8]) -> Result<ControlDatagram> {
        postcard::from_bytes(datagram).context("decoding control datagram")
    }
}

/// Sends `message` as a QUIC datagram if it fits; returns `false` if the caller must use the
/// stream instead (too large, or datagrams not supported by the peer).
pub fn try_send_datagram(connection: &quinn::Connection, message: &ControlDatagram) -> bool {
    let Ok(encoded) = message.encode() else {
        return false;
    };
    match connection.max_datagram_size() {
        Some(max) if encoded.len() <= max => connection.send_datagram(encoded.into()).is_ok(),
        _ => false,
    }
}

pub fn encode_message<T: Serialize>(message: &T) -> Result<Vec<u8>> {
    let body = postcard::to_allocvec(message).context("encoding control message")?;
    if body.len() > MAX_MESSAGE_LEN {
        bail!("control message too large ({} bytes)", body.len());
    }
    let mut framed = Vec::with_capacity(4 + body.len());
    framed.extend_from_slice(&(body.len() as u32).to_be_bytes());
    framed.extend_from_slice(&body);
    Ok(framed)
}

/// Writes one framed message.
pub async fn write_message<T: Serialize>(send: &mut quinn::SendStream, message: &T) -> Result<()> {
    let framed = encode_message(message)?;
    send.write_all(&framed)
        .await
        .context("writing control message")?;
    Ok(())
}

/// Reads one framed message; returns `Ok(None)` if the stream finished cleanly before a new
/// message started. Not cancellation safe: do not use directly inside `select!`.
pub async fn read_message<T: DeserializeOwned>(recv: &mut quinn::RecvStream) -> Result<Option<T>> {
    let mut len = [0u8; 4];
    match recv.read_exact(&mut len).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(e).context("reading control message length"),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_MESSAGE_LEN {
        bail!("control message too large ({len} bytes)");
    }
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body)
        .await
        .context("reading control message body")?;
    let message = postcard::from_bytes(&body).context("decoding control message")?;
    Ok(Some(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(value: T) {
        let framed = encode_message(&value).unwrap();
        let len = u32::from_be_bytes(framed[..4].try_into().unwrap()) as usize;
        assert_eq!(len + 4, framed.len());
        let decoded: T = postcard::from_bytes(&framed[4..]).unwrap();
        assert_eq!(decoded, value);
    }

    #[test]
    fn messages_roundtrip() {
        roundtrip(SessionClientMsg::Hello(ClientHello {
            version: PROTOCOL_VERSION,
            auth_token: Some("secret".into()),
            aead: AeadAlgorithm::ALL.to_vec(),
            max_udp_payload: 1400,
            early_packets: DEFAULT_EARLY_PACKETS,
        }));
        roundtrip(SessionServerMsg::DataPathReady {
            client_addr: "127.0.0.1:5000".parse().unwrap(),
        });
        roundtrip(TransferClientMsg::Request(TransferRequest {
            object: ObjectId::Random {
                seed: 42,
                size: 1 << 40,
            },
            max_rate_bps: Some(1_000_000_000),
            block_symbols: None,
        }));
        let datagram = ControlDatagram::Feedback {
            transfer_id: 9,
            feedback: TransferFeedback {
                sequence: 77,
                highest_pn: 5,
                reorder_distance: 2,
                completed_prefix: 1,
                completed: vec![3],
                progress: vec![BlockProgress {
                    block: 2,
                    received: 10,
                    need: 4,
                }],
            },
        };
        assert_eq!(
            ControlDatagram::decode(&datagram.encode().unwrap()).unwrap(),
            datagram
        );
        assert!(ControlDatagram::decode(&[0xff, 0xff]).is_err());
        roundtrip(TransferClientMsg::Feedback(TransferFeedback {
            sequence: 1,
            highest_pn: 123_456_789,
            reorder_distance: 300,
            completed_prefix: 17,
            completed: vec![19, 25],
            progress: vec![BlockProgress {
                block: 18,
                received: 900,
                need: 124,
            }],
        }));
        roundtrip(TransferServerMsg::Accept(TransferAccept {
            transfer_id: 3,
            layout: BlockLayout::compute(10_000_000, 1352, 1024).unwrap(),
            sha256: Some([5; 32]),
        }));
    }
}
