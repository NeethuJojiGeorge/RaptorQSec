//! Secure RaptorQ object transport.
//!
//! * **Control channel**: QUIC with TLS 1.3 (mutual TLS and/or token authentication), carrying
//!   session negotiation, transfer requests and receiver feedback.
//! * **Data channel**: UDP datagrams carrying RaptorQ encoding symbols protected with AES-GCM
//!   under keys exported from the TLS session. Symbol IDs are encrypted and transmitted in a
//!   keyed pseudo-random order, so an on-path attacker cannot target specific symbols or blocks.
//!
//! See the `doc/` directory of the repository for the protocol specification and design notes.

pub mod client;
pub mod coding;
pub mod crypto;
pub mod layout;
pub mod netem;
pub mod object;
pub mod rate;
pub mod replay;
pub mod server;
pub mod tls;
pub mod udp;
pub mod util;
pub mod wire;

pub use client::{Client, ClientConfig, FetchOptions, FetchReport, Output, Verification};
pub use crypto::AeadAlgorithm;
pub use netem::{BurstLength, EmulatedPath, Impairment, JitterDistribution, LinkProfile};
pub use object::{ObjectId, ObjectStore};
pub use rate::RateConfig;
pub use server::{Server, ServerConfig, ShutdownHandle};
