//! Cryptographic building blocks: session key schedule, packet AEAD and the keyed ESI
//! permutation.

pub mod insecure;
mod keys;
mod prp;

pub use keys::{
    AeadAlgorithm, Direction, EXPORTER_LABEL, KEY_EPOCH_BITS, KeyRing, NONCE_LEN, PacketKey,
    SessionSecrets, TAG_LEN,
};
pub use prp::{DEFAULT_ROUNDS, ESI_BITS, ESI_SPACE, FeistelPrp, Permutation, SymbolOrder, Tweak};
