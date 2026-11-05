//! Session secrets and data-channel packet protection.
//!
//! All data-channel keys are derived from a TLS 1.3 exporter secret (RFC 8446 section 7.5) of
//! the authenticated control connection, so they are bound to the peers' TLS identities and are
//! never sent over the wire. The exporter output is used as an HKDF-SHA256 PRK and expanded into
//! per-direction, per-epoch AEAD keys and IVs plus the ESI permutation key.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// AEAD tag length (both supported algorithms use 128-bit tags).
pub const TAG_LEN: usize = 16;
/// AEAD nonce length.
pub const NONCE_LEN: usize = 12;
/// TLS exporter label for the data-channel master secret.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-raptorq-transport/1 data";
/// Packets of one direction are protected with a fresh key every `2^KEY_EPOCH_BITS` packets,
/// keeping each AES-GCM key far below its confidentiality limit.
pub const KEY_EPOCH_BITS: u32 = 24;

/// Data-channel AEAD algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AeadAlgorithm {
    Aes128Gcm,
    Aes256Gcm,
}

impl AeadAlgorithm {
    /// All supported algorithms, strongest first.
    pub const ALL: [AeadAlgorithm; 2] = [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::Aes128Gcm];

    fn ring_algorithm(self) -> &'static aead::Algorithm {
        match self {
            AeadAlgorithm::Aes128Gcm => &aead::AES_128_GCM,
            AeadAlgorithm::Aes256Gcm => &aead::AES_256_GCM,
        }
    }

    pub fn key_len(self) -> usize {
        self.ring_algorithm().key_len()
    }

    pub fn name(self) -> &'static str {
        match self {
            AeadAlgorithm::Aes128Gcm => "aes-128-gcm",
            AeadAlgorithm::Aes256Gcm => "aes-256-gcm",
        }
    }
}

impl fmt::Display for AeadAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for AeadAlgorithm {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aes128gcm" | "aes128" => Ok(AeadAlgorithm::Aes128Gcm),
            "aes-256-gcm" | "aes256gcm" | "aes256" => Ok(AeadAlgorithm::Aes256Gcm),
            other => {
                bail!("unknown AEAD algorithm {other:?} (expected aes-128-gcm or aes-256-gcm)")
            }
        }
    }
}

/// Direction of a data-channel packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    ServerToClient,
    ClientToServer,
}

impl Direction {
    fn label(self) -> &'static [u8] {
        match self {
            Direction::ServerToClient => b"s2c",
            Direction::ClientToServer => b"c2s",
        }
    }
}

/// Secret state shared by both endpoints of a session.
pub struct SessionSecrets {
    hkdf: Hkdf<Sha256>,
    aead: AeadAlgorithm,
}

impl SessionSecrets {
    /// Creates the session secrets from a 32-byte master secret.
    pub fn new(master: &[u8; 32], aead: AeadAlgorithm) -> SessionSecrets {
        SessionSecrets {
            hkdf: Hkdf::<Sha256>::from_prk(master).expect("PRK has hash length"),
            aead,
        }
    }

    /// Derives the session secrets from the TLS exporter of an established QUIC connection.
    ///
    /// Both peers must pass the same `session_id` (chosen by the server and sent in
    /// `ServerHello`), which binds the keys to this particular session.
    pub fn from_connection(
        connection: &quinn::Connection,
        session_id: u64,
        aead: AeadAlgorithm,
    ) -> Result<SessionSecrets> {
        let mut master = [0u8; 32];
        connection
            .export_keying_material(&mut master, EXPORTER_LABEL, &session_id.to_be_bytes())
            .map_err(|e| anyhow!("TLS keying material export failed: {e:?}"))?;
        Ok(SessionSecrets::new(&master, aead))
    }

    pub fn aead(&self) -> AeadAlgorithm {
        self.aead
    }

    fn expand(&self, direction: Direction, label: &[u8], epoch: Option<u64>, out: &mut [u8]) {
        let mut info = Vec::with_capacity(64);
        info.extend_from_slice(b"rqt/1 ");
        info.extend_from_slice(self.aead.name().as_bytes());
        info.push(b' ');
        info.extend_from_slice(direction.label());
        info.push(b' ');
        info.extend_from_slice(label);
        if let Some(epoch) = epoch {
            info.extend_from_slice(&epoch.to_be_bytes());
        }
        self.hkdf
            .expand(&info, out)
            .expect("HKDF output length is valid");
    }

    /// Packet protection key for `direction` and key epoch `epoch`.
    pub fn packet_key(&self, direction: Direction, epoch: u64) -> PacketKey {
        let mut key = [0u8; 32];
        let key = &mut key[..self.aead.key_len()];
        self.expand(direction, b"key", Some(epoch), key);
        let mut iv = [0u8; NONCE_LEN];
        self.expand(direction, b"iv", Some(epoch), &mut iv);
        let unbound = UnboundKey::new(self.aead.ring_algorithm(), key).expect("valid key length");
        PacketKey {
            key: LessSafeKey::new(unbound),
            iv,
        }
    }

    /// Key of the ESI permutation used by the sender of `direction`.
    pub fn permutation_key(&self, direction: Direction) -> [u8; 32] {
        let mut key = [0u8; 32];
        self.expand(direction, b"esi permutation", None, &mut key);
        key
    }
}

/// AEAD key and IV of one direction and epoch. The nonce is `iv XOR (0^32 || packet_number)`,
/// as in TLS 1.3 and QUIC, so nonces never repeat while packet numbers are unique.
pub struct PacketKey {
    key: LessSafeKey,
    iv: [u8; NONCE_LEN],
}

impl PacketKey {
    fn nonce(&self, packet_number: u64) -> Nonce {
        let mut nonce = self.iv;
        for (byte, pn) in nonce[4..].iter_mut().zip(packet_number.to_be_bytes()) {
            *byte ^= pn;
        }
        Nonce::assume_unique_for_key(nonce)
    }

    /// Encrypts `in_out` in place and returns the authentication tag.
    pub fn seal(&self, packet_number: u64, aad: &[u8], in_out: &mut [u8]) -> [u8; TAG_LEN] {
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce(packet_number), Aad::from(aad), in_out)
            .expect("AEAD input within limits");
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        out
    }

    /// Decrypts `in_out` (ciphertext followed by the tag) in place, returning the plaintext.
    pub fn open<'a>(
        &self,
        packet_number: u64,
        aad: &[u8],
        in_out: &'a mut [u8],
    ) -> Option<&'a mut [u8]> {
        self.key
            .open_in_place(self.nonce(packet_number), Aad::from(aad), in_out)
            .ok()
    }
}

/// Per-direction key cache that derives epoch keys on demand.
pub struct KeyRing {
    secrets: Arc<SessionSecrets>,
    direction: Direction,
    keys: Vec<(u64, PacketKey)>,
}

const CACHED_EPOCHS: usize = 3;

impl KeyRing {
    pub fn new(secrets: Arc<SessionSecrets>, direction: Direction) -> KeyRing {
        KeyRing {
            secrets,
            direction,
            keys: Vec::with_capacity(CACHED_EPOCHS),
        }
    }

    pub fn epoch(packet_number: u64) -> u64 {
        packet_number >> KEY_EPOCH_BITS
    }

    fn insert(&mut self, epoch: u64, key: PacketKey) -> usize {
        if self.keys.len() >= CACHED_EPOCHS {
            let oldest = (0..self.keys.len())
                .min_by_key(|&i| self.keys[i].0)
                .expect("non-empty");
            self.keys.swap_remove(oldest);
        }
        self.keys.push((epoch, key));
        self.keys.len() - 1
    }

    /// Key used to seal packet `packet_number`.
    pub fn sealing_key(&mut self, packet_number: u64) -> &PacketKey {
        let epoch = Self::epoch(packet_number);
        let index = match self.keys.iter().position(|(e, _)| *e == epoch) {
            Some(index) => index,
            None => {
                let key = self.secrets.packet_key(self.direction, epoch);
                self.insert(epoch, key)
            }
        };
        &self.keys[index].1
    }

    /// Seals `in_out` in place for packet `packet_number`.
    pub fn seal(&mut self, packet_number: u64, aad: &[u8], in_out: &mut [u8]) -> [u8; TAG_LEN] {
        if super::insecure::aead_disabled() {
            return [0; TAG_LEN];
        }
        self.sealing_key(packet_number)
            .seal(packet_number, aad, in_out)
    }

    /// Opens a packet. Keys of new epochs are only cached once they authenticate a packet, so
    /// forged packet numbers cannot evict valid keys.
    pub fn open<'a>(
        &mut self,
        packet_number: u64,
        aad: &[u8],
        in_out: &'a mut [u8],
    ) -> Option<&'a mut [u8]> {
        if super::insecure::aead_disabled() {
            let len = in_out.len().checked_sub(TAG_LEN)?;
            return Some(&mut in_out[..len]);
        }
        let epoch = Self::epoch(packet_number);
        if let Some((_, key)) = self.keys.iter().find(|(e, _)| *e == epoch) {
            return key.open(packet_number, aad, in_out);
        }
        let key = self.secrets.packet_key(self.direction, epoch);
        let plaintext = key.open(packet_number, aad, in_out);
        if plaintext.is_some() {
            self.insert(epoch, key);
        }
        plaintext
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets(aead: AeadAlgorithm) -> Arc<SessionSecrets> {
        Arc::new(SessionSecrets::new(&[7u8; 32], aead))
    }

    #[test]
    fn seal_open_roundtrip_across_epochs() {
        for aead in AeadAlgorithm::ALL {
            let mut sender = KeyRing::new(secrets(aead), Direction::ServerToClient);
            let mut receiver = KeyRing::new(secrets(aead), Direction::ServerToClient);
            for pn in [
                0u64,
                1,
                (1 << KEY_EPOCH_BITS) - 1,
                1 << KEY_EPOCH_BITS,
                5 << 30,
            ] {
                let aad = pn.to_be_bytes();
                let mut buf = b"hello raptorq transport".to_vec();
                let plain = buf.clone();
                let tag = sender.seal(pn, &aad, &mut buf);
                assert_ne!(buf, plain);
                buf.extend_from_slice(&tag);
                let opened = receiver.open(pn, &aad, &mut buf).expect("authentic");
                assert_eq!(opened, &plain[..]);
            }
        }
    }

    #[test]
    fn tampering_and_wrong_direction_fail() {
        let s = secrets(AeadAlgorithm::Aes256Gcm);
        let mut sender = KeyRing::new(s.clone(), Direction::ServerToClient);
        let mut wrong_dir = KeyRing::new(s.clone(), Direction::ClientToServer);
        let mut receiver = KeyRing::new(s, Direction::ServerToClient);

        let mut buf = vec![1u8; 64];
        let tag = sender.seal(42, b"aad", &mut buf);
        buf.extend_from_slice(&tag);

        let mut copy = buf.clone();
        assert!(wrong_dir.open(42, b"aad", &mut copy).is_none());
        let mut copy = buf.clone();
        assert!(receiver.open(43, b"aad", &mut copy).is_none());
        let mut copy = buf.clone();
        assert!(receiver.open(42, b"aae", &mut copy).is_none());
        let mut copy = buf.clone();
        copy[3] ^= 1;
        assert!(receiver.open(42, b"aad", &mut copy).is_none());
        assert!(receiver.open(42, b"aad", &mut buf).is_some());
    }

    #[test]
    fn keys_differ_per_direction_epoch_and_algorithm() {
        let a = SessionSecrets::new(&[1u8; 32], AeadAlgorithm::Aes256Gcm);
        let b = SessionSecrets::new(&[1u8; 32], AeadAlgorithm::Aes128Gcm);
        assert_ne!(
            a.permutation_key(Direction::ServerToClient),
            a.permutation_key(Direction::ClientToServer)
        );
        assert_ne!(
            a.permutation_key(Direction::ServerToClient),
            b.permutation_key(Direction::ServerToClient)
        );
        let mut x = vec![0u8; 16];
        let mut y = vec![0u8; 16];
        let tx = a
            .packet_key(Direction::ServerToClient, 0)
            .seal(0, b"", &mut x);
        let ty = a
            .packet_key(Direction::ServerToClient, 1)
            .seal(0, b"", &mut y);
        assert_ne!((x, tx), (y, ty));
    }

    #[test]
    fn parse_algorithms() {
        assert_eq!(
            "aes-128-gcm".parse::<AeadAlgorithm>().unwrap(),
            AeadAlgorithm::Aes128Gcm
        );
        assert_eq!(
            "AES-256-GCM".parse::<AeadAlgorithm>().unwrap(),
            AeadAlgorithm::Aes256Gcm
        );
        assert!("chacha".parse::<AeadAlgorithm>().is_err());
    }
}
