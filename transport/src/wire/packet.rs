//! Data-channel (UDP) packet format.
//!
//! ```text
//! +--------+----------------+----------------+==================================+--------+
//! | 1 byte |    8 bytes     |    8 bytes     |   AEAD ciphertext (variable)     |16 bytes|
//! |ver|type|   session id   | packet number  |                                  |  tag   |
//! +--------+----------------+----------------+==================================+--------+
//!  \______________ header (AAD) ____________/
//! ```
//!
//! Data packet plaintext: `transfer_id (u32) | block_id (u32) | esi (u32) | symbol (T bytes)`.
//! Bind packet plaintext: zero padding. BindAck plaintext: `challenge (16 bytes) | padding`.
//! All integers are big-endian.

use crate::crypto::{KeyRing, TAG_LEN};

/// Version carried in the high nibble of the first byte.
pub const WIRE_VERSION: u8 = 1;
/// Length of the cleartext, authenticated header.
pub const HEADER_LEN: usize = 17;
/// Length of the encrypted prefix of data packets.
pub const DATA_PREFIX_LEN: usize = 12;
/// Per-packet overhead of a data packet (header, encrypted prefix and tag).
pub const DATA_OVERHEAD: usize = HEADER_LEN + DATA_PREFIX_LEN + TAG_LEN;
/// Length of the address-validation challenge.
pub const CHALLENGE_LEN: usize = 16;
/// Smallest supported UDP payload size.
pub const MIN_UDP_PAYLOAD: u16 = 128;
/// Largest supported UDP payload size.
pub const MAX_UDP_PAYLOAD: u16 = 65000;
/// Default UDP payload size: fits a 1500-byte MTU with IPv6 and some tunnel headroom.
pub const DEFAULT_UDP_PAYLOAD: u16 = 1400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    /// Server to client: one encoding symbol.
    Data = 1,
    /// Client to server: registers the client's data-channel address.
    Bind = 2,
    /// Server to client: address-validation challenge in response to a Bind.
    BindAck = 3,
}

impl PacketType {
    fn from_u8(value: u8) -> Option<PacketType> {
        match value {
            1 => Some(PacketType::Data),
            2 => Some(PacketType::Bind),
            3 => Some(PacketType::BindAck),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub packet_type: PacketType,
    pub session_id: u64,
    pub packet_number: u64,
}

impl Header {
    pub fn encode(&self, out: &mut [u8]) {
        out[0] = (WIRE_VERSION << 4) | self.packet_type as u8;
        out[1..9].copy_from_slice(&self.session_id.to_be_bytes());
        out[9..17].copy_from_slice(&self.packet_number.to_be_bytes());
    }

    /// Parses the header of a datagram. Returns `None` for datagrams that are too short to be
    /// valid or carry an unknown version or type.
    pub fn decode(datagram: &[u8]) -> Option<Header> {
        if datagram.len() < HEADER_LEN + TAG_LEN || datagram[0] >> 4 != WIRE_VERSION {
            return None;
        }
        Some(Header {
            packet_type: PacketType::from_u8(datagram[0] & 0x0f)?,
            session_id: u64::from_be_bytes(datagram[1..9].try_into().ok()?),
            packet_number: u64::from_be_bytes(datagram[9..17].try_into().ok()?),
        })
    }
}

/// Encrypted prefix of a data packet identifying the symbol it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataPrefix {
    pub transfer_id: u32,
    pub block_id: u32,
    pub esi: u32,
}

impl DataPrefix {
    pub fn encode(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&self.transfer_id.to_be_bytes());
        out[4..8].copy_from_slice(&self.block_id.to_be_bytes());
        out[8..12].copy_from_slice(&self.esi.to_be_bytes());
    }

    pub fn decode(plaintext: &[u8]) -> Option<DataPrefix> {
        if plaintext.len() < DATA_PREFIX_LEN {
            return None;
        }
        Some(DataPrefix {
            transfer_id: u32::from_be_bytes(plaintext[0..4].try_into().ok()?),
            block_id: u32::from_be_bytes(plaintext[4..8].try_into().ok()?),
            esi: u32::from_be_bytes(plaintext[8..12].try_into().ok()?),
        })
    }
}

/// Largest symbol size (a multiple of 8) whose data packets fit in `max_udp_payload` bytes.
pub fn symbol_size_for_payload(max_udp_payload: u16) -> u16 {
    let available = usize::from(max_udp_payload).saturating_sub(DATA_OVERHEAD);
    ((available / 8) * 8) as u16
}

/// Total UDP payload length of a data packet carrying a `symbol_size`-byte symbol.
pub fn data_packet_len(symbol_size: u16) -> usize {
    DATA_OVERHEAD + usize::from(symbol_size)
}

/// Writes `header` into `packet[..HEADER_LEN]` and seals `packet[HEADER_LEN..len - TAG_LEN]`
/// in place, storing the tag in the last `TAG_LEN` bytes.
pub fn seal_packet(keys: &mut KeyRing, header: &Header, packet: &mut [u8]) {
    header.encode(&mut packet[..HEADER_LEN]);
    let (aad, rest) = packet.split_at_mut(HEADER_LEN);
    let body_len = rest.len() - TAG_LEN;
    let (body, tag) = rest.split_at_mut(body_len);
    tag.copy_from_slice(&keys.seal(header.packet_number, aad, body));
}

/// Authenticates and decrypts a datagram in place, returning its plaintext body.
pub fn open_packet<'a>(
    keys: &mut KeyRing,
    header: &Header,
    datagram: &'a mut [u8],
) -> Option<&'a mut [u8]> {
    let (aad, rest) = datagram.split_at_mut(HEADER_LEN);
    keys.open(header.packet_number, aad, rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{AeadAlgorithm, Direction, SessionSecrets};
    use std::sync::Arc;

    #[test]
    fn header_roundtrip() {
        let header = Header {
            packet_type: PacketType::BindAck,
            session_id: 0x0102_0304_0506_0708,
            packet_number: u64::MAX - 5,
        };
        let mut buf = [0u8; HEADER_LEN + TAG_LEN];
        header.encode(&mut buf);
        assert_eq!(Header::decode(&buf), Some(header));

        buf[0] = 0x21;
        assert_eq!(Header::decode(&buf), None);
        buf[0] = 0x1f;
        assert_eq!(Header::decode(&buf), None);
        assert_eq!(Header::decode(&buf[..10]), None);
    }

    #[test]
    fn symbol_sizes() {
        assert_eq!(symbol_size_for_payload(1400), 1352);
        assert_eq!(data_packet_len(1352), 1397);
        assert!(data_packet_len(symbol_size_for_payload(1452)) <= 1452);
        assert_eq!(symbol_size_for_payload(10), 0);
    }

    #[test]
    fn sealed_data_packet_roundtrip() {
        let secrets = Arc::new(SessionSecrets::new(&[9u8; 32], AeadAlgorithm::Aes128Gcm));
        let mut tx = KeyRing::new(secrets.clone(), Direction::ServerToClient);
        let mut rx = KeyRing::new(secrets, Direction::ServerToClient);

        let symbol = [0xabu8; 64];
        let mut packet = vec![0u8; data_packet_len(64)];
        let prefix = DataPrefix {
            transfer_id: 7,
            block_id: 300_000,
            esi: 12345,
        };
        prefix.encode(&mut packet[HEADER_LEN..]);
        let symbol_end = packet.len() - TAG_LEN;
        packet[HEADER_LEN + DATA_PREFIX_LEN..symbol_end].copy_from_slice(&symbol);
        let header = Header {
            packet_type: PacketType::Data,
            session_id: 99,
            packet_number: 1234,
        };
        seal_packet(&mut tx, &header, &mut packet);
        assert!(!packet.windows(8).any(|w| w == [0xab; 8]));

        let parsed = Header::decode(&packet).unwrap();
        assert_eq!(parsed, header);
        let plain = open_packet(&mut rx, &parsed, &mut packet).unwrap();
        assert_eq!(DataPrefix::decode(plain), Some(prefix));
        assert_eq!(&plain[DATA_PREFIX_LEN..], &symbol[..]);
    }
}
