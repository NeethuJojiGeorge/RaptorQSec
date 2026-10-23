//! Server-side session state shared between the control-channel task, the data-channel
//! receive thread and the session's sender thread.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rand::{Rng, RngCore};

use crate::crypto::{Direction, KeyRing, SessionSecrets, TAG_LEN};
use crate::replay::ReplayWindow;
use crate::util::constant_time_eq;
use crate::wire::packet::{
    CHALLENGE_LEN, HEADER_LEN, Header, PacketType, open_packet, seal_packet,
};

/// Minimum interval between address-validation challenges of one session.
const CHALLENGE_INTERVAL: Duration = Duration::from_millis(20);
/// Challenges expire after this long.
const CHALLENGE_LIFETIME: Duration = Duration::from_secs(30);
const MAX_PENDING_CHALLENGES: usize = 8;

pub struct ServerSession {
    pub session_id: u64,
    pub max_udp_payload: u16,
    /// Server-to-client packet number counter, shared by the sender thread and BindAcks.
    pub next_pn: Arc<AtomicU64>,
    next_transfer_id: AtomicU32,
    bind: Mutex<BindState>,
}

struct BindState {
    c2s_keys: KeyRing,
    s2c_keys: KeyRing,
    replay: ReplayWindow,
    challenges: VecDeque<(SocketAddr, [u8; CHALLENGE_LEN], Instant)>,
    last_challenge: Option<Instant>,
    validated: Option<SocketAddr>,
}

impl ServerSession {
    pub fn new(
        session_id: u64,
        secrets: Arc<SessionSecrets>,
        next_pn: Arc<AtomicU64>,
        max_udp_payload: u16,
    ) -> ServerSession {
        ServerSession {
            session_id,
            max_udp_payload,
            next_pn,
            next_transfer_id: AtomicU32::new(1),
            bind: Mutex::new(BindState {
                c2s_keys: KeyRing::new(secrets.clone(), Direction::ClientToServer),
                s2c_keys: KeyRing::new(secrets, Direction::ServerToClient),
                replay: ReplayWindow::new(),
                challenges: VecDeque::new(),
                last_challenge: None,
                validated: None,
            }),
        }
    }

    pub fn allocate_transfer_id(&self) -> u32 {
        self.next_transfer_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Handles an authenticated Bind from `from`. Returns a BindAck datagram carrying a fresh
    /// challenge if `from` is not the validated data-channel address yet. The BindAck is never
    /// larger than the Bind, so binding cannot be used for traffic amplification.
    pub fn handle_bind(
        &self,
        from: SocketAddr,
        header: &Header,
        datagram: &mut [u8],
    ) -> Option<Vec<u8>> {
        let datagram_len = datagram.len();
        let mut state = self.bind.lock().unwrap();
        if !state.replay.check(header.packet_number) {
            return None;
        }
        open_packet(&mut state.c2s_keys, header, datagram)?;
        state.replay.accept(header.packet_number);

        if state.validated == Some(from) {
            return None;
        }
        let now = Instant::now();
        if let Some(last) = state.last_challenge
            && now.duration_since(last) < CHALLENGE_INTERVAL
        {
            return None;
        }
        let mut challenge = [0u8; CHALLENGE_LEN];
        rand::rng().fill_bytes(&mut challenge);
        state.challenges.push_back((from, challenge, now));
        if state.challenges.len() > MAX_PENDING_CHALLENGES {
            state.challenges.pop_front();
        }
        state.last_challenge = Some(now);

        let min_len = HEADER_LEN + CHALLENGE_LEN + TAG_LEN;
        if datagram_len < min_len {
            return None;
        }
        let mut packet = vec![0u8; datagram_len.min(usize::from(self.max_udp_payload))];
        if packet.len() < min_len {
            return None;
        }
        packet[HEADER_LEN..HEADER_LEN + CHALLENGE_LEN].copy_from_slice(&challenge);
        let header = Header {
            packet_type: PacketType::BindAck,
            session_id: self.session_id,
            packet_number: self.next_pn.fetch_add(1, Ordering::Relaxed),
        };
        seal_packet(&mut state.s2c_keys, &header, &mut packet);
        Some(packet)
    }

    /// Validates a challenge echoed by the client over the authenticated control channel and
    /// returns the address it was sent to.
    pub fn confirm(&self, challenge: &[u8; CHALLENGE_LEN]) -> Option<SocketAddr> {
        let mut state = self.bind.lock().unwrap();
        let now = Instant::now();
        let address = state
            .challenges
            .iter()
            .find(|(_, candidate, sent)| {
                constant_time_eq(candidate, challenge)
                    && now.duration_since(*sent) < CHALLENGE_LIFETIME
            })
            .map(|(address, _, _)| *address)?;
        state.validated = Some(address);
        state.challenges.clear();
        Some(address)
    }
}

/// All live sessions, indexed by session ID.
#[derive(Default)]
pub struct SessionRegistry {
    sessions: RwLock<HashMap<u64, Arc<ServerSession>>>,
}

impl SessionRegistry {
    /// Picks a random, unused, non-zero session ID.
    pub fn allocate_id(&self) -> u64 {
        let sessions = self.sessions.read().unwrap();
        loop {
            let id: u64 = rand::rng().random();
            if id != 0 && !sessions.contains_key(&id) {
                return id;
            }
        }
    }

    pub fn insert(&self, session: Arc<ServerSession>) {
        self.sessions
            .write()
            .unwrap()
            .insert(session.session_id, session);
    }

    pub fn remove(&self, session_id: u64) {
        self.sessions.write().unwrap().remove(&session_id);
    }

    pub fn get(&self, session_id: u64) -> Option<Arc<ServerSession>> {
        self.sessions.read().unwrap().get(&session_id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::AeadAlgorithm;

    fn bind_packet(keys: &mut KeyRing, session_id: u64, pn: u64, len: usize) -> Vec<u8> {
        let mut packet = vec![0u8; len];
        let header = Header {
            packet_type: PacketType::Bind,
            session_id,
            packet_number: pn,
        };
        seal_packet(keys, &header, &mut packet);
        packet
    }

    #[test]
    fn bind_challenge_confirm_flow() {
        let secrets = Arc::new(SessionSecrets::new(&[3u8; 32], AeadAlgorithm::Aes128Gcm));
        let session = ServerSession::new(77, secrets.clone(), Arc::new(AtomicU64::new(0)), 1400);
        let mut client_tx = KeyRing::new(secrets.clone(), Direction::ClientToServer);
        let mut client_rx = KeyRing::new(secrets, Direction::ServerToClient);
        let from: SocketAddr = "192.0.2.1:4000".parse().unwrap();

        let mut bind = bind_packet(&mut client_tx, 77, 0, 1400);
        let header = Header::decode(&bind).unwrap();
        let mut ack = session
            .handle_bind(from, &header, &mut bind)
            .expect("challenge");
        assert_eq!(ack.len(), 1400);

        // Replayed Bind is ignored.
        let mut replay = bind_packet(&mut client_tx, 77, 0, 1400);
        assert!(session.handle_bind(from, &header, &mut replay).is_none());

        let ack_header = Header::decode(&ack).unwrap();
        assert_eq!(ack_header.packet_type, PacketType::BindAck);
        let plain = open_packet(&mut client_rx, &ack_header, &mut ack).unwrap();
        let challenge: [u8; CHALLENGE_LEN] = plain[..CHALLENGE_LEN].try_into().unwrap();

        assert!(session.confirm(&[0u8; CHALLENGE_LEN]).is_none());
        assert_eq!(session.confirm(&challenge), Some(from));

        // Once validated, Binds from the same address are keepalives without reply.
        std::thread::sleep(CHALLENGE_INTERVAL);
        let mut keepalive = bind_packet(&mut client_tx, 77, 1, 1400);
        let header = Header::decode(&keepalive).unwrap();
        assert!(session.handle_bind(from, &header, &mut keepalive).is_none());

        // Forged Binds are rejected.
        let mut forged = bind_packet(&mut client_tx, 77, 2, 1400);
        forged[40] ^= 1;
        let header = Header::decode(&forged).unwrap();
        let other: SocketAddr = "192.0.2.2:4000".parse().unwrap();
        assert!(session.handle_bind(other, &header, &mut forged).is_none());
    }
}
