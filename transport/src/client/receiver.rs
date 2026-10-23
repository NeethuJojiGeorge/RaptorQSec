//! Client data-channel receive path.
//!
//! A dedicated thread receives datagrams, checks the replay window, authenticates and decrypts
//! them and hands symbols to the [`TransferRx`] of their transfer. Symbols are inserted into
//! per-block RaptorQ decoders; as soon as a block has K symbols its decoder is moved to the
//! rayon pool for decoding, while later symbols of that block are queued. Decoded blocks are
//! verified, written to the sink and hashed in order.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::iter;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use raptorq::{EncodingPacket, ObjectTransmissionInformation, PayloadId, SourceBlockDecoder};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio::sync::mpsc::UnboundedSender;

use crate::client::sink::BlockSink;
use crate::crypto::{Direction, ESI_SPACE, KeyRing, SessionSecrets};
use crate::layout::BlockLayout;
use crate::object::RandomObject;
use crate::replay::ReplayWindow;
use crate::udp::{DataSocket, RecvBuffers, is_transient_recv_error};
use crate::wire::control::{BlockProgress, SessionStats, TransferFeedback};
use crate::wire::packet::{
    CHALLENGE_LEN, DATA_PREFIX_LEN, DataPrefix, Header, PacketType, open_packet,
};

const MAX_EARLY_PACKETS: usize = 4096;
const EARLY_PACKET_LIFETIME: Duration = Duration::from_secs(5);

struct EarlyPacket {
    received: Instant,
    prefix: DataPrefix,
    symbol: Vec<u8>,
}

/// State shared between the receive thread and the client's control tasks.
pub struct RxShared {
    session_id: u64,
    start: Instant,
    highest_pn: AtomicU64,
    packets: AtomicU64,
    bytes: AtomicU64,
    transfers: Mutex<HashMap<u32, Arc<TransferRx>>>,
    generation: AtomicU64,
    early: Mutex<VecDeque<EarlyPacket>>,
    bind_acks: UnboundedSender<[u8; CHALLENGE_LEN]>,
    simulated_loss: f64,
}

impl RxShared {
    pub fn new(
        session_id: u64,
        bind_acks: UnboundedSender<[u8; CHALLENGE_LEN]>,
        simulated_loss: f64,
    ) -> RxShared {
        RxShared {
            session_id,
            start: Instant::now(),
            highest_pn: AtomicU64::new(0),
            packets: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            transfers: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
            early: Mutex::new(VecDeque::new()),
            bind_acks,
            simulated_loss,
        }
    }

    /// Highest authenticated packet number whose symbol has been delivered.
    pub fn highest_pn(&self) -> u64 {
        self.highest_pn.load(Ordering::Acquire)
    }

    pub fn stats(&self) -> SessionStats {
        SessionStats {
            highest_pn: self.highest_pn(),
            packets: self.packets.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            timestamp_us: self.start.elapsed().as_micros() as u64,
        }
    }

    /// Starts routing symbols of `transfer` to it, including symbols that arrived before the
    /// transfer was registered.
    pub fn register(&self, transfer: Arc<TransferRx>) {
        let early_packets = {
            let mut early = self.early.lock().unwrap();
            self.transfers
                .lock()
                .unwrap()
                .insert(transfer.transfer_id, transfer.clone());
            self.generation.fetch_add(1, Ordering::Release);
            let (matching, rest): (VecDeque<_>, VecDeque<_>) = early
                .drain(..)
                .partition(|packet| packet.prefix.transfer_id == transfer.transfer_id);
            *early = rest;
            matching
        };
        for packet in early_packets {
            transfer.on_symbol(packet.prefix.block_id, packet.prefix.esi, &packet.symbol);
        }
    }

    pub fn unregister(&self, transfer_id: u32) {
        self.transfers.lock().unwrap().remove(&transfer_id);
        self.generation.fetch_add(1, Ordering::Release);
    }

    fn push_early(&self, prefix: DataPrefix, symbol: &[u8]) {
        let mut early = self.early.lock().unwrap();
        // The transfer may have been registered since the caller's lookup.
        let registered = self
            .transfers
            .lock()
            .unwrap()
            .get(&prefix.transfer_id)
            .cloned();
        if let Some(transfer) = registered {
            drop(early);
            transfer.on_symbol(prefix.block_id, prefix.esi, symbol);
            return;
        }
        let now = Instant::now();
        while early
            .front()
            .is_some_and(|packet| now.duration_since(packet.received) > EARLY_PACKET_LIFETIME)
            || early.len() >= MAX_EARLY_PACKETS
        {
            early.pop_front();
        }
        early.push_back(EarlyPacket {
            received: now,
            prefix,
            symbol: symbol.to_vec(),
        });
    }
}

/// Per-thread receive state.
struct RxLoop {
    shared: Arc<RxShared>,
    keys: KeyRing,
    replay: ReplayWindow,
    cache: HashMap<u32, Arc<TransferRx>>,
    cache_generation: u64,
    rng: StdRng,
}

impl RxLoop {
    fn handle(&mut self, datagram: &mut [u8]) {
        let shared = &self.shared;
        if shared.simulated_loss > 0.0 && self.rng.random::<f64>() < shared.simulated_loss {
            return;
        }
        let Some(header) = Header::decode(datagram) else {
            return;
        };
        if header.session_id != shared.session_id || !self.replay.check(header.packet_number) {
            return;
        }
        let datagram_len = datagram.len() as u64;
        let Some(plaintext) = open_packet(&mut self.keys, &header, datagram) else {
            return;
        };
        self.replay.accept(header.packet_number);

        match header.packet_type {
            PacketType::Data => {
                if let Some(prefix) = DataPrefix::decode(plaintext) {
                    let symbol = &plaintext[DATA_PREFIX_LEN..];
                    let generation = shared.generation.load(Ordering::Acquire);
                    if generation != self.cache_generation {
                        self.cache = shared.transfers.lock().unwrap().clone();
                        self.cache_generation = generation;
                    }
                    match self.cache.get(&prefix.transfer_id) {
                        Some(transfer) => transfer.on_symbol(prefix.block_id, prefix.esi, symbol),
                        None => shared.push_early(prefix, symbol),
                    }
                }
            }
            PacketType::BindAck => {
                if plaintext.len() >= CHALLENGE_LEN {
                    let mut challenge = [0u8; CHALLENGE_LEN];
                    challenge.copy_from_slice(&plaintext[..CHALLENGE_LEN]);
                    let _ = shared.bind_acks.send(challenge);
                }
            }
            PacketType::Bind => {}
        }
        // Statistics are updated after delivery, so a feedback snapshot taken after reading
        // `highest_pn` reflects every packet up to it.
        shared.packets.fetch_add(1, Ordering::Relaxed);
        shared.bytes.fetch_add(datagram_len, Ordering::Relaxed);
        shared
            .highest_pn
            .fetch_max(header.packet_number, Ordering::Release);
    }
}

/// Starts the receive thread; it stops when `shutdown` is notified.
pub fn spawn_rx_thread(
    runtime: tokio::runtime::Runtime,
    socket: Arc<DataSocket>,
    shared: Arc<RxShared>,
    secrets: Arc<SessionSecrets>,
    max_datagram: usize,
    shutdown: Arc<Notify>,
) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("rqt-client-rx".into())
        .spawn(move || {
            runtime.block_on(async move {
                let mut buffers = RecvBuffers::new(&socket, max_datagram);
                let mut state = RxLoop {
                    shared,
                    keys: KeyRing::new(secrets, Direction::ServerToClient),
                    replay: ReplayWindow::new(),
                    cache: HashMap::new(),
                    cache_generation: u64::MAX,
                    rng: StdRng::from_os_rng(),
                };
                loop {
                    let result = tokio::select! {
                        result = buffers.recv_with(&socket, |_, datagram| state.handle(datagram)) => result,
                        _ = shutdown.notified() => break,
                    };
                    if let Err(error) = result
                        && !is_transient_recv_error(&error)
                    {
                        tracing::warn!("data channel receive failed: {error}");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            })
        })
}

enum BlockSlot {
    Idle,
    Collecting(Box<SourceBlockDecoder>),
    /// The decoder is on a worker thread; symbols arriving meanwhile are queued.
    Decoding {
        pending: Vec<EncodingPacket>,
        received: u32,
    },
    Done,
}

struct RxState {
    blocks: Vec<BlockSlot>,
    active: BTreeSet<u32>,
    completed_count: u32,
    completed_prefix: u32,
    completed_beyond: BTreeSet<u32>,
    decode_attempts: u64,
    decode_failures: u64,
    error: Option<String>,
    done: bool,
}

/// Hashes decoded blocks in object order, buffering blocks that complete out of order.
struct InOrderHasher {
    hasher: Sha256,
    next: u32,
    pending: BTreeMap<u32, Vec<u8>>,
}

impl InOrderHasher {
    fn push(&mut self, block: u32, data: Vec<u8>) {
        if block != self.next {
            self.pending.insert(block, data);
            return;
        }
        self.hasher.update(&data);
        self.next += 1;
        while let Some(data) = self.pending.remove(&self.next) {
            self.hasher.update(&data);
            self.next += 1;
        }
    }
}

/// Counters reported at the end of a transfer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxCounters {
    pub symbols_received: u64,
    pub decode_attempts: u64,
    pub decode_failures: u64,
}

/// Receive state of one transfer.
pub struct TransferRx {
    pub transfer_id: u32,
    layout: BlockLayout,
    oti: ObjectTransmissionInformation,
    state: Mutex<RxState>,
    sink: Arc<dyn BlockSink>,
    verifier: Option<RandomObject>,
    hasher: Option<Mutex<InOrderHasher>>,
    symbols: AtomicU64,
    /// Signalled when the receiver state changed in a way the sender should learn about soon.
    pub progress: Notify,
    /// Signalled when the transfer finished or failed.
    pub finished: Notify,
}

impl TransferRx {
    pub fn new(
        transfer_id: u32,
        layout: BlockLayout,
        sink: Arc<dyn BlockSink>,
        verifier: Option<RandomObject>,
        hash: bool,
    ) -> TransferRx {
        let num_blocks = layout.num_blocks;
        TransferRx {
            transfer_id,
            layout,
            oti: layout.block_oti(),
            state: Mutex::new(RxState {
                blocks: (0..num_blocks).map(|_| BlockSlot::Idle).collect(),
                active: BTreeSet::new(),
                completed_count: 0,
                completed_prefix: 0,
                completed_beyond: BTreeSet::new(),
                decode_attempts: 0,
                decode_failures: 0,
                error: None,
                done: num_blocks == 0,
            }),
            sink,
            verifier,
            hasher: hash.then(|| {
                Mutex::new(InOrderHasher {
                    hasher: Sha256::new(),
                    next: 0,
                    pending: BTreeMap::new(),
                })
            }),
            symbols: AtomicU64::new(0),
            progress: Notify::new(),
            finished: Notify::new(),
        }
    }

    /// Adds a received symbol.
    pub fn on_symbol(self: &Arc<Self>, block: u32, esi: u32, symbol: &[u8]) {
        if block >= self.layout.num_blocks
            || esi >= ESI_SPACE
            || symbol.len() != usize::from(self.layout.symbol_size)
        {
            return;
        }
        self.symbols.fetch_add(1, Ordering::Relaxed);
        let packet = || EncodingPacket::new(PayloadId::new(0, esi), symbol.to_vec());
        let source_symbols = self.layout.block_symbols(block);

        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        if state.done {
            return;
        }
        let slot = &mut state.blocks[block as usize];
        match slot {
            BlockSlot::Done => return,
            BlockSlot::Decoding { pending, .. } => {
                pending.push(packet());
                return;
            }
            BlockSlot::Idle => {
                let block_len = self.layout.padded_block_len(block) as u64;
                *slot = BlockSlot::Collecting(Box::new(SourceBlockDecoder::new(
                    0, &self.oti, block_len,
                )));
                state.active.insert(block);
            }
            BlockSlot::Collecting(_) => {}
        }
        let BlockSlot::Collecting(decoder) = slot else {
            unreachable!("slot is collecting");
        };
        let received = decoder.received_symbol_count();
        if received + 1 < source_symbols {
            // Below K symbols `decode` only stores the symbol.
            let _ = decoder.decode(iter::once(packet()));
            return;
        }
        let BlockSlot::Collecting(decoder) = std::mem::replace(
            slot,
            BlockSlot::Decoding {
                pending: Vec::new(),
                received: received + 1,
            },
        ) else {
            unreachable!("slot is collecting");
        };
        state.decode_attempts += 1;
        drop(guard);
        let this = self.clone();
        let batch = vec![packet()];
        rayon::spawn(move || this.decode(block, decoder, batch));
    }

    fn decode(
        self: Arc<Self>,
        block: u32,
        mut decoder: Box<SourceBlockDecoder>,
        batch: Vec<EncodingPacket>,
    ) {
        if let Some(data) = decoder.decode(batch) {
            drop(decoder);
            self.finish_block(block, data);
            return;
        }
        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        let slot = &mut state.blocks[block as usize];
        let BlockSlot::Decoding { pending, received } = slot else {
            return;
        };
        if pending.is_empty() {
            *slot = BlockSlot::Collecting(decoder);
            state.decode_failures += 1;
            drop(guard);
            self.progress.notify_one();
            return;
        }
        let batch = std::mem::take(pending);
        *received += batch.len() as u32;
        state.decode_attempts += 1;
        drop(guard);
        rayon::spawn(move || self.decode(block, decoder, batch));
    }

    fn finish_block(&self, block: u32, mut data: Vec<u8>) {
        data.truncate(self.layout.block_data_len(block));
        let offset = self.layout.block_offset(block);
        let mut error = None;
        if let Some(verifier) = &self.verifier
            && !verifier.verify(offset, &data)
        {
            error = Some(format!(
                "block {block} does not match the expected random stream"
            ));
        }
        if error.is_none()
            && let Err(e) = self.sink.write_block(offset, &data)
        {
            error = Some(format!("writing block {block} failed: {e}"));
        }
        if error.is_none()
            && let Some(hasher) = &self.hasher
        {
            hasher.lock().unwrap().push(block, data);
        }

        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        state.blocks[block as usize] = BlockSlot::Done;
        state.active.remove(&block);
        state.completed_count += 1;
        if block == state.completed_prefix {
            state.completed_prefix += 1;
            while state.completed_beyond.remove(&state.completed_prefix) {
                state.completed_prefix += 1;
            }
        } else {
            state.completed_beyond.insert(block);
        }
        if let Some(error) = error {
            state.error.get_or_insert(error);
            state.done = true;
        }
        if state.completed_count == self.layout.num_blocks {
            state.done = true;
        }
        let done = state.done;
        drop(guard);
        self.progress.notify_one();
        if done {
            self.finished.notify_one();
        }
    }

    /// Records a fatal error and finishes the transfer.
    pub fn fail(&self, message: String) {
        let mut state = self.state.lock().unwrap();
        state.error.get_or_insert(message);
        state.done = true;
        drop(state);
        self.finished.notify_one();
    }

    /// `None` while running, then `Ok` or the first error.
    pub fn outcome(&self) -> Option<Result<(), String>> {
        let state = self.state.lock().unwrap();
        if !state.done {
            return None;
        }
        Some(match &state.error {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        })
    }

    /// Snapshot of the receive state for the sender. `highest_pn` must be read before calling.
    pub fn feedback(&self, highest_pn: u64) -> TransferFeedback {
        let state = self.state.lock().unwrap();
        let progress = state
            .active
            .iter()
            .filter_map(|&block| {
                let source_symbols = self.layout.block_symbols(block);
                match &state.blocks[block as usize] {
                    BlockSlot::Collecting(decoder) => {
                        let received = decoder.received_symbol_count();
                        Some(BlockProgress {
                            block,
                            received,
                            // At or above K symbols a decoding attempt failed: ask for one more.
                            need: source_symbols.saturating_sub(received).max(1),
                        })
                    }
                    BlockSlot::Decoding { pending, received } => Some(BlockProgress {
                        block,
                        received: received + pending.len() as u32,
                        need: 0,
                    }),
                    BlockSlot::Idle | BlockSlot::Done => None,
                }
            })
            .collect();
        TransferFeedback {
            highest_pn,
            completed_prefix: state.completed_prefix,
            completed: state.completed_beyond.iter().copied().collect(),
            progress,
        }
    }

    /// SHA-256 of the object, once every block has been hashed.
    pub fn digest(&self) -> Option<[u8; 32]> {
        let hasher = self.hasher.as_ref()?.lock().unwrap();
        (hasher.next == self.layout.num_blocks).then(|| hasher.hasher.clone().finalize().into())
    }

    pub fn counters(&self) -> RxCounters {
        let state = self.state.lock().unwrap();
        RxCounters {
            symbols_received: self.symbols.load(Ordering::Relaxed),
            decode_attempts: state.decode_attempts,
            decode_failures: state.decode_failures,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::sink::MemorySink;
    use raptorq::SourceBlockEncoder;

    #[test]
    fn decodes_blocks_from_mixed_symbols_out_of_order() {
        let data: Vec<u8> = (0..50_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let layout = BlockLayout::compute(data.len() as u64, 64, 100).unwrap();
        let sink = Arc::new(MemorySink::new(data.len() as u64).unwrap());
        let transfer = Arc::new(TransferRx::new(1, layout, sink.clone(), None, true));

        let mut symbol = vec![0u8; 64];
        for block in (0..layout.num_blocks).rev() {
            let mut padded = vec![0u8; layout.padded_block_len(block)];
            let offset = layout.block_offset(block) as usize;
            let len = layout.block_data_len(block);
            padded[..len].copy_from_slice(&data[offset..offset + len]);
            let encoder = SourceBlockEncoder::new(0, &layout.block_oti(), &padded);
            let k = layout.block_symbols(block);
            // Drop every third source symbol and replace it with repair symbols.
            let esis = (0..k)
                .filter(|esi| esi % 3 != 0)
                .chain(k + 10..k + 10 + k / 3 + 3);
            for esi in esis {
                encoder.encode_symbol_into(esi, &mut symbol);
                transfer.on_symbol(block, esi, &symbol);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while transfer.outcome().is_none() {
            assert!(Instant::now() < deadline, "decoding timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(transfer.outcome(), Some(Ok(())));
        assert_eq!(sink.take_data().unwrap(), data);
        let expected: [u8; 32] = Sha256::digest(&data).into();
        assert_eq!(transfer.digest(), Some(expected));
        let feedback = transfer.feedback(0);
        assert_eq!(feedback.completed_prefix, layout.num_blocks);
        assert!(feedback.progress.is_empty());
    }
}
