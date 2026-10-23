//! Per-session sender thread.
//!
//! The sender keeps a window of encoded source blocks per transfer. Packets are produced one at
//! a time: a block is chosen uniformly at random (CSPRNG) among the blocks that still have
//! symbol budget, its next ESI is taken from the keyed [`SymbolOrder`], the symbol is generated
//! directly into the packet buffer, sealed with AES-GCM and appended to a segmentation-offload
//! batch. Pacing follows the [`RateController`].
//!
//! Each block is given a *budget*: the number of symbols the receiver is expected to need,
//! inflated for the estimated loss rate. When a block has used its budget it waits for
//! feedback; once feedback covers its last packet (or a tail-loss timeout expires) the budget is
//! topped up by the receiver-reported shortfall. Blocks leave the window when the receiver
//! reports them decoded, and new blocks are encoded on the rayon pool to refill the window.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, select};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use raptorq::SourceBlockEncoder;
use tokio::sync::mpsc::UnboundedSender;

use crate::crypto::{Direction, FeistelPrp, KeyRing, SessionSecrets, SymbolOrder, TAG_LEN};
use crate::layout::BlockLayout;
use crate::object::ObjectSource;
use crate::rate::{Pacer, RateConfig, RateController};
use crate::udp::{DataSocket, MAX_SEND_BATCH_BYTES};
use crate::wire::control::{SessionStats, TransferFeedback};
use crate::wire::packet::{
    DATA_PREFIX_LEN, DataPrefix, HEADER_LEN, Header, PacketType, data_packet_len, seal_packet,
};

const ESI_BATCH: usize = 32;
const IDLE_WAIT: Duration = Duration::from_millis(20);
const MIN_TAIL_TIMEOUT: Duration = Duration::from_millis(50);

/// Tunables of the sender.
#[derive(Clone, Debug)]
pub struct SenderConfig {
    /// Maximum number of encoded blocks held per transfer.
    pub window_blocks: usize,
    pub rate: RateConfig,
    /// Rounds of the ESI permutation.
    pub prp_rounds: u8,
    /// Extra symbols beyond K in a block's first budget.
    pub initial_extra_symbols: u32,
    /// Safety margin in standard deviations of the binomial loss model.
    pub budget_sigma: f64,
}

impl Default for SenderConfig {
    fn default() -> Self {
        SenderConfig {
            window_blocks: 32,
            rate: RateConfig::default(),
            prp_rounds: crate::crypto::DEFAULT_ROUNDS,
            initial_extra_symbols: 2,
            budget_sigma: 1.0,
        }
    }
}

pub enum SenderCommand {
    /// The client's validated data-channel address.
    SetPeer(SocketAddr),
    AddTransfer(NewTransfer),
    Feedback {
        transfer_id: u32,
        feedback: TransferFeedback,
    },
    RemoveTransfer {
        transfer_id: u32,
    },
    Stats {
        stats: SessionStats,
        rtt: Duration,
    },
}

pub struct NewTransfer {
    pub transfer_id: u32,
    pub layout: BlockLayout,
    pub source: Arc<dyn ObjectSource>,
    pub max_rate_bps: Option<u64>,
    pub events: UnboundedSender<TransferEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferEvent {
    /// The receiver reported every block decoded; sending stopped.
    Completed { packets_sent: u64 },
    /// The transfer was removed on request before completion.
    Removed { packets_sent: u64 },
    /// The transfer failed (e.g. the object could not be read).
    Failed { message: String },
}

/// Handle to a session's sender thread; the thread exits when all handles are dropped.
pub struct SenderHandle {
    commands: Sender<SenderCommand>,
    _thread: JoinHandle<()>,
}

impl SenderHandle {
    pub fn spawn(
        session_id: u64,
        socket: Arc<DataSocket>,
        secrets: Arc<SessionSecrets>,
        next_pn: Arc<AtomicU64>,
        config: SenderConfig,
    ) -> std::io::Result<SenderHandle> {
        let (commands, command_rx) = crossbeam_channel::unbounded();
        let thread = std::thread::Builder::new()
            .name(format!("rqt-sender-{session_id:016x}"))
            .spawn(move || {
                SessionSender::new(session_id, socket, secrets, next_pn, config, command_rx).run();
            })?;
        Ok(SenderHandle {
            commands,
            _thread: thread,
        })
    }

    pub fn send(&self, command: SenderCommand) {
        let _ = self.commands.send(command);
    }
}

struct PreparedBlock {
    transfer_id: u32,
    block_id: u32,
    result: Result<SourceBlockEncoder, String>,
}

struct ActiveBlock {
    transfer_id: u32,
    block_id: u32,
    source_symbols: u32,
    encoder: SourceBlockEncoder,
    order: SymbolOrder,
    /// Number of symbols sent so far (index into the symbol order).
    sequence: u64,
    /// Total number of symbols the block may send before waiting for feedback.
    budget: u64,
    last_pn: u64,
    last_send: Instant,
    sendable_pos: Option<usize>,
    esi_buf: [u32; ESI_BATCH],
    esi_start: u64,
    esi_len: usize,
}

impl ActiveBlock {
    fn next_esi(&mut self, prp: &FeistelPrp) -> u32 {
        let offset = self.sequence.wrapping_sub(self.esi_start);
        if self.sequence < self.esi_start || offset >= self.esi_len as u64 {
            self.esi_start = self.sequence;
            self.order.fill(prp, self.sequence, &mut self.esi_buf);
            self.esi_len = ESI_BATCH;
            return self.esi_buf[0];
        }
        self.esi_buf[offset as usize]
    }
}

struct TransferState {
    layout: BlockLayout,
    source: Arc<dyn ObjectSource>,
    events: UnboundedSender<TransferEvent>,
    max_rate_bps: Option<u64>,
    packet_len: usize,
    next_prepare: u32,
    preparing: usize,
    slots: HashMap<u32, usize>,
    completed: Vec<u64>,
    completed_count: u32,
    acked_prefix: u32,
    packets_sent: u64,
}

impl TransferState {
    fn is_completed(&self, block: u32) -> bool {
        self.completed[(block / 64) as usize] & (1 << (block % 64)) != 0
    }

    fn mark_completed(&mut self, block: u32) -> bool {
        let word = &mut self.completed[(block / 64) as usize];
        let bit = 1u64 << (block % 64);
        if *word & bit != 0 {
            return false;
        }
        *word |= bit;
        self.completed_count += 1;
        true
    }
}

/// Number of symbols to send so that, with loss probability `loss`, at least `need + extra`
/// arrive with a margin of `sigma` standard deviations.
fn symbol_budget(need: u32, extra: u32, loss: f64, sigma: f64) -> u64 {
    let loss = loss.clamp(0.0, 0.9);
    let target = f64::from(need + extra);
    let symbols = (target + sigma * (target * loss).sqrt()) / (1.0 - loss);
    (symbols.ceil() as u64).max(u64::from(need + extra))
}

struct SessionSender {
    session_id: u64,
    socket: Arc<DataSocket>,
    keys: KeyRing,
    prp: FeistelPrp,
    next_pn: Arc<AtomicU64>,
    config: SenderConfig,
    commands: Receiver<SenderCommand>,
    prepared_tx: Sender<PreparedBlock>,
    prepared_rx: Receiver<PreparedBlock>,
    peer: Option<SocketAddr>,
    transfers: HashMap<u32, TransferState>,
    blocks: Vec<Option<ActiveBlock>>,
    free_slots: Vec<usize>,
    sendable: Vec<usize>,
    rate: RateController,
    pacer: Pacer,
    rtt: Duration,
    rng: StdRng,
    batch: Vec<u8>,
    batch_len: usize,
    batch_count: usize,
    batch_segment: usize,
    app_limited: bool,
    last_send_error: Option<Instant>,
}

impl SessionSender {
    fn new(
        session_id: u64,
        socket: Arc<DataSocket>,
        secrets: Arc<SessionSecrets>,
        next_pn: Arc<AtomicU64>,
        config: SenderConfig,
        commands: Receiver<SenderCommand>,
    ) -> SessionSender {
        let (prepared_tx, prepared_rx) = crossbeam_channel::unbounded();
        let now = Instant::now();
        SessionSender {
            session_id,
            socket,
            keys: KeyRing::new(secrets.clone(), Direction::ServerToClient),
            prp: FeistelPrp::new(
                &secrets.permutation_key(Direction::ServerToClient),
                config.prp_rounds,
            ),
            next_pn,
            rate: RateController::new(config.rate, now),
            config,
            commands,
            prepared_tx,
            prepared_rx,
            peer: None,
            transfers: HashMap::new(),
            blocks: Vec::new(),
            free_slots: Vec::new(),
            sendable: Vec::new(),
            pacer: Pacer::new(now),
            rtt: Duration::from_millis(100),
            rng: StdRng::from_os_rng(),
            batch: vec![0u8; MAX_SEND_BATCH_BYTES.max(usize::from(u16::MAX))],
            batch_len: 0,
            batch_count: 0,
            batch_segment: 0,
            app_limited: true,
            last_send_error: None,
        }
    }

    fn run(mut self) {
        loop {
            if !self.drain_channels() {
                break;
            }
            self.schedule_preparation();

            if self.peer.is_none() || self.sendable.is_empty() {
                self.flush();
                self.app_limited = true;
                if !self.wait(IDLE_WAIT) {
                    break;
                }
                continue;
            }

            let slot = self.sendable[self.rng.random_range(0..self.sendable.len())];
            let packet_len = {
                let block = self.blocks[slot].as_ref().expect("sendable slot is active");
                self.transfers[&block.transfer_id].packet_len
            };
            let rate = self.rate.rate_bps();
            self.pacer.refill(Instant::now(), rate);
            if !self.pacer.try_consume(packet_len) {
                self.flush();
                let wait = self.pacer.time_until(packet_len, rate);
                if wait >= Duration::from_millis(2) {
                    if !self.wait(wait) {
                        break;
                    }
                } else {
                    std::thread::sleep(wait);
                }
                continue;
            }
            self.emit(slot, packet_len);
        }
        self.flush();
    }

    /// Processes all queued commands and prepared blocks; returns `false` once the control
    /// side has dropped its handle.
    fn drain_channels(&mut self) -> bool {
        loop {
            match self.commands.try_recv() {
                Ok(command) => self.handle_command(command),
                Err(crossbeam_channel::TryRecvError::Empty) => break,
                Err(crossbeam_channel::TryRecvError::Disconnected) => return false,
            }
        }
        while let Ok(prepared) = self.prepared_rx.try_recv() {
            self.install_prepared(prepared);
        }
        true
    }

    /// Blocks until a command or prepared block arrives or `timeout` passes.
    fn wait(&mut self, timeout: Duration) -> bool {
        let commands = self.commands.clone();
        let prepared = self.prepared_rx.clone();
        select! {
            recv(commands) -> command => match command {
                Ok(command) => self.handle_command(command),
                Err(_) => return false,
            },
            recv(prepared) -> block => {
                if let Ok(block) = block {
                    self.install_prepared(block);
                }
            },
            default(timeout) => {},
        }
        true
    }

    fn handle_command(&mut self, command: SenderCommand) {
        match command {
            SenderCommand::SetPeer(peer) => {
                self.flush();
                self.peer = Some(peer);
            }
            SenderCommand::AddTransfer(transfer) => self.add_transfer(transfer),
            SenderCommand::Feedback {
                transfer_id,
                feedback,
            } => self.on_feedback(transfer_id, &feedback),
            SenderCommand::RemoveTransfer { transfer_id } => {
                if let Some(state) = self.remove_transfer(transfer_id) {
                    let _ = state.events.send(TransferEvent::Removed {
                        packets_sent: state.packets_sent,
                    });
                }
            }
            SenderCommand::Stats { stats, rtt } => {
                self.rtt = rtt;
                self.rate
                    .on_stats(Instant::now(), &stats, self.app_limited, rtt);
                self.app_limited = false;
            }
        }
    }

    fn add_transfer(&mut self, transfer: NewTransfer) {
        let layout = transfer.layout;
        if layout.num_blocks == 0 {
            let _ = transfer
                .events
                .send(TransferEvent::Completed { packets_sent: 0 });
            return;
        }
        self.transfers.insert(
            transfer.transfer_id,
            TransferState {
                layout,
                source: transfer.source,
                events: transfer.events,
                max_rate_bps: transfer.max_rate_bps,
                packet_len: data_packet_len(layout.symbol_size),
                next_prepare: 0,
                preparing: 0,
                slots: HashMap::new(),
                completed: vec![0; layout.num_blocks.div_ceil(64) as usize],
                completed_count: 0,
                acked_prefix: 0,
                packets_sent: 0,
            },
        );
        self.update_rate_cap();
    }

    fn remove_transfer(&mut self, transfer_id: u32) -> Option<TransferState> {
        let state = self.transfers.remove(&transfer_id)?;
        for &slot in state.slots.values() {
            self.release_slot(slot);
        }
        self.update_rate_cap();
        Some(state)
    }

    fn update_rate_cap(&mut self) {
        let cap = self
            .transfers
            .values()
            .filter_map(|transfer| transfer.max_rate_bps)
            .min();
        self.rate.set_cap(cap);
    }

    fn schedule_preparation(&mut self) {
        let window = self.config.window_blocks.max(1);
        for (&transfer_id, transfer) in self.transfers.iter_mut() {
            while transfer.slots.len() + transfer.preparing < window
                && transfer.next_prepare < transfer.layout.num_blocks
            {
                let block_id = transfer.next_prepare;
                transfer.next_prepare += 1;
                if transfer.is_completed(block_id) {
                    continue;
                }
                transfer.preparing += 1;
                let source = transfer.source.clone();
                let layout = transfer.layout;
                let done = self.prepared_tx.clone();
                rayon::spawn(move || {
                    let result = encode_block(source.as_ref(), &layout, block_id);
                    let _ = done.send(PreparedBlock {
                        transfer_id,
                        block_id,
                        result,
                    });
                });
            }
        }
    }

    fn install_prepared(&mut self, prepared: PreparedBlock) {
        let Some(transfer) = self.transfers.get_mut(&prepared.transfer_id) else {
            return;
        };
        transfer.preparing -= 1;
        let encoder = match prepared.result {
            Ok(encoder) => encoder,
            Err(message) => {
                tracing::warn!(transfer = prepared.transfer_id, "{message}");
                if let Some(state) = self.remove_transfer(prepared.transfer_id) {
                    let _ = state.events.send(TransferEvent::Failed { message });
                }
                return;
            }
        };
        if transfer.is_completed(prepared.block_id) {
            return;
        }
        let source_symbols = transfer.layout.block_symbols(prepared.block_id);
        let budget = symbol_budget(
            source_symbols,
            self.config.initial_extra_symbols,
            self.rate.loss_estimate(),
            self.config.budget_sigma,
        );
        let block = ActiveBlock {
            transfer_id: prepared.transfer_id,
            block_id: prepared.block_id,
            source_symbols,
            encoder,
            order: SymbolOrder::new(prepared.transfer_id, prepared.block_id, source_symbols),
            sequence: 0,
            budget,
            last_pn: 0,
            last_send: Instant::now(),
            sendable_pos: None,
            esi_buf: [0; ESI_BATCH],
            esi_start: 0,
            esi_len: 0,
        };
        let slot = match self.free_slots.pop() {
            Some(slot) => {
                self.blocks[slot] = Some(block);
                slot
            }
            None => {
                self.blocks.push(Some(block));
                self.blocks.len() - 1
            }
        };
        transfer.slots.insert(prepared.block_id, slot);
        self.add_sendable(slot);
    }

    fn add_sendable(&mut self, slot: usize) {
        let block = self.blocks[slot].as_mut().expect("active slot");
        if block.sendable_pos.is_none() {
            block.sendable_pos = Some(self.sendable.len());
            self.sendable.push(slot);
        }
    }

    fn remove_sendable(&mut self, slot: usize) {
        let Some(block) = self.blocks[slot].as_mut() else {
            return;
        };
        if let Some(pos) = block.sendable_pos.take() {
            self.sendable.swap_remove(pos);
            if let Some(&moved) = self.sendable.get(pos) {
                self.blocks[moved]
                    .as_mut()
                    .expect("sendable slot is active")
                    .sendable_pos = Some(pos);
            }
        }
    }

    fn release_slot(&mut self, slot: usize) {
        self.remove_sendable(slot);
        self.blocks[slot] = None;
        self.free_slots.push(slot);
    }

    fn on_feedback(&mut self, transfer_id: u32, feedback: &TransferFeedback) {
        let Some(transfer) = self.transfers.get_mut(&transfer_id) else {
            return;
        };
        let num_blocks = transfer.layout.num_blocks;
        let mut decoded = Vec::new();
        let prefix = feedback.completed_prefix.min(num_blocks);
        while transfer.acked_prefix < prefix {
            decoded.push(transfer.acked_prefix);
            transfer.acked_prefix += 1;
        }
        decoded.extend(
            feedback
                .completed
                .iter()
                .copied()
                .filter(|&b| b < num_blocks),
        );

        for block_id in decoded {
            let Some(transfer) = self.transfers.get_mut(&transfer_id) else {
                return;
            };
            if !transfer.mark_completed(block_id) {
                continue;
            }
            if let Some(slot) = transfer.slots.remove(&block_id) {
                self.release_slot(slot);
            }
            let transfer = &self.transfers[&transfer_id];
            if transfer.completed_count == transfer.layout.num_blocks {
                let state = self.remove_transfer(transfer_id).expect("transfer exists");
                let _ = state.events.send(TransferEvent::Completed {
                    packets_sent: state.packets_sent,
                });
                return;
            }
        }

        let Some(transfer) = self.transfers.get(&transfer_id) else {
            return;
        };
        let now = Instant::now();
        let tail_timeout = (self.rtt * 2 + Duration::from_millis(20)).max(MIN_TAIL_TIMEOUT);
        let needs: HashMap<u32, u32> = feedback
            .progress
            .iter()
            .map(|progress| (progress.block, progress.need))
            .collect();
        let mut top_ups = Vec::new();
        for (&block_id, &slot) in &transfer.slots {
            let block = self.blocks[slot].as_ref().expect("active slot");
            let waiting = block.sequence >= block.budget;
            let accounted = block.last_pn <= feedback.highest_pn
                || now.duration_since(block.last_send) > tail_timeout;
            if waiting && accounted {
                let need = needs
                    .get(&block_id)
                    .copied()
                    .unwrap_or(block.source_symbols);
                if need > 0 {
                    top_ups.push((slot, need));
                }
            }
        }
        let loss = self.rate.loss_estimate();
        for (slot, need) in top_ups {
            let block = self.blocks[slot].as_mut().expect("active slot");
            block.budget = block.sequence + symbol_budget(need, 1, loss, self.config.budget_sigma);
            self.add_sendable(slot);
        }
    }

    /// Builds one data packet for the block in `slot` and appends it to the send batch.
    fn emit(&mut self, slot: usize, packet_len: usize) {
        if self.batch_len > 0
            && (self.batch_segment != packet_len
                || self.batch_len + packet_len > MAX_SEND_BATCH_BYTES
                || self.batch_count >= self.socket.max_segments())
        {
            self.flush();
        }
        let now = Instant::now();
        let packet_number = self.next_pn.fetch_add(1, Ordering::Relaxed);
        let block = self.blocks[slot].as_mut().expect("sendable slot is active");
        let esi = block.next_esi(&self.prp);

        let packet = &mut self.batch[self.batch_len..self.batch_len + packet_len];
        DataPrefix {
            transfer_id: block.transfer_id,
            block_id: block.block_id,
            esi,
        }
        .encode(&mut packet[HEADER_LEN..]);
        block.encoder.encode_symbol_into(
            esi,
            &mut packet[HEADER_LEN + DATA_PREFIX_LEN..packet_len - TAG_LEN],
        );
        let header = Header {
            packet_type: PacketType::Data,
            session_id: self.session_id,
            packet_number,
        };
        seal_packet(&mut self.keys, &header, packet);

        self.batch_len += packet_len;
        self.batch_count += 1;
        self.batch_segment = packet_len;

        block.sequence += 1;
        block.last_pn = packet_number;
        block.last_send = now;
        let exhausted = block.sequence >= block.budget;
        let transfer_id = block.transfer_id;
        if let Some(transfer) = self.transfers.get_mut(&transfer_id) {
            transfer.packets_sent += 1;
        }
        if exhausted {
            self.remove_sendable(slot);
        }
        if self.batch_count >= self.socket.max_segments()
            || self.batch_len + packet_len > MAX_SEND_BATCH_BYTES
        {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.batch_len == 0 {
            return;
        }
        if let Some(peer) = self.peer
            && let Err(error) =
                self.socket
                    .send(peer, &self.batch[..self.batch_len], self.batch_segment)
        {
            let now = Instant::now();
            if self
                .last_send_error
                .is_none_or(|last| now.duration_since(last) > Duration::from_secs(5))
            {
                tracing::warn!(
                    session = self.session_id,
                    "data channel send failed: {error}"
                );
                self.last_send_error = Some(now);
            }
        }
        self.batch_len = 0;
        self.batch_count = 0;
    }
}

/// Reads and RaptorQ-encodes one source block.
fn encode_block(
    source: &dyn ObjectSource,
    layout: &BlockLayout,
    block_id: u32,
) -> Result<SourceBlockEncoder, String> {
    let mut data = vec![0u8; layout.padded_block_len(block_id)];
    let len = layout.block_data_len(block_id);
    source
        .read_at(layout.block_offset(block_id), &mut data[..len])
        .map_err(|e| format!("reading block {block_id} failed: {e}"))?;
    Ok(SourceBlockEncoder::new(0, &layout.block_oti(), &data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_cover_loss() {
        assert_eq!(symbol_budget(1000, 2, 0.0, 1.0), 1002);
        let budget = symbol_budget(1000, 2, 0.1, 1.0);
        let expected_received = budget as f64 * 0.9;
        let sd = (budget as f64 * 0.9 * 0.1).sqrt();
        assert!(expected_received - sd >= 1001.0, "budget {budget}");
        assert!(budget < 1200);
        assert!(symbol_budget(1, 1, 0.99, 1.0) >= 2);
        assert!(symbol_budget(1000, 0, 0.5, 0.0) >= 2000);
    }
}
