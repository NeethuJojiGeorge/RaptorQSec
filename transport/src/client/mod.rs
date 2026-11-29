//! Transport client: opens a session with a server and fetches objects.

mod receiver;
pub mod sink;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::crypto::{AeadAlgorithm, Direction, KeyRing, SessionSecrets};
use crate::netem::{DelayLine, EmulatedPath, ImpairedSocket, Impairment, LinkStats};
use crate::object::{ObjectId, RandomObject};
use crate::tls;
use crate::udp::{DEFAULT_SOCKET_BUFFER, DataSocket};
use crate::util::AbortOnDrop;
use crate::wire::control::{
    ClientHello, ControlDatagram, DEFAULT_EARLY_PACKETS, PROTOCOL_VERSION, SessionClientMsg,
    SessionServerMsg, TransferClientMsg, TransferRequest, TransferServerMsg, read_message,
    try_send_datagram, write_message,
};
use crate::wire::packet::{
    CHALLENGE_LEN, DATA_OVERHEAD, DEFAULT_UDP_PAYLOAD, Header, MAX_UDP_PAYLOAD, MIN_UDP_PAYLOAD,
    PacketType, seal_packet,
};

pub use receiver::{DEFAULT_MAX_ACTIVE_BYTES, RxCounters};
use receiver::{RxShared, TransferRx, spawn_rx_thread};
pub use sink::{BlockSink, Output};
use sink::{DiscardSink, FileSink, MemorySink};

/// Minimum spacing of event-triggered feedback messages.
const MIN_FEEDBACK_GAP: Duration = Duration::from_millis(2);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Client configuration.
pub struct ClientConfig {
    /// QUIC address of the server.
    pub server: SocketAddr,
    /// Name the server certificate must be valid for.
    pub server_name: String,
    /// Trust anchors for the server certificate.
    pub roots: Vec<CertificateDer<'static>>,
    /// Client certificate chain and key for mutual TLS.
    pub identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    pub auth_token: Option<String>,
    /// Acceptable data-channel AEAD algorithms in order of preference.
    pub aead: Vec<AeadAlgorithm>,
    pub max_udp_payload: u16,
    /// Period of feedback and statistics messages.
    pub feedback_interval: Duration,
    /// Send/receive buffer requested for the data socket (the OS may grant less, e.g. Linux
    /// caps it at `net.core.rmem_max`). With emulation, also the emulated receive buffer.
    pub socket_buffer: usize,
    /// How long to try establishing the data channel.
    pub bind_timeout: Duration,
    /// Testing aid: emulate a network path (delay, jitter, loss, bottleneck) on every datagram
    /// the client sends and receives, on both the control and the data channel.
    pub impairment: Option<Impairment>,
    /// Data packets of not yet registered transfers to buffer (advertised to the server,
    /// which sends no more than this before the first feedback of a transfer). About 1.4 KB
    /// each, used only while an `Accept` is delayed.
    pub early_packets: u32,
    /// A fetch fails when no data for it arrives for this long (the server gives up after
    /// its own `feedback_timeout`, 10 s by default, and reports an error; this catches a
    /// server that went silent).
    pub stall_timeout: Duration,
    /// Memory for blocks being received (collected or decoded), across all fetches of the
    /// client. Symbols of further blocks are dropped (the server tops them up later). The
    /// default is about four times what a server with the default window keeps in flight.
    pub max_active_bytes: u64,
    /// Testing aid: extra work (busy waiting) per symbol the client stores, on the thread that
    /// processes data packets, so that a sender can overload it where it is otherwise the
    /// faster side. Works with and without `impairment`.
    pub client_cost: Duration,
    /// Messages per receive call on the data socket (each holds up to 64 coalesced datagrams
    /// with GRO), at most the platform's maximum (32 on Linux); 0 for the default, as many as
    /// fit in `udp::RECV_BATCH_BYTES` (2 with GRO). Other values are a testing aid.
    pub recv_batch: usize,
}

impl ClientConfig {
    pub fn new(
        server: SocketAddr,
        server_name: impl Into<String>,
        roots: Vec<CertificateDer<'static>>,
    ) -> ClientConfig {
        ClientConfig {
            server,
            server_name: server_name.into(),
            roots,
            identity: None,
            auth_token: None,
            aead: AeadAlgorithm::ALL.to_vec(),
            max_udp_payload: DEFAULT_UDP_PAYLOAD,
            feedback_interval: Duration::from_millis(10),
            socket_buffer: DEFAULT_SOCKET_BUFFER,
            bind_timeout: Duration::from_secs(10),
            impairment: None,
            early_packets: DEFAULT_EARLY_PACKETS,
            stall_timeout: Duration::from_secs(30),
            max_active_bytes: DEFAULT_MAX_ACTIVE_BYTES,
            client_cost: Duration::ZERO,
            recv_batch: 0,
        }
    }
}

/// Per-fetch options.
#[derive(Clone, Debug, Default)]
pub struct FetchOptions {
    /// Cap on the server's sending rate in bits per second.
    pub max_rate_bps: Option<u64>,
    /// Preferred source symbols per block.
    pub block_symbols: Option<u32>,
}

/// How the received object was verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verification {
    /// SHA-256 announced by the server matched.
    Sha256,
    /// Every block matched the regenerated `random:` stream.
    RandomStream,
    /// The server provided no digest (data is still authenticated per packet by AES-GCM).
    Unverified,
}

/// Result of a completed fetch.
#[derive(Debug)]
pub struct FetchReport {
    pub object: ObjectId,
    pub size: u64,
    pub elapsed: Duration,
    pub blocks: u32,
    pub symbol_size: u16,
    pub source_symbols: u64,
    pub verification: Verification,
    pub counters: RxCounters,
    /// Packets the server sent for this transfer, if it reported them.
    pub packets_sent: Option<u64>,
    /// The object, for [`Output::Memory`].
    pub data: Option<Vec<u8>>,
}

impl FetchReport {
    /// Application-level throughput in bits per second.
    pub fn goodput_bps(&self) -> f64 {
        self.size as f64 * 8.0 / self.elapsed.as_secs_f64().max(1e-9)
    }
}

/// Builds, seals and sends Bind packets to the server's data channel.
struct Binder {
    session_id: u64,
    keys: KeyRing,
    next_pn: u64,
    size: usize,
    socket: Arc<DataSocket>,
    destination: SocketAddr,
    /// Emulated uplink, if network emulation is active.
    uplink: Option<DelayLine<Vec<u8>>>,
}

impl Binder {
    fn send(&mut self) -> Result<()> {
        let mut packet = vec![0u8; self.size];
        let header = Header {
            packet_type: PacketType::Bind,
            session_id: self.session_id,
            packet_number: self.next_pn,
        };
        self.next_pn += 1;
        seal_packet(&mut self.keys, &header, &mut packet);
        match &self.uplink {
            Some(uplink) => {
                uplink.push_bytes(packet);
            }
            None => {
                self.socket
                    .send(self.destination, &packet, packet.len())
                    .context("sending Bind")?;
            }
        }
        Ok(())
    }
}

pub struct Client {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    session_id: u64,
    aead: AeadAlgorithm,
    max_udp_payload: u16,
    feedback_interval: Duration,
    stall_timeout: Duration,
    rx: Arc<RxShared>,
    session_send: Arc<AsyncMutex<quinn::SendStream>>,
    rx_shutdown: Arc<Notify>,
    path: Option<EmulatedPath>,
    _tasks: Vec<AbortOnDrop>,
}

/// Creates the client QUIC endpoint, routed through the emulated path if there is one.
fn quic_endpoint(bind_addr: SocketAddr, path: Option<&EmulatedPath>) -> Result<quinn::Endpoint> {
    let Some(path) = path else {
        return quinn::Endpoint::client(bind_addr).context("binding QUIC endpoint");
    };
    let socket = Socket::new(
        Domain::for_address(bind_addr),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if bind_addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket
        .bind(&bind_addr.into())
        .context("binding QUIC endpoint")?;
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let inner = runtime.wrap_udp_socket(socket.into())?;
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        ImpairedSocket::new(inner, path),
        runtime,
    )?;
    Ok(endpoint)
}

impl Client {
    /// Connects, authenticates and establishes the data channel.
    pub async fn connect(config: ClientConfig) -> Result<Client> {
        let bind_addr: SocketAddr = if config.server.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let path = match config.impairment.as_ref() {
            Some(impairment) if !impairment.is_transparent() => {
                impairment.validate()?;
                tracing::info!(
                    downlink = %impairment.downlink,
                    uplink = %impairment.uplink,
                    "network emulation enabled"
                );
                Some(EmulatedPath::new(impairment))
            }
            _ => None,
        };
        let mut endpoint = quic_endpoint(bind_addr, path.as_ref())?;
        endpoint.set_default_client_config(tls::client_config(&config.roots, config.identity)?);
        let connection = endpoint
            .connect(config.server, &config.server_name)?
            .await
            .with_context(|| format!("connecting to {}", config.server))?;

        let (mut send, mut recv) = connection.open_bi().await?;
        let max_udp_payload = config
            .max_udp_payload
            .clamp(MIN_UDP_PAYLOAD, MAX_UDP_PAYLOAD);
        write_message(
            &mut send,
            &SessionClientMsg::Hello(ClientHello {
                version: PROTOCOL_VERSION,
                auth_token: config.auth_token,
                aead: config.aead.clone(),
                max_udp_payload,
                early_packets: config.early_packets,
            }),
        )
        .await?;
        let hello = match read_message::<SessionServerMsg>(&mut recv).await? {
            Some(SessionServerMsg::Hello(hello)) => hello,
            Some(SessionServerMsg::Error { message }) => {
                bail!("server rejected session: {message}")
            }
            _ => bail!("unexpected response to ClientHello"),
        };
        ensure!(
            hello.version == PROTOCOL_VERSION,
            "server speaks protocol version {}",
            hello.version
        );
        ensure!(
            config.aead.contains(&hello.aead),
            "server chose an AEAD algorithm we did not offer"
        );
        ensure!(
            (MIN_UDP_PAYLOAD..=max_udp_payload).contains(&hello.max_udp_payload),
            "server chose an invalid UDP payload size"
        );
        let secrets = Arc::new(SessionSecrets::from_connection(
            &connection,
            hello.session_id,
            hello.aead,
        )?);
        let server_data_addr = SocketAddr::new(connection.remote_address().ip(), hello.data_port);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let socket = {
            let _guard = runtime.enter();
            Arc::new(
                DataSocket::bind(bind_addr, config.socket_buffer, false)
                    .context("binding data socket")?,
            )
        };
        let (bind_tx, mut bind_acks) = unbounded_channel();
        let rx = Arc::new(RxShared::new(
            hello.session_id,
            bind_tx,
            config.early_packets,
            config.max_active_bytes,
        ));
        let rx_shutdown = Arc::new(Notify::new());
        spawn_rx_thread(
            runtime,
            socket.clone(),
            rx.clone(),
            secrets.clone(),
            usize::from(hello.max_udp_payload),
            rx_shutdown.clone(),
            path.as_ref().map(|path| path.downlink.clone()),
            // The emulated receive buffer stands in for the real one: as large as the OS
            // actually granted.
            socket.recv_buffer_size(),
            config.client_cost,
            config.recv_batch,
        )?;
        // Stops the receive thread if connecting fails below.
        let mut shutdown_guard = NotifyOnDrop(Some(rx_shutdown.clone()));

        // Data-channel binding: send Binds until a BindAck challenge arrives, echo it over the
        // control channel and wait for the server to confirm the validated address.
        let uplink = path.as_ref().map(|path| {
            let socket = socket.clone();
            DelayLine::spawn(path.uplink.clone(), move |packet: Vec<u8>| {
                if let Err(error) = socket.send(server_data_addr, &packet, packet.len()) {
                    tracing::debug!("sending Bind failed: {error}");
                }
            })
        });
        let mut binder = Binder {
            session_id: hello.session_id,
            keys: KeyRing::new(secrets, Direction::ClientToServer),
            next_pn: 0,
            size: usize::from(hello.max_udp_payload),
            socket: socket.clone(),
            destination: server_data_addr,
            uplink,
        };
        let deadline = Instant::now() + config.bind_timeout;
        let challenge = loop {
            binder.send()?;
            tokio::select! {
                challenge = bind_acks.recv() => break challenge.context("receive thread stopped")?,
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            if Instant::now() > deadline {
                bail!(
                    "data channel to {server_data_addr} could not be established: no BindAck \
                     received (UDP blocked, or the UDP payload size {} is too large for the path)",
                    hello.max_udp_payload
                );
            }
        };
        write_message(&mut send, &SessionClientMsg::BindConfirm { challenge }).await?;
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(1));
        match tokio::time::timeout(remaining, read_message::<SessionServerMsg>(&mut recv)).await {
            Ok(Ok(Some(SessionServerMsg::DataPathReady { client_addr }))) => {
                tracing::info!(
                    session = format_args!("{:016x}", hello.session_id),
                    %client_addr,
                    server_data = %server_data_addr,
                    aead = %hello.aead,
                    "data channel ready"
                );
            }
            Ok(Ok(Some(SessionServerMsg::Error { message }))) => bail!("server error: {message}"),
            Ok(Ok(_)) => bail!("unexpected message while binding the data channel"),
            Ok(Err(error)) => return Err(error),
            Err(_) => bail!("timed out waiting for data channel confirmation"),
        }

        let session_send = Arc::new(AsyncMutex::new(send));
        let tasks = vec![
            AbortOnDrop(tokio::spawn(keepalive_task(
                binder,
                bind_acks,
                session_send.clone(),
            ))),
            AbortOnDrop(tokio::spawn(stats_task(
                rx.clone(),
                connection.clone(),
                session_send.clone(),
                config.feedback_interval,
            ))),
            AbortOnDrop(tokio::spawn(session_reader_task(recv))),
        ];
        shutdown_guard.0 = None;
        Ok(Client {
            endpoint,
            connection,
            session_id: hello.session_id,
            aead: hello.aead,
            max_udp_payload: hello.max_udp_payload,
            feedback_interval: config.feedback_interval,
            stall_timeout: config.stall_timeout,
            rx,
            session_send,
            rx_shutdown,
            path,
            _tasks: tasks,
        })
    }

    /// Current round-trip time estimate of the control connection (includes emulated delay).
    pub fn rtt(&self) -> Duration {
        self.connection.rtt()
    }

    /// Data-channel datagrams rejected before acceptance so far: malformed, of another
    /// session, replayed, or failing authentication (corrupted or forged). They count as lost
    /// for the sender and never reach the decoder.
    pub fn rejected_datagrams(&self) -> u64 {
        self.rx.rejected()
    }

    /// Counters of the emulated (downlink, uplink) directions, if emulation is active.
    pub fn emulation_stats(&self) -> Option<(LinkStats, LinkStats)> {
        self.path.as_ref().map(EmulatedPath::stats)
    }

    /// The emulated path, if emulation is active (tests change it during transfers).
    pub fn emulated_path(&self) -> Option<&EmulatedPath> {
        self.path.as_ref()
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn aead(&self) -> AeadAlgorithm {
        self.aead
    }

    pub fn max_udp_payload(&self) -> u16 {
        self.max_udp_payload
    }

    /// Fetches one object. Several fetches may run concurrently on one client.
    pub async fn fetch(
        &self,
        object: &ObjectId,
        output: Output,
        options: &FetchOptions,
    ) -> Result<FetchReport> {
        let start = Instant::now();
        let (mut send, mut recv) = self.connection.open_bi().await?;
        write_message(
            &mut send,
            &TransferClientMsg::Request(TransferRequest {
                object: object.clone(),
                max_rate_bps: options.max_rate_bps,
                block_symbols: options.block_symbols,
            }),
        )
        .await?;
        let accept = match read_message::<TransferServerMsg>(&mut recv).await? {
            Some(TransferServerMsg::Accept(accept)) => accept,
            Some(TransferServerMsg::Reject { reason }) => {
                bail!("server rejected {object}: {reason}")
            }
            Some(TransferServerMsg::Error { message }) => bail!("server error: {message}"),
            _ => bail!("unexpected response to TransferRequest"),
        };
        let layout = accept.layout;
        layout
            .validate()
            .context("server sent an invalid block layout")?;
        ensure!(
            usize::from(layout.symbol_size) + DATA_OVERHEAD <= usize::from(self.max_udp_payload),
            "server chose a symbol size that does not fit the negotiated UDP payload"
        );
        let verifier = match object {
            ObjectId::Random { seed, size } => {
                ensure!(
                    layout.object_size == *size,
                    "server announced a wrong object size"
                );
                Some(RandomObject::new(*seed, *size))
            }
            _ => None,
        };
        let sink: Arc<dyn BlockSink> = match &output {
            Output::Memory => Arc::new(MemorySink::new(layout.object_size)?),
            Output::File(path) => Arc::new(
                FileSink::create(path, layout.object_size)
                    .with_context(|| format!("creating {}", path.display()))?,
            ),
            Output::Discard => Arc::new(DiscardSink),
        };
        let random = verifier.is_some();
        let transfer = Arc::new(TransferRx::new(
            accept.transfer_id,
            layout,
            sink.clone(),
            verifier,
            accept.sha256.is_some(),
            self.rx.budget(),
        ));
        self.rx.register(transfer.clone());
        let _registration = Registration {
            rx: self.rx.clone(),
            transfer_id: accept.transfer_id,
        };

        let (server_tx, mut server_messages) = unbounded_channel();
        let _reader = AbortOnDrop(tokio::spawn(async move {
            while let Ok(Some(message)) = read_message::<TransferServerMsg>(&mut recv).await {
                if server_tx.send(message).is_err() {
                    break;
                }
            }
        }));

        let outcome = self
            .feedback_loop(&transfer, &mut send, &mut server_messages)
            .await;
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                let _ = write_message(&mut send, &TransferClientMsg::Cancel).await;
                return Err(error);
            }
        };
        if let Err(message) = outcome {
            let _ = write_message(&mut send, &TransferClientMsg::Cancel).await;
            let _ = send.finish();
            bail!("transfer of {object} failed: {message}");
        }
        sink.finish().context("finishing output")?;
        let elapsed = start.elapsed();
        log_block_records(accept.transfer_id, &transfer.block_records());

        let verification = match accept.sha256 {
            Some(expected) => {
                let actual = transfer.digest();
                if actual != Some(expected) {
                    let _ =
                        write_message(&mut send, &TransferClientMsg::Complete { verified: false })
                            .await;
                    bail!(
                        "SHA-256 mismatch for {object}: expected {}, got {}",
                        hex::encode(expected),
                        actual.map(hex::encode).unwrap_or_else(|| "none".into())
                    );
                }
                Verification::Sha256
            }
            None if random => Verification::RandomStream,
            None => Verification::Unverified,
        };
        write_message(&mut send, &TransferClientMsg::Complete { verified: true }).await?;
        let packets_sent = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(message) = server_messages.recv().await {
                if let TransferServerMsg::Done { packets_sent } = message {
                    return Some(packets_sent);
                }
            }
            None
        })
        .await
        .ok()
        .flatten();
        let _ = send.finish();

        Ok(FetchReport {
            object: object.clone(),
            size: layout.object_size,
            elapsed,
            blocks: layout.num_blocks,
            symbol_size: layout.symbol_size,
            source_symbols: layout.total_symbols(),
            verification,
            counters: transfer.counters(),
            packets_sent,
            data: sink.take_data(),
        })
    }

    /// Sends feedback periodically and on progress until the transfer finishes.
    async fn feedback_loop(
        &self,
        transfer: &Arc<TransferRx>,
        send: &mut quinn::SendStream,
        server_messages: &mut UnboundedReceiver<TransferServerMsg>,
    ) -> Result<Result<(), String>> {
        let mut interval = tokio::time::interval(self.feedback_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_feedback = Instant::now() - self.feedback_interval;
        let mut sequence = 0u64;
        let mut stream_fallbacks = 0u64;
        let mut largest = 0usize;
        let mut symbols_seen = transfer.symbols_received();
        let mut last_data = Instant::now();
        loop {
            let symbols = transfer.symbols_received();
            if symbols != symbols_seen {
                symbols_seen = symbols;
                last_data = Instant::now();
            } else if last_data.elapsed() > self.stall_timeout && transfer.outcome().is_none() {
                return Err(anyhow!(
                    "no data from the server for {:?}",
                    self.stall_timeout
                ));
            }
            if let Some(outcome) = transfer.outcome() {
                tracing::debug!(
                    transfer_id = transfer.transfer_id,
                    snapshots = sequence,
                    stream_fallbacks,
                    largest_bytes = largest,
                    max_datagram = self.connection.max_datagram_size(),
                    "transfer feedback statistics"
                );
                return Ok(outcome);
            }
            tokio::select! {
                _ = interval.tick() => {}
                _ = transfer.progress.notified() => {
                    let since = last_feedback.elapsed();
                    if since < MIN_FEEDBACK_GAP {
                        tokio::time::sleep(MIN_FEEDBACK_GAP - since).await;
                    }
                }
                // A final snapshot tells the sender at once that every block is decoded
                // (`Complete` follows on the ordered stream, which can lag under loss).
                _ = transfer.finished.notified() => {}
                message = server_messages.recv() => match message {
                    Some(TransferServerMsg::Error { message }) => {
                        transfer.fail(format!("server error: {message}"));
                        continue;
                    }
                    Some(TransferServerMsg::Done { .. }) => {
                        return Err(anyhow!("server ended the transfer before it completed"));
                    }
                    Some(_) => {}
                    None => return Err(anyhow!("transfer control stream closed by the server")),
                },
            }
            let highest_pn = self.rx.highest_pn();
            let mut feedback = transfer.feedback(highest_pn);
            sequence += 1;
            feedback.sequence = sequence;
            feedback.reorder_distance = self.rx.reorder_recent();
            let message = ControlDatagram::Feedback {
                transfer_id: transfer.transfer_id,
                feedback,
            };
            if tracing::enabled!(tracing::Level::DEBUG) {
                largest = largest.max(message.encode().map_or(0, |encoded| encoded.len()));
            }
            if !try_send_datagram(&self.connection, &message) {
                stream_fallbacks += 1;
                let ControlDatagram::Feedback { feedback, .. } = message else {
                    unreachable!("message is feedback");
                };
                write_message(send, &TransferClientMsg::Feedback(feedback)).await?;
            }
            last_feedback = Instant::now();
        }
    }

    /// Closes the session gracefully.
    pub async fn close(self) {
        {
            let mut send = self.session_send.lock().await;
            let _ = send.finish();
        }
        self.connection.close(0u32.into(), b"client done");
        let _ = tokio::time::timeout(Duration::from_secs(1), self.endpoint.wait_idle()).await;
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.rx_shutdown.notify_one();
    }
}

struct NotifyOnDrop(Option<Arc<Notify>>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        if let Some(notify) = &self.0 {
            notify.notify_one();
        }
    }
}

struct Registration {
    rx: Arc<RxShared>,
    transfer_id: u32,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.rx.unregister(self.transfer_id);
    }
}

/// Logs where received symbols beyond K went: symbols present when a block decoded beyond K
/// (decode failures, symbols arriving during the decoding attempt) and symbols that arrived
/// after the block was decoded (the sender had already sent more than needed).
fn log_block_records(transfer_id: u32, records: &[receiver::BlockRecord]) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    let mut beyond_at_decode = 0u64;
    let mut after_decode = 0u64;
    let mut blocks_with_late = 0u32;
    for record in records {
        beyond_at_decode += u64::from(
            record
                .received_at_decode
                .saturating_sub(record.source_symbols),
        );
        let late = record.received.saturating_sub(record.received_at_decode);
        after_decode += u64::from(late);
        blocks_with_late += u32::from(late > 0);
        tracing::trace!(
            transfer_id,
            block = record.block,
            source_symbols = record.source_symbols,
            received = record.received,
            received_at_decode = record.received_at_decode,
            "block receive record"
        );
    }
    tracing::debug!(
        transfer_id,
        blocks = records.len(),
        beyond_at_decode,
        after_decode,
        blocks_with_late,
        "transfer receiver statistics"
    );
}

/// Keeps NAT bindings alive and answers re-validation challenges after address changes.
async fn keepalive_task(
    mut binder: Binder,
    mut bind_acks: UnboundedReceiver<[u8; CHALLENGE_LEN]>,
    session_send: Arc<AsyncMutex<quinn::SendStream>>,
) {
    let mut interval = tokio::time::interval(KEEPALIVE_INTERVAL);
    interval.tick().await;
    loop {
        tokio::select! {
            _ = interval.tick() => {
                if let Err(error) = binder.send() {
                    tracing::debug!("keepalive failed: {error:#}");
                }
            }
            challenge = bind_acks.recv() => {
                let Some(challenge) = challenge else { return };
                let mut send = session_send.lock().await;
                if write_message(&mut send, &SessionClientMsg::BindConfirm { challenge }).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Periodically reports receive statistics for loss estimation and rate control.
async fn stats_task(
    rx: Arc<RxShared>,
    connection: quinn::Connection,
    session_send: Arc<AsyncMutex<quinn::SendStream>>,
    period: Duration,
) {
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let stats = rx.take_stats();
        if try_send_datagram(&connection, &ControlDatagram::Stats(stats)) {
            continue;
        }
        let mut send = session_send.lock().await;
        if write_message(&mut send, &SessionClientMsg::Stats(stats))
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn session_reader_task(mut recv: quinn::RecvStream) {
    loop {
        match read_message::<SessionServerMsg>(&mut recv).await {
            Ok(Some(SessionServerMsg::DataPathReady { client_addr })) => {
                tracing::info!(%client_addr, "data channel re-validated");
            }
            Ok(Some(SessionServerMsg::Error { message })) => {
                tracing::warn!("server error: {message}")
            }
            Ok(Some(SessionServerMsg::Hello(_))) => tracing::warn!("unexpected ServerHello"),
            Ok(None) | Err(_) => return,
        }
    }
}
