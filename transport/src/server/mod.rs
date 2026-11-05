//! Transport server: accepts QUIC control connections and serves objects over the encrypted
//! UDP data channel.

mod dispersion;
mod sender;
mod session;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::Notify;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use crate::crypto::{AeadAlgorithm, SessionSecrets};
use crate::layout::{BlockLayout, DEFAULT_BLOCK_SYMBOLS, MAX_BLOCK_SYMBOLS};
use crate::object::ObjectStore;
use crate::rate::RateConfig;
use crate::tls;
use crate::udp::{DEFAULT_SOCKET_BUFFER, DataSocket, RecvBuffers, is_transient_recv_error};
use crate::util::{AbortOnDrop, constant_time_eq};
use crate::wire::control::{
    ClientHello, ControlDatagram, PROTOCOL_VERSION, ServerHello, SessionClientMsg,
    SessionServerMsg, TransferAccept, TransferClientMsg, TransferServerMsg, read_message,
    write_message,
};
use crate::wire::packet::{
    DEFAULT_UDP_PAYLOAD, Header, MAX_UDP_PAYLOAD, MIN_UDP_PAYLOAD, PacketType,
    symbol_size_for_payload,
};

pub use sender::SenderConfig;
use sender::{NewTransfer, SenderCommand, SenderHandle, TransferEvent};
use session::{ServerSession, SessionRegistry};

/// Server configuration.
pub struct ServerConfig {
    /// QUIC (control channel) listen address.
    pub listen: SocketAddr,
    /// UDP data channel listen address. Clients send to the QUIC server's IP at this port.
    pub data_listen: SocketAddr,
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub private_key: PrivateKeyDer<'static>,
    /// If set, clients must present a certificate issued by one of these CAs (mutual TLS).
    pub client_ca: Option<Vec<CertificateDer<'static>>>,
    /// If non-empty, clients must present one of these tokens in their hello.
    pub auth_tokens: Vec<String>,
    /// Data-channel AEAD algorithms the server accepts.
    pub aead: Vec<AeadAlgorithm>,
    /// Largest UDP payload the server sends.
    pub max_udp_payload: u16,
    /// Largest block size (in symbols) granted to clients.
    pub max_block_symbols: u32,
    pub sender: SenderConfig,
    /// Use segmentation offload (GSO/USO) for data packets where available.
    pub enable_gso: bool,
    pub socket_buffer: usize,
}

impl ServerConfig {
    pub fn new(
        listen: SocketAddr,
        data_listen: SocketAddr,
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> ServerConfig {
        ServerConfig {
            listen,
            data_listen,
            cert_chain,
            private_key,
            client_ca: None,
            auth_tokens: Vec::new(),
            aead: AeadAlgorithm::ALL.to_vec(),
            max_udp_payload: DEFAULT_UDP_PAYLOAD,
            max_block_symbols: DEFAULT_BLOCK_SYMBOLS,
            sender: SenderConfig::default(),
            enable_gso: true,
            socket_buffer: DEFAULT_SOCKET_BUFFER,
        }
    }

    pub fn set_rate(&mut self, rate: RateConfig) {
        self.sender.rate = rate;
    }
}

struct Shared {
    auth_tokens: Vec<String>,
    aead: Vec<AeadAlgorithm>,
    max_udp_payload: u16,
    max_block_symbols: u32,
    sender: SenderConfig,
    store: Arc<ObjectStore>,
    registry: Arc<SessionRegistry>,
    data_socket: Arc<DataSocket>,
}

pub struct Server {
    endpoint: quinn::Endpoint,
    shared: Arc<Shared>,
    rx_shutdown: Arc<Notify>,
}

/// Cloneable handle that stops a running [`Server`].
#[derive(Clone)]
pub struct ShutdownHandle {
    endpoint: quinn::Endpoint,
    rx_shutdown: Arc<Notify>,
}

impl ShutdownHandle {
    pub fn shutdown(&self) {
        self.endpoint.close(0u32.into(), b"server shutdown");
        self.rx_shutdown.notify_one();
    }
}

impl Server {
    /// Binds the QUIC endpoint and the data-channel socket. Must run inside a tokio runtime.
    pub async fn bind(config: ServerConfig, store: Arc<ObjectStore>) -> Result<Server> {
        if config.aead.is_empty() {
            bail!("no data-channel AEAD algorithm enabled");
        }
        let max_udp_payload = config
            .max_udp_payload
            .clamp(MIN_UDP_PAYLOAD, MAX_UDP_PAYLOAD);
        let quic_config = tls::server_config(
            config.cert_chain,
            config.private_key,
            config.client_ca.as_deref(),
        )?;
        let endpoint = quinn::Endpoint::server(quic_config, config.listen)
            .with_context(|| format!("binding QUIC endpoint on {}", config.listen))?;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let data_socket = {
            let _guard = runtime.enter();
            Arc::new(
                DataSocket::bind(config.data_listen, config.socket_buffer, config.enable_gso)
                    .with_context(|| format!("binding data socket on {}", config.data_listen))?,
            )
        };
        let registry = Arc::new(SessionRegistry::default());
        let rx_shutdown = Arc::new(Notify::new());
        spawn_data_receiver(
            runtime,
            data_socket.clone(),
            registry.clone(),
            usize::from(max_udp_payload),
            rx_shutdown.clone(),
        )?;
        tracing::info!(
            quic = %endpoint.local_addr()?,
            data = %data_socket.local_addr(),
            gso_segments = data_socket.max_segments(),
            "server listening"
        );
        Ok(Server {
            endpoint,
            shared: Arc::new(Shared {
                auth_tokens: config.auth_tokens,
                aead: config.aead,
                max_udp_payload,
                max_block_symbols: config.max_block_symbols.clamp(1, MAX_BLOCK_SYMBOLS),
                sender: config.sender,
                store,
                registry,
                data_socket,
            }),
            rx_shutdown,
        })
    }

    /// Address of the QUIC endpoint.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Address of the data-channel socket.
    pub fn data_addr(&self) -> SocketAddr {
        self.shared.data_socket.local_addr()
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            endpoint: self.endpoint.clone(),
            rx_shutdown: self.rx_shutdown.clone(),
        }
    }

    /// Accepts connections until the endpoint is closed.
    pub async fn run(self) -> Result<()> {
        while let Some(incoming) = self.endpoint.accept().await {
            let shared = self.shared.clone();
            tokio::spawn(async move {
                let remote = incoming.remote_address();
                if let Err(error) = handle_connection(shared, incoming).await {
                    tracing::info!(%remote, "connection ended: {error:#}");
                }
            });
        }
        self.rx_shutdown.notify_one();
        Ok(())
    }
}

fn spawn_data_receiver(
    runtime: tokio::runtime::Runtime,
    socket: Arc<DataSocket>,
    registry: Arc<SessionRegistry>,
    max_datagram: usize,
    shutdown: Arc<Notify>,
) -> Result<()> {
    std::thread::Builder::new()
        .name("rqt-server-rx".into())
        .spawn(move || {
            runtime.block_on(async move {
                let mut buffers = RecvBuffers::new(&socket, max_datagram);
                loop {
                    let result = tokio::select! {
                        result = buffers.recv_with(&socket, |from, datagram| {
                            handle_datagram(&socket, &registry, from, datagram)
                        }) => result,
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
        })?;
    Ok(())
}

fn handle_datagram(
    socket: &DataSocket,
    registry: &SessionRegistry,
    from: SocketAddr,
    datagram: &mut [u8],
) {
    let Some(header) = Header::decode(datagram) else {
        return;
    };
    if header.packet_type != PacketType::Bind {
        return;
    }
    let Some(session) = registry.get(header.session_id) else {
        return;
    };
    if let Some(reply) = session.handle_bind(from, &header, datagram)
        && let Err(error) = socket.send(from, &reply, reply.len())
    {
        tracing::debug!(%from, "sending BindAck failed: {error}");
    }
}

impl Shared {
    fn check_hello(&self, hello: &ClientHello) -> Result<AeadAlgorithm, String> {
        if hello.version != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported protocol version {} (server speaks {PROTOCOL_VERSION})",
                hello.version
            ));
        }
        if !self.auth_tokens.is_empty() {
            let presented = hello.auth_token.as_deref().unwrap_or("");
            if !self
                .auth_tokens
                .iter()
                .any(|token| constant_time_eq(token.as_bytes(), presented.as_bytes()))
            {
                return Err("authentication failed".into());
            }
        }
        hello
            .aead
            .iter()
            .copied()
            .find(|aead| self.aead.contains(aead))
            .ok_or_else(|| "no common data-channel AEAD algorithm".to_string())
    }
}

fn peer_fingerprint(connection: &quinn::Connection) -> Option<String> {
    let identity = connection.peer_identity()?;
    let certs = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    certs.first().map(tls::fingerprint)
}

/// Removes a session from the registry when the connection handler ends.
struct RegistryGuard {
    registry: Arc<SessionRegistry>,
    session_id: u64,
}

impl Drop for RegistryGuard {
    fn drop(&mut self) {
        self.registry.remove(self.session_id);
    }
}

async fn handle_connection(shared: Arc<Shared>, incoming: quinn::Incoming) -> Result<()> {
    let remote = incoming.remote_address();
    let connection = incoming.await.context("QUIC handshake failed")?;
    let fingerprint = peer_fingerprint(&connection);
    let (mut send, mut recv) = connection
        .accept_bi()
        .await
        .context("waiting for session stream")?;
    let hello = match read_message::<SessionClientMsg>(&mut recv).await? {
        Some(SessionClientMsg::Hello(hello)) => hello,
        _ => bail!("expected ClientHello"),
    };
    let aead = match shared.check_hello(&hello) {
        Ok(aead) => aead,
        Err(message) => {
            tracing::warn!(%remote, "rejecting session: {message}");
            write_message(
                &mut send,
                &SessionServerMsg::Error {
                    message: message.clone(),
                },
            )
            .await?;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_secs(1), send.stopped()).await;
            connection.close(1u32.into(), message.as_bytes());
            bail!("session rejected: {message}");
        }
    };
    let max_udp_payload = hello
        .max_udp_payload
        .clamp(MIN_UDP_PAYLOAD, shared.max_udp_payload);

    let session_id = shared.registry.allocate_id();
    let secrets = Arc::new(SessionSecrets::from_connection(
        &connection,
        session_id,
        aead,
    )?);
    let next_pn = Arc::new(AtomicU64::new(0));
    let session = Arc::new(ServerSession::new(
        session_id,
        secrets.clone(),
        next_pn.clone(),
        max_udp_payload,
    ));
    shared.registry.insert(session.clone());
    let _registry_guard = RegistryGuard {
        registry: shared.registry.clone(),
        session_id,
    };
    let mut sender_config = shared.sender.clone();
    // Never send more unconfirmed packets of a transfer than the client can buffer.
    sender_config.pre_feedback_packets = sender_config
        .pre_feedback_packets
        .min(u64::from(hello.early_packets))
        .max(1);
    let sender = Arc::new(SenderHandle::spawn(
        session_id,
        shared.data_socket.clone(),
        secrets,
        next_pn,
        sender_config,
    )?);

    write_message(
        &mut send,
        &SessionServerMsg::Hello(ServerHello {
            version: PROTOCOL_VERSION,
            session_id,
            data_port: shared.data_socket.local_addr().port(),
            aead,
            max_udp_payload,
        }),
    )
    .await?;
    tracing::info!(
        %remote,
        session = format_args!("{session_id:016x}"),
        client_cert = fingerprint.as_deref().unwrap_or("none"),
        %aead,
        max_udp_payload,
        "session established"
    );

    let _transfers = AbortOnDrop(tokio::spawn(accept_transfers(
        connection.clone(),
        shared.clone(),
        session.clone(),
        sender.clone(),
    )));
    let _datagrams = AbortOnDrop(tokio::spawn(read_control_datagrams(
        connection.clone(),
        sender.clone(),
    )));

    let result = loop {
        match read_message::<SessionClientMsg>(&mut recv).await {
            Ok(Some(SessionClientMsg::BindConfirm { challenge })) => {
                match session.confirm(&challenge) {
                    Some(client_addr) => {
                        tracing::info!(
                            session = format_args!("{session_id:016x}"),
                            %client_addr,
                            "data path validated"
                        );
                        sender.send(SenderCommand::SetPeer(client_addr));
                        let ready = SessionServerMsg::DataPathReady { client_addr };
                        if let Err(error) = write_message(&mut send, &ready).await {
                            break Err(error);
                        }
                    }
                    None => tracing::debug!("ignoring unknown or expired bind challenge"),
                }
            }
            Ok(Some(SessionClientMsg::Stats(stats))) => sender.send(SenderCommand::Stats {
                stats,
                rtt: connection.rtt(),
            }),
            Ok(Some(SessionClientMsg::Hello(_))) => break Err(anyhow!("duplicate ClientHello")),
            Ok(None) => break Ok(()),
            Err(_)
                if matches!(
                    connection.close_reason(),
                    Some(quinn::ConnectionError::ApplicationClosed(_))
                ) =>
            {
                break Ok(());
            }
            Err(error) => break Err(error),
        }
    };
    connection.close(0u32.into(), b"session closed");
    tracing::info!(
        session = format_args!("{session_id:016x}"),
        "session closed"
    );
    result
}

/// Forwards `Stats` and `Feedback` snapshots received as QUIC datagrams to the sender. Feedback
/// for transfers the session does not own is ignored by the sender.
async fn read_control_datagrams(connection: quinn::Connection, sender: Arc<SenderHandle>) {
    while let Ok(datagram) = connection.read_datagram().await {
        match ControlDatagram::decode(&datagram) {
            Ok(ControlDatagram::Stats(stats)) => sender.send(SenderCommand::Stats {
                stats,
                rtt: connection.rtt(),
            }),
            Ok(ControlDatagram::Feedback {
                transfer_id,
                feedback,
            }) => sender.send(SenderCommand::Feedback {
                transfer_id,
                feedback,
            }),
            Err(error) => tracing::debug!("ignoring malformed control datagram: {error:#}"),
        }
    }
}

async fn accept_transfers(
    connection: quinn::Connection,
    shared: Arc<Shared>,
    session: Arc<ServerSession>,
    sender: Arc<SenderHandle>,
) {
    while let Ok((send, recv)) = connection.accept_bi().await {
        let shared = shared.clone();
        let session = session.clone();
        let sender = sender.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_transfer(send, recv, shared, session, sender).await {
                tracing::info!("transfer ended: {error:#}");
            }
        });
    }
}

/// Stops sending for a transfer when its control task ends, whatever the reason.
struct TransferGuard {
    sender: Arc<SenderHandle>,
    transfer_id: u32,
}

impl Drop for TransferGuard {
    fn drop(&mut self) {
        self.sender.send(SenderCommand::RemoveTransfer {
            transfer_id: self.transfer_id,
        });
    }
}

async fn wait_for_packets_sent(events: &mut UnboundedReceiver<TransferEvent>) -> u64 {
    match tokio::time::timeout(Duration::from_secs(5), events.recv()).await {
        Ok(Some(
            TransferEvent::Completed { packets_sent } | TransferEvent::Removed { packets_sent },
        )) => packets_sent,
        _ => 0,
    }
}

async fn handle_transfer(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    shared: Arc<Shared>,
    session: Arc<ServerSession>,
    sender: Arc<SenderHandle>,
) -> Result<()> {
    let request = match read_message::<TransferClientMsg>(&mut recv).await? {
        Some(TransferClientMsg::Request(request)) => request,
        _ => bail!("expected TransferRequest"),
    };
    let store = shared.store.clone();
    let object = request.object.clone();
    let resolved = tokio::task::spawn_blocking(move || store.resolve(&object)).await?;
    let resolved = match resolved {
        Ok(resolved) => resolved,
        Err(reason) => {
            tracing::info!(object = %request.object, "rejecting request: {reason}");
            write_message(&mut send, &TransferServerMsg::Reject { reason }).await?;
            let _ = send.finish();
            return Ok(());
        }
    };
    let symbol_size = symbol_size_for_payload(session.max_udp_payload);
    let block_symbols = request
        .block_symbols
        .unwrap_or(shared.max_block_symbols)
        .clamp(1, shared.max_block_symbols);
    let layout = BlockLayout::compute(resolved.source.size(), symbol_size, block_symbols)?;
    let transfer_id = session.allocate_transfer_id();
    write_message(
        &mut send,
        &TransferServerMsg::Accept(TransferAccept {
            transfer_id,
            layout,
            sha256: resolved.sha256,
        }),
    )
    .await?;
    tracing::info!(
        session = format_args!("{:016x}", session.session_id),
        transfer_id,
        object = %request.object,
        size = layout.object_size,
        blocks = layout.num_blocks,
        block_symbols = layout.large_block_symbols,
        symbol_size,
        "transfer started"
    );

    let (events_tx, mut events) = unbounded_channel();
    sender.send(SenderCommand::AddTransfer(NewTransfer {
        transfer_id,
        layout,
        source: resolved.source,
        max_rate_bps: request.max_rate_bps,
        events: events_tx,
    }));
    let _guard = TransferGuard {
        sender: sender.clone(),
        transfer_id,
    };

    let (client_tx, mut client_messages) = unbounded_channel();
    let _reader = AbortOnDrop(tokio::spawn(async move {
        while let Ok(Some(message)) = read_message::<TransferClientMsg>(&mut recv).await {
            if client_tx.send(message).is_err() {
                break;
            }
        }
    }));

    let mut packets_sent = None;
    // The sender drops its end of `events` once it is done with the transfer.
    let mut events_open = true;
    loop {
        tokio::select! {
            message = client_messages.recv() => match message {
                Some(TransferClientMsg::Feedback(feedback)) => {
                    sender.send(SenderCommand::Feedback { transfer_id, feedback });
                }
                Some(TransferClientMsg::Complete { verified }) => {
                    let sent = match packets_sent {
                        Some(sent) => sent,
                        None => {
                            sender.send(SenderCommand::RemoveTransfer { transfer_id });
                            wait_for_packets_sent(&mut events).await
                        }
                    };
                    write_message(&mut send, &TransferServerMsg::Done { packets_sent: sent }).await?;
                    let _ = send.finish();
                    let source_symbols = layout.total_symbols().max(1);
                    tracing::info!(
                        transfer_id,
                        packets_sent = sent,
                        overhead = format_args!("{:.2}%", (sent as f64 / source_symbols as f64 - 1.0) * 100.0),
                        verified,
                        "transfer complete"
                    );
                    break Ok(());
                }
                Some(TransferClientMsg::Cancel) | None => {
                    tracing::info!(transfer_id, "transfer cancelled by client");
                    break Ok(());
                }
                Some(TransferClientMsg::Request(_)) => break Err(anyhow!("duplicate TransferRequest")),
            },
            event = events.recv(), if events_open => match event {
                Some(TransferEvent::Completed { packets_sent: sent })
                | Some(TransferEvent::Removed { packets_sent: sent }) => packets_sent = Some(sent),
                Some(TransferEvent::Failed { message }) => {
                    write_message(&mut send, &TransferServerMsg::Error { message: message.clone() }).await?;
                    let _ = send.finish();
                    break Err(anyhow!(message));
                }
                None => events_open = false,
            },
        }
    }
}
