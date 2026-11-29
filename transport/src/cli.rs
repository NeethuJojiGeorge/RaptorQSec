//! Command-line interface: certificate generation, server, client and loopback benchmark.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use transport::crypto::DEFAULT_ROUNDS;
use transport::layout::DEFAULT_BLOCK_SYMBOLS;
use transport::netem::DEFAULT_QUEUE_LIMIT;
use transport::server::SenderConfig;
use transport::tls::{self, generate_pki};
use transport::util::{
    format_bytes, format_duration, format_rate, parse_duration, parse_rate, parse_size,
};
use transport::wire::control::DEFAULT_EARLY_PACKETS;
use transport::wire::packet::DEFAULT_UDP_PAYLOAD;
use transport::{
    AeadAlgorithm, BurstLength, Client, ClientConfig, FetchOptions, FetchReport, Impairment,
    JitterDistribution, LinkProfile, ObjectId, ObjectStore, Output, RateConfig, Server,
    ServerConfig, Verification,
};

#[derive(Parser)]
#[command(
    name = "transport",
    version,
    about = "Secure RaptorQ object transport: QUIC/TLS 1.3 control channel, AES-GCM UDP data channel"
)]
struct Cli {
    /// Log filter, e.g. `info` or `transport=debug` (default: $RUST_LOG or `info`).
    #[arg(long, global = true)]
    log: Option<String>,
    /// Threads for RaptorQ encoding and decoding (default: half the CPUs). More can starve the
    /// threads that send and receive packets, which then lose them.
    #[arg(long, global = true, value_parser = clap::value_parser!(u16).range(1..=1024))]
    coding_threads: Option<u16>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a private CA plus server and client certificates (PEM).
    GenCerts(GenCertsArgs),
    /// Serve files, in-memory or random objects.
    Server(ServerArgs),
    /// Fetch one object from a server.
    Get(GetArgs),
    /// Run a server and a client in-process over loopback and report throughput.
    Bench(BenchArgs),
}

#[derive(Args)]
struct GenCertsArgs {
    /// Output directory for ca.pem, ca.key, server.pem, server.key, client.pem, client.key.
    #[arg(long, default_value = "certs")]
    out_dir: PathBuf,
    /// DNS name or IP address of the server (repeatable).
    #[arg(long = "name", default_values = ["localhost", "127.0.0.1", "::1"])]
    names: Vec<String>,
    /// Common name of the client certificate.
    #[arg(long, default_value = "client")]
    client_name: String,
}

#[derive(Args)]
struct SenderTuning {
    /// Maximum sending rate in bits/s (e.g. 500M, 2G).
    #[arg(long, default_value = "10G", value_parser = parse_rate)]
    max_rate: u64,
    /// Initial rate of the adaptive rate controller.
    #[arg(long, default_value = "50M", value_parser = parse_rate)]
    initial_rate: u64,
    /// Pace at exactly --max-rate instead of adapting to the path.
    #[arg(long)]
    fixed_rate: bool,
    /// Largest UDP payload in bytes (data packets carry symbols of payload - 45 bytes).
    #[arg(long, default_value_t = DEFAULT_UDP_PAYLOAD)]
    max_udp_payload: u16,
    /// Send/receive buffer of the data socket (64K to 1G, e.g. 32M); `bench` uses it on both
    /// ends. Linux grants at most net.core.rmem_max / wmem_max.
    #[arg(long, default_value = "8M", value_parser = parse_socket_buffer)]
    socket_buffer: usize,
    /// Maximum source symbols per block (at most 56403).
    #[arg(long, default_value_t = DEFAULT_BLOCK_SYMBOLS)]
    block_symbols: u32,
    /// Blocks per transfer in flight (sent, not yet reported decoded); should cover the
    /// bandwidth-delay product, so scale it with --block-symbols. Cheap: waiting blocks need
    /// no encoder.
    #[arg(long, default_value_t = SenderConfig::default().window_blocks)]
    window: usize,
    /// Block encoders held in memory per session (each ≈ 2 × block symbols × symbol size).
    #[arg(long, default_value_t = SenderConfig::default().max_encoded_blocks)]
    max_encoders: usize,
    /// Interleave each packet among this many oldest blocks with budget left (0 = all).
    #[arg(long, default_value_t = SenderConfig::default().interleave_blocks)]
    interleave: usize,
    /// Symbols beyond K in a block's first budget (decoding fails with probability
    /// about 256^-(extra+1); failures cost a one-symbol top-up).
    #[arg(long, default_value_t = SenderConfig::default().initial_extra_symbols)]
    extra_symbols: u32,
    /// Safety margin of symbol budgets in standard deviations of the expected losses; lower
    /// means less overhead but more top-up round trips.
    #[arg(long, default_value_t = SenderConfig::default().budget_sigma)]
    budget_sigma: f64,
    /// Safety margin once all blocks of a transfer are scheduled (the tail, where each extra
    /// top-up round trip delays completion).
    #[arg(long, default_value_t = SenderConfig::default().tail_budget_sigma)]
    tail_budget_sigma: f64,
    /// Fraction of the estimated loss rate added to first budgets in the bulk of a transfer
    /// (losses there are repaired by top-ups, which the window hides).
    #[arg(long, default_value_t = SenderConfig::default().bulk_loss_factor)]
    bulk_loss_factor: f64,
    /// Target probability that a transfer's last blocks need a top-up round trip (sets the
    /// tail margin, at least --tail-budget-sigma).
    #[arg(long, default_value_t = SenderConfig::default().tail_miss_probability)]
    tail_miss_probability: f64,
    /// Size tail margins for independent (binomial) loss only, instead of scaling them by
    /// the measured spread of per-block losses (larger under bursty loss).
    #[arg(long)]
    binomial_tail: bool,
    /// Largest tail margin added for bursty loss, as a fraction of a block's source symbols
    /// (the margin for independent loss is never cut).
    #[arg(long, default_value_t = SenderConfig::default().tail_max_margin)]
    tail_max_margin: f64,
    /// Give up a transfer when the client sends no feedback for this long, or its feedback
    /// shows no data arriving for this long (sending pauses after max(1s, 4 RTT) without
    /// feedback).
    #[arg(long, default_value = "10s", value_parser = parse_duration)]
    feedback_timeout: Duration,
    /// Feistel rounds of the ESI permutation (even, at least 4).
    #[arg(long, default_value_t = DEFAULT_ROUNDS)]
    prp_rounds: u8,
    /// Data-channel AEAD algorithms the server accepts.
    #[arg(long = "aead", default_values = ["aes-256-gcm", "aes-128-gcm"])]
    aead: Vec<AeadAlgorithm>,
    /// Disable UDP segmentation offload (GSO/USO).
    #[arg(long)]
    no_gso: bool,
}

impl SenderTuning {
    fn validate(&self) -> Result<()> {
        if self.prp_rounds < 4 || !self.prp_rounds.is_multiple_of(2) {
            bail!("--prp-rounds must be even and at least 4");
        }
        if self.interleave > 0 && self.max_encoders < 2 * self.interleave {
            bail!(
                "--max-encoders must be at least twice --interleave (blocks being sent plus prefetched)"
            );
        }
        Ok(())
    }

    fn apply(&self, config: &mut ServerConfig) {
        config.set_rate(if self.fixed_rate {
            RateConfig::fixed(self.max_rate)
        } else {
            RateConfig {
                initial_bps: self.initial_rate.min(self.max_rate),
                max_bps: self.max_rate,
                ..RateConfig::default()
            }
        });
        config.max_udp_payload = self.max_udp_payload;
        config.socket_buffer = self.socket_buffer;
        config.max_block_symbols = self.block_symbols;
        config.sender.window_blocks = self.window;
        config.sender.max_encoded_blocks = self.max_encoders;
        config.sender.interleave_blocks = self.interleave;
        config.sender.initial_extra_symbols = self.extra_symbols;
        config.sender.budget_sigma = self.budget_sigma;
        config.sender.tail_budget_sigma = self.tail_budget_sigma;
        config.sender.bulk_loss_factor = self.bulk_loss_factor;
        config.sender.tail_miss_probability = self.tail_miss_probability;
        config.sender.tail_dispersion = !self.binomial_tail;
        config.sender.tail_max_margin = self.tail_max_margin;
        config.sender.feedback_timeout = self.feedback_timeout;
        config.sender.prp_rounds = self.prp_rounds;
        config.aead = self.aead.clone();
        config.enable_gso = !self.no_gso;
    }
}

#[derive(Args)]
struct ServerArgs {
    /// QUIC (control channel) listen address.
    #[arg(long, default_value = "0.0.0.0:4433")]
    listen: SocketAddr,
    /// UDP data-channel port, bound on the IP address of --listen.
    #[arg(long, default_value_t = 4434)]
    data_port: u16,
    /// Server certificate chain (PEM).
    #[arg(long)]
    cert: PathBuf,
    /// Server private key (PEM).
    #[arg(long)]
    key: PathBuf,
    /// Require client certificates issued by this CA (mutual TLS).
    #[arg(long)]
    client_ca: Option<PathBuf>,
    /// Require clients to present this token (repeatable).
    #[arg(long = "token")]
    tokens: Vec<String>,
    /// Directory whose files are served as `name:<relative path>` and `sha256:<digest>`.
    #[arg(long)]
    root: Option<PathBuf>,
    /// Do not hash all files at startup (sha256: lookups then only find files fetched by name).
    #[arg(long)]
    no_index: bool,
    /// Do not send SHA-256 digests of files (skips hashing; clients cannot verify end to end).
    #[arg(long)]
    no_file_hash: bool,
    /// Disable `random:<seed>:<size>` benchmark objects.
    #[arg(long)]
    no_random: bool,
    /// Largest `random:` object served.
    #[arg(long, default_value = "1T", value_parser = parse_size)]
    max_random_size: u64,
    #[command(flatten)]
    tuning: SenderTuning,
    #[cfg(feature = "insecure-bench")]
    #[command(flatten)]
    insecure: InsecureArgs,
}

#[derive(Args)]
struct ClientArgs {
    /// Trust anchor(s) for the server certificate (PEM).
    #[arg(long)]
    ca: PathBuf,
    /// Client certificate chain for mutual TLS (PEM).
    #[arg(long, requires = "key")]
    cert: Option<PathBuf>,
    /// Client private key (PEM).
    #[arg(long, requires = "cert")]
    key: Option<PathBuf>,
    /// Token to present to the server.
    #[arg(long)]
    token: Option<String>,
}

#[derive(Args)]
struct GetArgs {
    /// Object to fetch: `name:<path>`, `sha256:<hex>` or `random:<seed>:<size>`.
    object: ObjectId,
    /// Server QUIC address (host:port).
    #[arg(long, default_value = "127.0.0.1:4433")]
    server: String,
    /// Name to verify in the server certificate (default: host part of --server).
    #[arg(long)]
    server_name: Option<String>,
    #[command(flatten)]
    auth: ClientArgs,
    /// Write the object to this file (default: verify and discard).
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Cap the server's sending rate (bits/s).
    #[arg(long, value_parser = parse_rate)]
    max_rate: Option<u64>,
    /// Preferred source symbols per block.
    #[arg(long)]
    block_symbols: Option<u32>,
    /// Largest UDP payload to receive.
    #[arg(long, default_value_t = DEFAULT_UDP_PAYLOAD)]
    max_udp_payload: u16,
    /// Send/receive buffer of the data socket (64K to 1G, e.g. 32M); with network emulation
    /// also the emulated receive buffer. Linux grants at most net.core.rmem_max / wmem_max.
    #[arg(long, default_value = "8M", value_parser = parse_socket_buffer)]
    socket_buffer: usize,
    /// Acceptable data-channel AEAD algorithms, in order of preference.
    #[arg(long = "aead", default_values = ["aes-256-gcm", "aes-128-gcm"])]
    aead: Vec<AeadAlgorithm>,
    /// Packets buffered while a transfer's `Accept` is delayed (~1.4 KB each); the server
    /// sends no more than this before the first feedback of a transfer.
    #[arg(long, default_value_t = DEFAULT_EARLY_PACKETS)]
    early_packets: u32,
    /// Fail a fetch when no data arrives for this long.
    #[arg(long, default_value = "30s", value_parser = parse_duration)]
    stall_timeout: Duration,
    /// Fetch the object this many times in one session; fetches after the first run with the
    /// server's rate controller already adapted to the path (as `bench --repeat`).
    #[arg(long, default_value_t = 1)]
    repeat: u32,
    #[command(flatten)]
    netem: NetemArgs,
    /// INSECURE, for measuring its cost: receive data packets without the AEAD. The server
    /// must run with --insecure-no-aead as well. Only in `insecure-bench` builds.
    #[cfg(feature = "insecure-bench")]
    #[arg(
        long,
        help_heading = "INSECURE benchmark switches (insecure-bench builds only)"
    )]
    insecure_no_aead: bool,
}

/// Network emulation (netem-like) applied by the client to everything it sends and receives.
#[derive(Args)]
#[command(next_help_heading = "Network emulation (netem-like, applied in the client)")]
struct NetemArgs {
    /// One-way delay added in each direction (e.g. 25ms; the RTT grows by twice this).
    #[arg(long, default_value = "0ms", value_parser = parse_duration)]
    delay: Duration,
    /// Delay variation: delay ± jitter (uniform) or standard deviation (normal).
    #[arg(long, default_value = "0ms", value_parser = parse_duration)]
    jitter: Duration,
    /// Jitter distribution: uniform or normal.
    #[arg(long, default_value = "uniform")]
    jitter_distribution: JitterDistribution,
    /// Correlation time of the jitter (e.g. 20ms): the delay drifts smoothly instead of being
    /// drawn independently per packet, like queueing delay. Omit for independent jitter.
    #[arg(long, alias = "jitter-correlation-time", value_parser = parse_duration)]
    jitter_time: Option<Duration>,
    /// Keep datagrams in order despite jitter (netem reorders by default).
    #[arg(long)]
    no_reorder: bool,
    /// Average loss probability in each direction, e.g. 0.01.
    #[arg(long, alias = "simulate-loss", default_value_t = 0.0)]
    loss: f64,
    /// Lose packets in bursts of this mean length (Gilbert model) instead of independently:
    /// a packet count (e.g. 50pkt) or an outage duration (e.g. 5ms).
    #[arg(long)]
    loss_burst: Option<BurstLength>,
    /// Probability that a delivered packet has one bit flipped at a random position, in each
    /// direction (netem's `corrupt`), e.g. 0.01. The data channel's AEAD rejects such packets
    /// like lost ones; QUIC does the same on the control channel.
    #[arg(long, default_value_t = 0.0)]
    corrupt: f64,
    /// Bottleneck rate in each direction in bits/s (e.g. 100M); unlimited if omitted.
    #[arg(long, value_parser = parse_rate)]
    link_rate: Option<u64>,
    /// Datagrams that may queue at the bottleneck before tail drop.
    #[arg(long, default_value_t = DEFAULT_QUEUE_LIMIT)]
    queue_limit: usize,
    /// Impair only the server-to-client direction (by default both directions).
    #[arg(long)]
    downlink_only: bool,
    /// Extra work per stored symbol on the thread that processes the client's data packets
    /// (e.g. 3.5us, busy waiting): a slower client, so that the sender can overload it
    /// (testing aid; with or without emulation).
    #[arg(long, default_value = "0us", value_parser = parse_duration)]
    client_cost: Duration,
    /// Messages per receive call on the client's data socket (each up to 64 coalesced
    /// datagrams with GRO), at most 32 on Linux; 0 for the default, as many as fit in 256 KiB
    /// of buffers (2 with GRO). Testing aid.
    #[arg(long, default_value_t = 0)]
    recv_batch: usize,
}

impl NetemArgs {
    fn impairment(&self) -> Result<Option<Impairment>> {
        let profile = LinkProfile {
            delay: self.delay,
            jitter: self.jitter,
            distribution: self.jitter_distribution,
            jitter_correlation: self.jitter_time,
            reorder: !self.no_reorder,
            loss: self.loss,
            loss_burst: self.loss_burst,
            corrupt: self.corrupt,
            rate_bps: self.link_rate,
            queue_limit: self.queue_limit,
        };
        profile.validate()?;
        if profile.is_transparent() {
            return Ok(None);
        }
        Ok(Some(if self.downlink_only {
            Impairment::downlink(profile)
        } else {
            Impairment::symmetric(profile)
        }))
    }
}

#[derive(Args)]
struct BenchArgs {
    /// Size of the random object.
    #[arg(long, default_value = "256M", value_parser = parse_size)]
    size: u64,
    #[command(flatten)]
    netem: NetemArgs,
    /// Seed of the random object.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Number of transfers to run.
    #[arg(long, default_value_t = 1)]
    repeat: u32,
    /// Fail a transfer when no data arrives for this long.
    #[arg(long, default_value = "30s", value_parser = parse_duration)]
    stall_timeout: Duration,
    #[command(flatten)]
    tuning: SenderTuning,
    #[cfg(feature = "insecure-bench")]
    #[command(flatten)]
    insecure: InsecureArgs,
}

/// Switches that turn off parts of the data-channel protection, to measure what each costs.
/// Only in builds with the `insecure-bench` feature; never use such builds for real traffic.
#[cfg(feature = "insecure-bench")]
#[derive(Args)]
#[command(next_help_heading = "INSECURE benchmark switches (insecure-bench builds only)")]
struct InsecureArgs {
    /// Send and receive data packets without the AEAD (clear text, not authenticated). Both
    /// ends must agree: otherwise the data channel cannot be established.
    #[arg(long)]
    insecure_no_aead: bool,
    /// Send ESIs in natural order instead of the keyed permutation (sender side only).
    #[arg(long)]
    insecure_no_permutation: bool,
}

#[cfg(feature = "insecure-bench")]
impl InsecureArgs {
    /// Sets the process-wide switches and announces any that are off.
    fn apply(&self) {
        transport::crypto::insecure::configure(self.insecure_no_aead, self.insecure_no_permutation);
        if self.insecure_no_aead || self.insecure_no_permutation {
            let state = |off: bool| if off { "OFF" } else { "on" };
            println!(
                "INSECURE benchmark mode: packet AEAD {}, ESI permutation {}",
                state(self.insecure_no_aead),
                state(self.insecure_no_permutation),
            );
        }
    }
}

pub fn main() -> Result<()> {
    let cli = Cli::parse();
    let filter = match &cli.log {
        Some(filter) => EnvFilter::try_new(filter)?,
        None => EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
    if let Some(threads) = cli.coding_threads {
        transport::coding::set_threads(usize::from(threads));
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        match cli.command {
            Command::GenCerts(args) => gen_certs(args),
            Command::Server(args) => run_server(args).await,
            Command::Get(args) => run_get(args).await,
            Command::Bench(args) => run_bench(args).await,
        }
    })
}

fn gen_certs(args: GenCertsArgs) -> Result<()> {
    let pki = generate_pki(&args.names, &args.client_name)?;
    pki.write_to(&args.out_dir)?;
    println!(
        "wrote ca.pem, ca.key, server.pem, server.key, client.pem, client.key to {}",
        args.out_dir.display()
    );
    println!("server certificate names: {}", args.names.join(", "));
    Ok(())
}

async fn run_server(args: ServerArgs) -> Result<()> {
    args.tuning.validate()?;
    #[cfg(feature = "insecure-bench")]
    {
        args.insecure.apply();
        if args.insecure.insecure_no_aead {
            tracing::warn!("data packets are sent in clear text and not authenticated");
        }
    }
    let mut store = ObjectStore::new(args.root.as_deref())?;
    store.set_random(!args.no_random, args.max_random_size);
    store.set_hash_files(!args.no_file_hash);
    let store = Arc::new(store);
    if args.root.is_some() && !args.no_index && !args.no_file_hash {
        let indexing = store.clone();
        let count = tokio::task::spawn_blocking(move || indexing.index_files()).await??;
        tracing::info!("indexed {count} files");
    }

    let mut config = ServerConfig::new(
        args.listen,
        SocketAddr::new(args.listen.ip(), args.data_port),
        tls::load_certs(&args.cert)?,
        tls::load_key(&args.key)?,
    );
    if let Some(path) = &args.client_ca {
        config.client_ca = Some(tls::load_certs(path)?);
    }
    config.auth_tokens = args.tokens.clone();
    args.tuning.apply(&mut config);
    if config.client_ca.is_none() && config.auth_tokens.is_empty() {
        tracing::warn!("client authentication disabled: pass --client-ca and/or --token");
    }

    let server = Server::bind(config, store).await?;
    tracing::info!("{}", coding_threads_line());
    let shutdown = server.shutdown_handle();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::info!("shutting down");
            shutdown.shutdown();
        }
    });
    server.run().await
}

/// "coding threads: N of M CPUs" (starts the coding pool).
fn coding_threads_line() -> String {
    let cpus = std::thread::available_parallelism().map_or(1, |cpus| cpus.get());
    format!(
        "coding threads: {} of {cpus} CPUs",
        transport::coding::threads()
    )
}

/// Parses a socket buffer size (binary suffixes); 64 KiB to 1 GiB.
fn parse_socket_buffer(text: &str) -> Result<usize> {
    let bytes = usize::try_from(parse_size(text)?).context("socket buffer too large")?;
    if !(64 << 10..=transport::udp::MAX_SOCKET_BUFFER).contains(&bytes) {
        bail!("socket buffer must be between 64K and 1G");
    }
    Ok(bytes)
}

fn split_host(server: &str) -> &str {
    if let Some(rest) = server.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match server.rsplit_once(':') {
        Some((host, _)) => host,
        None => server,
    }
}

async fn client_config(
    server: &str,
    server_name: Option<String>,
    auth: &ClientArgs,
) -> Result<ClientConfig> {
    let address = tokio::net::lookup_host(server)
        .await
        .with_context(|| format!("resolving {server}"))?
        .next()
        .with_context(|| format!("no address for {server}"))?;
    let name = server_name.unwrap_or_else(|| split_host(server).to_string());
    let mut config = ClientConfig::new(address, name, tls::load_certs(&auth.ca)?);
    if let (Some(cert), Some(key)) = (&auth.cert, &auth.key) {
        config.identity = Some((tls::load_certs(cert)?, tls::load_key(key)?));
    }
    config.auth_token = auth.token.clone();
    Ok(config)
}

async fn run_get(args: GetArgs) -> Result<()> {
    if args.repeat > 1 && args.output.is_some() {
        bail!("--repeat with --output would overwrite the file; fetch to discard instead");
    }
    #[cfg(feature = "insecure-bench")]
    if args.insecure_no_aead {
        transport::crypto::insecure::configure(true, false);
        println!("INSECURE benchmark mode: packet AEAD OFF");
    }
    let impairment = args.netem.impairment()?;
    let mut config = client_config(&args.server, args.server_name.clone(), &args.auth).await?;
    config.max_udp_payload = args.max_udp_payload;
    config.socket_buffer = args.socket_buffer;
    config.aead = args.aead.clone();
    config.early_packets = args.early_packets.max(1);
    config.stall_timeout = args.stall_timeout;
    config.impairment = impairment;
    config.client_cost = args.netem.client_cost;
    config.recv_batch = args.netem.recv_batch;
    let client = Client::connect(config).await?;
    println!(
        "session {:016x}: {} data channel, {} byte UDP payloads, handshake RTT {}",
        client.session_id(),
        client.aead(),
        client.max_udp_payload(),
        format_duration(client.rtt())
    );
    println!("{}", coding_threads_line());
    let options = FetchOptions {
        max_rate_bps: args.max_rate,
        block_symbols: args.block_symbols,
    };
    let mut totals = EmulationTotals::default();
    for _ in 0..args.repeat.max(1) {
        let output = match &args.output {
            Some(path) => Output::File(path.clone()),
            None => Output::Discard,
        };
        let report = client.fetch(&args.object, output, &options).await?;
        print_report(&report);
        print_emulation(&client, &mut totals);
    }
    if let Some(path) = &args.output {
        println!("  written to {}", path.display());
    }
    client.close().await;
    Ok(())
}

async fn run_bench(args: BenchArgs) -> Result<()> {
    args.tuning.validate()?;
    #[cfg(feature = "insecure-bench")]
    args.insecure.apply();
    let impairment = args.netem.impairment()?;
    let pki = generate_pki(&["localhost".into()], "bench-client")?;
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse()?,
        "127.0.0.1:0".parse()?,
        pki.server_chain()?,
        pki.server_key()?,
    );
    config.client_ca = Some(vec![pki.ca_cert()?]);
    args.tuning.apply(&mut config);
    let server = Server::bind(config, Arc::new(ObjectStore::new(None)?)).await?;
    let address = server.local_addr()?;
    let shutdown = server.shutdown_handle();
    tokio::spawn(server.run());

    let mut client_config = ClientConfig::new(address, "localhost", vec![pki.ca_cert()?]);
    client_config.identity = Some((pki.client_chain()?, pki.client_key()?));
    client_config.max_udp_payload = args.tuning.max_udp_payload;
    client_config.socket_buffer = args.tuning.socket_buffer;
    client_config.impairment = impairment.clone();
    client_config.client_cost = args.netem.client_cost;
    client_config.recv_batch = args.netem.recv_batch;
    client_config.stall_timeout = args.stall_timeout;
    let client = Client::connect(client_config).await?;
    println!(
        "session {:016x}: {} data channel, {} byte UDP payloads, handshake RTT {}",
        client.session_id(),
        client.aead(),
        client.max_udp_payload(),
        format_duration(client.rtt())
    );
    match &impairment {
        None => println!("network emulation: off (plain loopback)"),
        Some(impairment) => {
            println!(
                "emulated downlink (server -> client): {}",
                impairment.downlink
            );
            println!(
                "emulated uplink   (client -> server): {}",
                impairment.uplink
            );
        }
    }
    if !args.netem.client_cost.is_zero() {
        println!(
            "slowed client: {} of extra work per stored symbol",
            format_duration(args.netem.client_cost)
        );
    }
    if args.netem.recv_batch > 0 {
        println!(
            "client receive batch: up to {} messages per receive call",
            args.netem.recv_batch
        );
    }
    println!("{} (shared by server and client)", coding_threads_line());
    let mut totals = EmulationTotals::default();
    for run in 0..args.repeat {
        let object = ObjectId::Random {
            seed: args.seed + u64::from(run),
            size: args.size,
        };
        let report = client
            .fetch(&object, Output::Discard, &FetchOptions::default())
            .await?;
        print_report(&report);
        print_emulation(&client, &mut totals);
    }
    client.close().await;
    shutdown.shutdown();
    tokio::time::sleep(Duration::from_millis(50)).await;
    Ok(())
}

fn print_report(report: &FetchReport) {
    println!(
        "fetched {} ({}) in {:.3} s: {} goodput",
        report.object,
        format_bytes(report.size),
        report.elapsed.as_secs_f64(),
        format_rate(report.goodput_bps())
    );
    let verification = match report.verification {
        Verification::Sha256 => "SHA-256 verified",
        Verification::RandomStream => "random stream verified",
        Verification::Unverified => "no digest available (AEAD-authenticated only)",
    };
    println!(
        "  {} blocks of up to {} B symbols, {} source symbols; {verification}",
        report.blocks, report.symbol_size, report.source_symbols
    );
    let counters = &report.counters;
    // Symbols received beyond the source symbols: sender waste independent of how many
    // packets the network lost.
    let excess = counters.symbols_received as f64 / report.source_symbols.max(1) as f64 - 1.0;
    let mut line = format!(
        "  {} symbols received ({:+.2}% vs source symbols), {} decode attempts ({} failed, {} \
         from source symbols alone)",
        counters.symbols_received,
        excess * 100.0,
        counters.decode_attempts,
        counters.decode_failures,
        counters.source_only
    );
    if counters.over_budget > 0 {
        line.push_str(&format!(
            ", {} dropped for lack of buffer budget",
            counters.over_budget
        ));
    }
    if let Some(sent) = report.packets_sent {
        let overhead = sent as f64 / report.source_symbols.max(1) as f64 - 1.0;
        let loss = 1.0 - counters.symbols_received as f64 / sent.max(1) as f64;
        line.push_str(&format!(
            "; {sent} sent by server (overhead {:.2}%, observed loss {:.2}%)",
            overhead * 100.0,
            loss * 100.0
        ));
    }
    println!("{line}");
}

/// Emulator counters at the end of the previous report, to print per-transfer deltas.
#[derive(Default)]
struct EmulationTotals {
    downlink: transport::netem::LinkStats,
    uplink: transport::netem::LinkStats,
    rejected: u64,
}

fn print_emulation(client: &Client, totals: &mut EmulationTotals) {
    let rejected = client.rejected_datagrams();
    if rejected > totals.rejected {
        println!(
            "  client rejected {} datagrams (malformed, replayed or failing authentication)",
            rejected - totals.rejected
        );
    }
    totals.rejected = rejected;
    let Some((downlink, uplink)) = client.emulation_stats() else {
        return;
    };
    println!(
        "  emulator: downlink {}; uplink {}; RTT now {}",
        downlink.since(&totals.downlink),
        uplink.since(&totals.uplink),
        format_duration(client.rtt())
    );
    totals.downlink = downlink;
    totals.uplink = uplink;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_splitting() {
        assert_eq!(split_host("example.com:4433"), "example.com");
        assert_eq!(split_host("127.0.0.1:4433"), "127.0.0.1");
        assert_eq!(split_host("[::1]:4433"), "::1");
        assert_eq!(split_host("localhost"), "localhost");
    }

    #[test]
    fn cli_parses() {
        Cli::try_parse_from(["transport", "get", "random:1:10M", "--ca", "ca.pem"]).unwrap();
        // The flag's default must match the library default.
        assert_eq!(
            parse_socket_buffer("8M").unwrap(),
            transport::udp::DEFAULT_SOCKET_BUFFER
        );
        assert_eq!(parse_socket_buffer("32M").unwrap(), 32 << 20);
        assert_eq!(parse_socket_buffer("1G").unwrap(), 1 << 30);
        assert!(parse_socket_buffer("1K").is_err());
        assert!(parse_socket_buffer("3G").is_err());
        Cli::try_parse_from(["transport", "bench", "--socket-buffer", "16M"]).unwrap();
        Cli::try_parse_from([
            "transport",
            "get",
            "random:1:10M",
            "--ca",
            "ca.pem",
            "--repeat",
            "3",
        ])
        .unwrap();
        Cli::try_parse_from([
            "transport",
            "server",
            "--cert",
            "s.pem",
            "--key",
            "s.key",
            "--max-rate",
            "1G",
            "--aead",
            "aes-128-gcm",
        ])
        .unwrap();
        Cli::try_parse_from(["transport", "bench", "--size", "64M", "--loss", "0.1"]).unwrap();
        assert!(Cli::try_parse_from(["transport", "get", "sha256:zz", "--ca", "x"]).is_err());
    }

    #[test]
    fn netem_flags() {
        let cli = Cli::try_parse_from([
            "transport",
            "bench",
            "--delay",
            "25ms",
            "--jitter",
            "5ms",
            "--jitter-distribution",
            "normal",
            "--loss",
            "0.01",
            "--link-rate",
            "100M",
        ])
        .unwrap();
        let Command::Bench(args) = cli.command else {
            panic!("expected bench");
        };
        let impairment = args.netem.impairment().unwrap().unwrap();
        assert_eq!(impairment.downlink, impairment.uplink);
        assert_eq!(impairment.downlink.delay, Duration::from_millis(25));
        assert_eq!(impairment.downlink.distribution, JitterDistribution::Normal);
        assert_eq!(impairment.downlink.rate_bps, Some(100_000_000));

        let cli = Cli::try_parse_from([
            "transport",
            "get",
            "random:1:1M",
            "--ca",
            "ca.pem",
            "--simulate-loss",
            "0.2",
            "--downlink-only",
        ])
        .unwrap();
        let Command::Get(args) = cli.command else {
            panic!("expected get");
        };
        let impairment = args.netem.impairment().unwrap().unwrap();
        assert_eq!(impairment.downlink.loss, 0.2);
        assert!(impairment.uplink.is_transparent());

        let cli = Cli::try_parse_from(["transport", "bench"]).unwrap();
        let Command::Bench(args) = cli.command else {
            panic!("expected bench");
        };
        assert!(args.netem.impairment().unwrap().is_none());

        let cli = Cli::try_parse_from(["transport", "bench", "--loss", "1.5"]).unwrap();
        let Command::Bench(args) = cli.command else {
            panic!("expected bench");
        };
        assert!(args.netem.impairment().is_err());

        let cli = Cli::try_parse_from([
            "transport",
            "bench",
            "--loss",
            "0.02",
            "--loss-burst",
            "5ms",
            "--jitter",
            "5ms",
            "--jitter-time",
            "20ms",
        ])
        .unwrap();
        let Command::Bench(args) = cli.command else {
            panic!("expected bench");
        };
        let profile = args.netem.impairment().unwrap().unwrap().downlink;
        assert_eq!(
            profile.loss_burst,
            Some(BurstLength::Time(Duration::from_millis(5)))
        );
        assert_eq!(profile.jitter_correlation, Some(Duration::from_millis(20)));
        assert!(Cli::try_parse_from(["transport", "bench", "--loss-burst", "50"]).is_err());
        let cli = Cli::try_parse_from([
            "transport",
            "bench",
            "--loss",
            "0.6",
            "--loss-burst",
            "1pkt",
        ])
        .unwrap();
        let Command::Bench(args) = cli.command else {
            panic!("expected bench");
        };
        assert!(args.netem.impairment().is_err());
    }
}
