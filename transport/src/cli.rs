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
use transport::tls::{self, generate_pki};
use transport::util::{format_bytes, format_rate, parse_rate, parse_size};
use transport::wire::packet::DEFAULT_UDP_PAYLOAD;
use transport::{
    AeadAlgorithm, Client, ClientConfig, FetchOptions, FetchReport, ObjectId, ObjectStore, Output,
    RateConfig, Server, ServerConfig, Verification,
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
    /// Maximum source symbols per block (at most 56403).
    #[arg(long, default_value_t = DEFAULT_BLOCK_SYMBOLS)]
    block_symbols: u32,
    /// Encoded blocks kept in flight per transfer.
    #[arg(long, default_value_t = 32)]
    window: usize,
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
        config.max_block_symbols = self.block_symbols;
        config.sender.window_blocks = self.window;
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
    /// Acceptable data-channel AEAD algorithms, in order of preference.
    #[arg(long = "aead", default_values = ["aes-256-gcm", "aes-128-gcm"])]
    aead: Vec<AeadAlgorithm>,
    /// Testing aid: drop this fraction of received datagrams.
    #[arg(long, default_value_t = 0.0)]
    simulate_loss: f64,
}

#[derive(Args)]
struct BenchArgs {
    /// Size of the random object.
    #[arg(long, default_value = "256M", value_parser = parse_size)]
    size: u64,
    /// Fraction of datagrams dropped at the receiver.
    #[arg(long, default_value_t = 0.0)]
    loss: f64,
    /// Seed of the random object.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Number of transfers to run.
    #[arg(long, default_value_t = 1)]
    repeat: u32,
    #[command(flatten)]
    tuning: SenderTuning,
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
    let shutdown = server.shutdown_handle();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::info!("shutting down");
            shutdown.shutdown();
        }
    });
    server.run().await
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
    if !(0.0..1.0).contains(&args.simulate_loss) {
        bail!("--simulate-loss must be in [0, 1)");
    }
    let mut config = client_config(&args.server, args.server_name.clone(), &args.auth).await?;
    config.max_udp_payload = args.max_udp_payload;
    config.aead = args.aead.clone();
    config.simulated_loss = args.simulate_loss;
    let client = Client::connect(config).await?;
    let output = match &args.output {
        Some(path) => Output::File(path.clone()),
        None => Output::Discard,
    };
    let options = FetchOptions {
        max_rate_bps: args.max_rate,
        block_symbols: args.block_symbols,
    };
    let report = client.fetch(&args.object, output, &options).await?;
    print_report(&report);
    if let Some(path) = &args.output {
        println!("  written to {}", path.display());
    }
    client.close().await;
    Ok(())
}

async fn run_bench(args: BenchArgs) -> Result<()> {
    args.tuning.validate()?;
    if !(0.0..1.0).contains(&args.loss) {
        bail!("--loss must be in [0, 1)");
    }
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
    client_config.simulated_loss = args.loss;
    let client = Client::connect(client_config).await?;
    println!(
        "session {:016x}: {} data channel, {} byte UDP payloads, simulated loss {:.1}%",
        client.session_id(),
        client.aead(),
        client.max_udp_payload(),
        args.loss * 100.0
    );
    for run in 0..args.repeat {
        let object = ObjectId::Random {
            seed: args.seed + u64::from(run),
            size: args.size,
        };
        let report = client
            .fetch(&object, Output::Discard, &FetchOptions::default())
            .await?;
        print_report(&report);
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
    let mut line = format!(
        "  {} symbols received, {} decode attempts ({} failed)",
        counters.symbols_received, counters.decode_attempts, counters.decode_failures
    );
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
}
