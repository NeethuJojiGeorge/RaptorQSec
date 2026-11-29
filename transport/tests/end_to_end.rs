//! End-to-end tests: a real server and client over loopback QUIC and UDP.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use transport::tls::{Pki, generate_pki};
use transport::{
    BurstLength, Client, ClientConfig, EmulatedPath, FetchOptions, Impairment, JitterDistribution,
    LinkProfile, ObjectId, ObjectStore, Output, RateConfig, Server, ServerConfig, ShutdownHandle,
    Verification,
};

const TIMEOUT: Duration = Duration::from_secs(60);

struct TestServer {
    addr: SocketAddr,
    pki: Pki,
    shutdown: ShutdownHandle,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.shutdown();
    }
}

async fn start_server(
    store: ObjectStore,
    configure: impl FnOnce(&mut ServerConfig, &Pki),
) -> TestServer {
    let pki = generate_pki(&["localhost".into(), "127.0.0.1".into()], "test-client").unwrap();
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        pki.server_chain().unwrap(),
        pki.server_key().unwrap(),
    );
    config.set_rate(RateConfig::fixed(400_000_000));
    configure(&mut config, &pki);
    let server = Server::bind(config, Arc::new(store)).await.unwrap();
    let addr = server.local_addr().unwrap();
    let shutdown = server.shutdown_handle();
    tokio::spawn(server.run());
    TestServer {
        addr,
        pki,
        shutdown,
    }
}

fn client_config(server: &TestServer) -> ClientConfig {
    let mut config = ClientConfig::new(
        server.addr,
        "localhost",
        vec![server.pki.ca_cert().unwrap()],
    );
    config.identity = Some((
        server.pki.client_chain().unwrap(),
        server.pki.client_key().unwrap(),
    ));
    config
}

fn test_data(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2654435761).wrapping_add(1);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

async fn fetch(client: &Client, object: &ObjectId, output: Output) -> transport::FetchReport {
    tokio::time::timeout(
        TIMEOUT,
        client.fetch(object, output, &FetchOptions::default()),
    )
    .await
    .expect("fetch timed out")
    .expect("fetch failed")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_object_without_loss() {
    let server = start_server(ObjectStore::new(None).unwrap(), |_, _| {}).await;
    let client = Client::connect(client_config(&server)).await.unwrap();
    let object = ObjectId::Random {
        seed: 7,
        size: 3 << 20,
    };
    let report = fetch(&client, &object, Output::Discard).await;
    assert_eq!(report.size, 3 << 20);
    assert_eq!(report.verification, Verification::RandomStream);
    assert!(report.blocks >= 2);
    let sent = report.packets_sent.expect("server reports packets sent");
    assert!(sent >= report.source_symbols);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overloaded_client_completes_against_a_sender_that_ignores_it() {
    // A client slowed to ~10,000 stored symbols per second (0.11 Gbit/s), a sender at a fixed
    // 400 Mbit/s (a fixed rate ignores the client's reports): the (emulated) receive buffer
    // drops what the client cannot take, and top-ups repair the blocks. A 256 KiB buffer holds
    // ~20 ms at that speed, so it fills within the transfer. The margin matters: the sender
    // shares the coding threads with the other tests of this binary, and with the client at
    // 25,000 symbols per second and a 1 MiB buffer it sometimes did not outrun the client.
    let server = start_server(ObjectStore::new(None).unwrap(), |_, _| {}).await;
    let mut config = client_config(&server);
    config.socket_buffer = 256 << 10;
    config.client_cost = Duration::from_micros(100);
    config.impairment = Some(Impairment::downlink(LinkProfile {
        delay: Duration::from_millis(1),
        ..LinkProfile::default()
    }));
    let client = Client::connect(config).await.unwrap();
    let report = fetch(
        &client,
        &ObjectId::Random {
            seed: 3,
            size: 4 << 20,
        },
        Output::Discard,
    )
    .await;
    assert_eq!(report.verification, Verification::RandomStream);
    let (downlink, _) = client.emulation_stats().expect("emulation active");
    assert!(downlink.receive_drops > 0, "{downlink:?}");
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_object_with_heavy_loss() {
    let server = start_server(ObjectStore::new(None).unwrap(), |_, _| {}).await;
    let mut config = client_config(&server);
    config.impairment = Some(Impairment::downlink(LinkProfile::lossy(0.25)));
    let client = Client::connect(config).await.unwrap();
    let object = ObjectId::Random {
        seed: 99,
        size: 2_000_000,
    };
    let report = fetch(&client, &object, Output::Memory).await;
    assert_eq!(report.verification, Verification::RandomStream);
    let data = report.data.unwrap();
    let mut expected = vec![0u8; data.len()];
    transport::object::RandomObject::new(99, 2_000_000).generate(0, &mut expected);
    assert_eq!(data, expected);
    // With 25% loss the server must have sent noticeably more than K symbols.
    assert!(report.packets_sent.unwrap() as f64 > report.source_symbols as f64 * 1.2);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupted_packets_are_rejected_and_the_object_arrives_intact() {
    // 5% of the packets in each direction get a bit flipped: data packets, QUIC packets of
    // the control channel and Bind packets. The data channel's AEAD must reject every
    // corrupted data packet (treated as lost and repaired), QUIC its own, and the object must
    // arrive bit-exact (SHA-256 verified end to end).
    let store = ObjectStore::new(None).unwrap();
    let data = test_data(3_000_000, 5);
    store.insert_memory("corrupt.bin", data.clone());
    let server = start_server(store, |_, _| {}).await;
    let mut config = client_config(&server);
    config.impairment = Some(Impairment::symmetric(LinkProfile {
        delay: Duration::from_millis(1),
        corrupt: 0.05,
        ..LinkProfile::default()
    }));
    let client = Client::connect(config).await.unwrap();
    let report = fetch(
        &client,
        &ObjectId::Name("corrupt.bin".into()),
        Output::Memory,
    )
    .await;
    assert_eq!(report.verification, Verification::Sha256);
    assert_eq!(report.data.as_deref(), Some(&data[..]));
    let (downlink, uplink) = client.emulation_stats().expect("emulation active");
    let rejected = client.rejected_datagrams();
    // The downlink counts corrupted QUIC packets too, so it is an upper bound.
    assert!(rejected > 0, "{downlink:?}");
    assert!(rejected <= downlink.corrupted, "{rejected} > {downlink:?}");
    assert!(uplink.corrupted > 0, "{uplink:?}");
    // Rejected data packets are loss to the sender, which sent more than K symbols.
    assert!(report.packets_sent.unwrap() > report.source_symbols);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_object_by_name_and_digest() {
    let store = ObjectStore::new(None).unwrap();
    let data = test_data(1_234_567, 1);
    let digest = store.insert_memory("docs/report.bin", data.clone());
    let server = start_server(store, |_, _| {}).await;
    let client = Client::connect(client_config(&server)).await.unwrap();

    let by_name = fetch(
        &client,
        &ObjectId::Name("docs/report.bin".into()),
        Output::Memory,
    )
    .await;
    assert_eq!(by_name.verification, Verification::Sha256);
    assert_eq!(by_name.data.as_deref(), Some(&data[..]));

    let by_digest = fetch(&client, &ObjectId::Sha256(digest), Output::Memory).await;
    assert_eq!(by_digest.data.as_deref(), Some(&data[..]));

    let missing = client
        .fetch(
            &ObjectId::Name("nope".into()),
            Output::Memory,
            &FetchOptions::default(),
        )
        .await;
    assert!(missing.unwrap_err().to_string().contains("rejected"));
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_object_to_file_with_small_blocks() {
    let root = tempfile::tempdir().unwrap();
    let data = test_data(700_001, 2);
    std::fs::create_dir(root.path().join("sub")).unwrap();
    std::fs::write(root.path().join("sub").join("file.bin"), &data).unwrap();
    let store = ObjectStore::new(Some(root.path())).unwrap();
    store.index_files().unwrap();
    let server = start_server(store, |_, _| {}).await;
    let mut config = client_config(&server);
    config.impairment = Some(Impairment::downlink(LinkProfile::lossy(0.05)));
    let client = Client::connect(config).await.unwrap();

    let out = tempfile::tempdir().unwrap();
    let path = out.path().join("copy.bin");
    let options = FetchOptions {
        block_symbols: Some(64),
        ..FetchOptions::default()
    };
    let report = tokio::time::timeout(
        TIMEOUT,
        client.fetch(
            &ObjectId::Name("sub/file.bin".into()),
            Output::File(path.clone()),
            &options,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(report.blocks > 7);
    assert_eq!(report.verification, Verification::Sha256);
    assert_eq!(std::fs::read(&path).unwrap(), data);

    let digest: [u8; 32] = Sha256::digest(&data).into();
    let report = fetch(&client, &ObjectId::Sha256(digest), Output::Memory).await;
    assert_eq!(report.data.unwrap(), data);

    let traversal = client
        .fetch(
            &ObjectId::Name("../secret".into()),
            Output::Memory,
            &FetchOptions::default(),
        )
        .await;
    assert!(traversal.is_err());
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tiny_and_empty_objects() {
    let store = ObjectStore::new(None).unwrap();
    store.insert_memory("empty", Vec::new());
    store.insert_memory("one", vec![42]);
    let server = start_server(store, |_, _| {}).await;
    let client = Client::connect(client_config(&server)).await.unwrap();
    let empty = fetch(&client, &ObjectId::Name("empty".into()), Output::Memory).await;
    assert_eq!(empty.data.unwrap(), Vec::<u8>::new());
    let one = fetch(&client, &ObjectId::Name("one".into()), Output::Memory).await;
    assert_eq!(one.data.unwrap(), vec![42]);
    let random = fetch(
        &client,
        &ObjectId::Random { seed: 1, size: 5 },
        Output::Memory,
    )
    .await;
    assert_eq!(random.data.unwrap().len(), 5);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_fetches_share_a_session() {
    let store = ObjectStore::new(None).unwrap();
    let data = test_data(900_000, 3);
    store.insert_memory("a", data.clone());
    let server = start_server(store, |_, _| {}).await;
    let client = Client::connect(client_config(&server)).await.unwrap();
    let name = ObjectId::Name("a".into());
    let random = ObjectId::Random {
        seed: 5,
        size: 1_500_000,
    };
    let (a, b) = tokio::join!(
        fetch(&client, &name, Output::Memory),
        fetch(&client, &random, Output::Discard)
    );
    assert_eq!(a.data.unwrap(), data);
    assert_eq!(b.verification, Verification::RandomStream);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mutual_tls_is_enforced() {
    let server = start_server(ObjectStore::new(None).unwrap(), |config, pki| {
        config.client_ca = Some(vec![pki.ca_cert().unwrap()]);
    })
    .await;
    let mut anonymous = client_config(&server);
    anonymous.identity = None;
    assert!(Client::connect(anonymous).await.is_err());

    // A certificate from a different CA is rejected too.
    let other = generate_pki(&["localhost".into()], "intruder").unwrap();
    let mut foreign = client_config(&server);
    foreign.identity = Some((other.client_chain().unwrap(), other.client_key().unwrap()));
    assert!(Client::connect(foreign).await.is_err());

    let client = Client::connect(client_config(&server)).await.unwrap();
    let report = fetch(
        &client,
        &ObjectId::Random {
            seed: 3,
            size: 100_000,
        },
        Output::Discard,
    )
    .await;
    assert_eq!(report.verification, Verification::RandomStream);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_certificate_must_be_trusted() {
    let server = start_server(ObjectStore::new(None).unwrap(), |_, _| {}).await;
    let other = generate_pki(&["localhost".into()], "client").unwrap();
    let mut config = client_config(&server);
    config.roots = vec![other.ca_cert().unwrap()];
    assert!(Client::connect(config).await.is_err());

    let mut wrong_name = client_config(&server);
    wrong_name.server_name = "example.com".into();
    assert!(Client::connect(wrong_name).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_authentication() {
    let server = start_server(ObjectStore::new(None).unwrap(), |config, _| {
        config.auth_tokens = vec!["s3cret".into()];
    })
    .await;
    let mut wrong = client_config(&server);
    wrong.auth_token = Some("guess".into());
    let error = Client::connect(wrong)
        .await
        .err()
        .expect("wrong token must fail");
    assert!(format!("{error:#}").contains("authentication failed"));

    let mut right = client_config(&server);
    right.auth_token = Some("s3cret".into());
    let client = Client::connect(right).await.unwrap();
    fetch(
        &client,
        &ObjectId::Random {
            seed: 4,
            size: 10_000,
        },
        Output::Discard,
    )
    .await;
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adaptive_rate_and_aes128() {
    let server = start_server(ObjectStore::new(None).unwrap(), |config, _| {
        config.set_rate(RateConfig::default());
    })
    .await;
    let mut config = client_config(&server);
    config.aead = vec![transport::AeadAlgorithm::Aes128Gcm];
    config.impairment = Some(Impairment::downlink(LinkProfile::lossy(0.1)));
    let client = Client::connect(config).await.unwrap();
    assert_eq!(client.aead(), transport::AeadAlgorithm::Aes128Gcm);
    let report = fetch(
        &client,
        &ObjectId::Random {
            seed: 11,
            size: 4 << 20,
        },
        Output::Discard,
    )
    .await;
    assert_eq!(report.verification, Verification::RandomStream);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latency_jitter_and_loss_in_both_directions() {
    let store = ObjectStore::new(None).unwrap();
    let data = test_data(1_500_000, 4);
    store.insert_memory("file", data.clone());
    let server = start_server(store, |config, _| {
        config.set_rate(RateConfig::default());
    })
    .await;
    let mut config = client_config(&server);
    config.impairment = Some(Impairment::symmetric(LinkProfile {
        delay: Duration::from_millis(15),
        jitter: Duration::from_millis(5),
        distribution: JitterDistribution::Normal,
        loss: 0.05,
        ..LinkProfile::default()
    }));
    let client = Client::connect(config).await.unwrap();
    // Both directions are delayed by ~15 ms, so the QUIC RTT reflects ~30 ms. Normal jitter
    // (σ = 5 ms) can bring the few handshake samples well below that (a bound of 20 ms failed
    // now and then); far above loopback (< 1 ms) is what shows the delay applies.
    assert!(
        client.rtt() >= Duration::from_millis(10),
        "rtt {:?}",
        client.rtt()
    );

    let report = fetch(&client, &ObjectId::Name("file".into()), Output::Memory).await;
    assert_eq!(report.verification, Verification::Sha256);
    assert_eq!(report.data.unwrap(), data);
    // A fetch needs at least one request/response round trip plus data delivery.
    assert!(report.elapsed >= Duration::from_millis(30));

    let (downlink, uplink) = client.emulation_stats().expect("emulation active");
    assert!(downlink.offered > report.source_symbols);
    assert!(downlink.lost > 0 && uplink.offered > 0);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bottleneck_limits_goodput() {
    let server = start_server(ObjectStore::new(None).unwrap(), |config, _| {
        config.set_rate(RateConfig::default());
    })
    .await;
    let mut config = client_config(&server);
    let link_rate = 80_000_000;
    config.impairment = Some(Impairment::downlink(LinkProfile {
        delay: Duration::from_millis(10),
        rate_bps: Some(link_rate),
        queue_limit: 200,
        ..LinkProfile::default()
    }));
    let client = Client::connect(config).await.unwrap();
    let report = fetch(
        &client,
        &ObjectId::Random {
            seed: 21,
            size: 4 << 20,
        },
        Output::Discard,
    )
    .await;
    assert_eq!(report.verification, Verification::RandomStream);
    assert!(
        report.goodput_bps() < link_rate as f64,
        "goodput {} exceeds the emulated bottleneck",
        report.goodput_bps()
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burst_loss_and_correlated_jitter() {
    let server = start_server(ObjectStore::new(None).unwrap(), |config, _| {
        config.set_rate(RateConfig::default());
    })
    .await;
    let mut config = client_config(&server);
    config.impairment = Some(Impairment::symmetric(LinkProfile {
        delay: Duration::from_millis(10),
        jitter: Duration::from_millis(5),
        jitter_correlation: Some(Duration::from_millis(20)),
        loss: 0.03,
        loss_burst: Some(BurstLength::Time(Duration::from_millis(5))),
        ..LinkProfile::default()
    }));
    let client = Client::connect(config).await.unwrap();
    let report = fetch(
        &client,
        &ObjectId::Random {
            seed: 31,
            size: 3 << 20,
        },
        Output::Discard,
    )
    .await;
    assert_eq!(report.verification, Verification::RandomStream);
    let (downlink, _) = client.emulation_stats().expect("emulation active");
    // Smoothly varying delay: little or no reordering despite ±5 ms of jitter.
    assert!(
        downlink.max_reorder < Duration::from_millis(2),
        "reordered by up to {:?}",
        downlink.max_reorder
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn encoder_eviction_and_rebuild_under_loss() {
    // A tiny encoder budget forces waiting blocks to give up their encoders, so top-ups need
    // rebuilt encoders; small blocks make many top-ups.
    let server = start_server(ObjectStore::new(None).unwrap(), |config, _| {
        config.sender.max_encoded_blocks = 4;
        config.sender.interleave_blocks = 2;
        config.sender.window_blocks = 64;
    })
    .await;
    let mut config = client_config(&server);
    config.impairment = Some(Impairment::symmetric(LinkProfile {
        delay: Duration::from_millis(5),
        loss: 0.1,
        ..LinkProfile::default()
    }));
    let client = Client::connect(config).await.unwrap();
    let options = FetchOptions {
        block_symbols: Some(64),
        ..FetchOptions::default()
    };
    let object = ObjectId::Random {
        seed: 41,
        size: 3 << 20,
    };
    let report = tokio::time::timeout(TIMEOUT, client.fetch(&object, Output::Discard, &options))
        .await
        .unwrap()
        .unwrap();
    assert!(report.blocks > 30);
    assert_eq!(report.verification, Verification::RandomStream);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sending_pauses_until_the_receiver_confirms_the_transfer() {
    // With a pre-feedback limit of 50 packets the sender must stop after 50 packets of each
    // transfer and resume once the client's first feedback arrives.
    let server = start_server(ObjectStore::new(None).unwrap(), |config, _| {
        config.sender.pre_feedback_packets = 50;
    })
    .await;
    let mut config = client_config(&server);
    config.impairment = Some(Impairment::symmetric(LinkProfile {
        delay: Duration::from_millis(10),
        ..LinkProfile::default()
    }));
    let client = Client::connect(config).await.unwrap();
    for seed in 0..3 {
        let report = fetch(
            &client,
            &ObjectId::Random {
                seed,
                size: 2 << 20,
            },
            Output::Discard,
        )
        .await;
        assert_eq!(report.verification, Verification::RandomStream);
    }
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_honors_the_clients_early_packet_limit() {
    // The server keeps its default limit; the client advertises a buffer of 50 packets, so the
    // sender must pause each 2 MiB transfer (~1550 packets) until the first feedback.
    let server = start_server(ObjectStore::new(None).unwrap(), |_, _| {}).await;
    let mut config = client_config(&server);
    config.early_packets = 50;
    config.impairment = Some(Impairment::symmetric(LinkProfile {
        delay: Duration::from_millis(10),
        ..LinkProfile::default()
    }));
    let client = Client::connect(config).await.unwrap();
    for seed in 0..2 {
        let report = fetch(
            &client,
            &ObjectId::Random {
                seed,
                size: 2 << 20,
            },
            Output::Discard,
        )
        .await;
        assert_eq!(report.verification, Verification::RandomStream);
    }
    client.close().await;
}

/// Server at 100 Mbit/s and a client with 5 ms one-way delay, for the outage tests.
async fn outage_setup(
    feedback_timeout: Option<Duration>,
    configure_client: impl FnOnce(&mut ClientConfig),
) -> (TestServer, Client) {
    let server = start_server(ObjectStore::new(None).unwrap(), |config, _| {
        config.set_rate(RateConfig::fixed(100_000_000));
        if let Some(timeout) = feedback_timeout {
            config.sender.feedback_timeout = timeout;
        }
    })
    .await;
    let mut config = client_config(&server);
    config.impairment = Some(Impairment::symmetric(LinkProfile {
        delay: Duration::from_millis(5),
        ..LinkProfile::default()
    }));
    configure_client(&mut config);
    let client = Client::connect(config).await.unwrap();
    (server, client)
}

/// 64 MiB, about 5.4 s at 100 Mbit/s.
const OUTAGE_OBJECT: ObjectId = ObjectId::Random {
    seed: 7,
    size: 64 << 20,
};

/// Waits until data flows (2000 datagrams through the emulated downlink), so outages start
/// mid-transfer however long the first blocks take to encode on a loaded machine.
async fn wait_for_data(path: &EmulatedPath) {
    while path.downlink.lock().unwrap().stats().offered < 2000 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Blocks of 256 symbols: test builds take seconds to compute raptorq's encoding plan for the
/// default 1024 (once per block size, but by every encoder started before the first finishes).
/// The window of 128 such blocks still holds ~3.5 s of sending at 100 Mbit/s.
fn outage_options() -> FetchOptions {
    FetchOptions {
        block_symbols: Some(256),
        ..FetchOptions::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sending_pauses_during_an_uplink_outage_and_resumes() {
    // Without feedback the sender must stop after about a second instead of sending its whole
    // window blind, and continue once feedback arrives again.
    let (_server, client) = outage_setup(None, |_| {}).await;
    let path = client.emulated_path().unwrap();
    let control = async {
        wait_for_data(path).await;
        path.uplink.lock().unwrap().set_blackout(true);
        tokio::time::sleep(Duration::from_millis(1300)).await;
        let before = path.downlink.lock().unwrap().stats().offered;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let during = path.downlink.lock().unwrap().stats().offered - before;
        path.uplink.lock().unwrap().set_blackout(false);
        during
    };
    let (object, options) = (OUTAGE_OBJECT, outage_options());
    let (report, sent_while_paused) = tokio::join!(
        tokio::time::timeout(TIMEOUT, client.fetch(&object, Output::Discard, &options)),
        control
    );
    let report = report.expect("fetch timed out").expect("fetch failed");
    assert_eq!(report.verification, Verification::RandomStream);
    // Sending blind for these 0.5 s would be ~4500 data packets at 100 Mbit/s; QUIC
    // retransmissions and keepalives are a handful.
    assert!(
        sent_while_paused < 300,
        "{sent_while_paused} datagrams sent while feedback was cut off"
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_gives_up_when_feedback_stops() {
    let (_server, client) = outage_setup(Some(Duration::from_secs(2)), |_| {}).await;
    let path = client.emulated_path().unwrap();
    let (object, options) = (OUTAGE_OBJECT, outage_options());
    let fetch = client.fetch(&object, Output::Discard, &options);
    let control = async {
        wait_for_data(path).await;
        path.uplink.lock().unwrap().set_blackout(true);
    };
    let (result, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(20), fetch),
        control
    );
    let error = result.expect("the server did not give up").unwrap_err();
    assert!(
        format!("{error:#}").contains("no feedback from the client for 2s"),
        "{error:#}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_gives_up_when_no_data_arrives() {
    // The downlink dies while the client's feedback still arrives, showing no progress: the
    // server gives up after its timeout and reports it once the downlink works again.
    let (_server, client) = outage_setup(Some(Duration::from_secs(2)), |_| {}).await;
    let path = client.emulated_path().unwrap();
    let (object, options) = (OUTAGE_OBJECT, outage_options());
    let fetch = client.fetch(&object, Output::Discard, &options);
    let control = async {
        wait_for_data(path).await;
        path.downlink.lock().unwrap().set_blackout(true);
        tokio::time::sleep(Duration::from_secs(4)).await;
        path.downlink.lock().unwrap().set_blackout(false);
    };
    let (result, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(20), fetch),
        control
    );
    let error = result.expect("the server did not give up").unwrap_err();
    assert!(
        format!("{error:#}").contains("no data arriving at the client for 2s"),
        "{error:#}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_gives_up_when_no_data_arrives() {
    let (_server, client) = outage_setup(None, |config| {
        config.stall_timeout = Duration::from_secs(1);
    })
    .await;
    let path = client.emulated_path().unwrap();
    let (object, options) = (OUTAGE_OBJECT, outage_options());
    let fetch = client.fetch(&object, Output::Discard, &options);
    let control = async {
        wait_for_data(path).await;
        path.downlink.lock().unwrap().set_blackout(true);
    };
    let (result, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(10), fetch),
        control
    );
    let error = result.expect("the client did not give up").unwrap_err();
    assert!(
        format!("{error:#}").contains("no data from the server for 1s"),
        "{error:#}"
    );
}
