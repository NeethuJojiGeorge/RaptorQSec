//! Checks of the `insecure-bench` switches (run with `--features insecure-bench`). The switches
//! are process-wide, so everything runs in one test, in its own test binary.
#![cfg(feature = "insecure-bench")]

use std::sync::Arc;
use std::time::Duration;

use transport::crypto::{
    AeadAlgorithm, DEFAULT_ROUNDS, Direction, FeistelPrp, KeyRing, SessionSecrets, SymbolOrder,
    insecure,
};
use transport::tls::generate_pki;
use transport::{
    Client, ClientConfig, FetchOptions, ObjectId, ObjectStore, Output, RateConfig, Server,
    ServerConfig, Verification,
};

/// Fetches a random object over loopback and checks it.
async fn fetch_once(seed: u64) {
    let pki = generate_pki(&["localhost".into()], "test-client").unwrap();
    let mut config = ServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        pki.server_chain().unwrap(),
        pki.server_key().unwrap(),
    );
    config.client_ca = Some(vec![pki.ca_cert().unwrap()]);
    config.set_rate(RateConfig::fixed(400_000_000));
    let server = Server::bind(config, Arc::new(ObjectStore::new(None).unwrap()))
        .await
        .unwrap();
    let address = server.local_addr().unwrap();
    let shutdown = server.shutdown_handle();
    tokio::spawn(server.run());
    let mut client_config = ClientConfig::new(address, "localhost", vec![pki.ca_cert().unwrap()]);
    client_config.identity = Some((pki.client_chain().unwrap(), pki.client_key().unwrap()));
    let client = Client::connect(client_config).await.unwrap();
    let object = ObjectId::Random {
        seed,
        size: 2 << 20,
    };
    let options = FetchOptions {
        block_symbols: Some(256),
        ..FetchOptions::default()
    };
    let report = tokio::time::timeout(
        Duration::from_secs(60),
        client.fetch(&object, Output::Discard, &options),
    )
    .await
    .expect("fetch timed out")
    .expect("fetch failed");
    assert_eq!(report.verification, Verification::RandomStream);
    client.close().await;
    shutdown.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switches_disable_what_they_claim_and_transfers_still_work() {
    let secrets = Arc::new(SessionSecrets::new(&[5; 32], AeadAlgorithm::Aes256Gcm));
    let prp = FeistelPrp::new(
        &secrets.permutation_key(Direction::ServerToClient),
        DEFAULT_ROUNDS,
    );
    let order = SymbolOrder::new(1, 2, 100);
    let body = |no_aead: bool| {
        insecure::configure(no_aead, false);
        let mut keys = KeyRing::new(secrets.clone(), Direction::ServerToClient);
        let mut body = vec![0x33u8; 64];
        let tag = keys.seal(1, b"header", &mut body);
        (body, tag)
    };

    // AEAD off: clear text and a zero tag; on: encrypted.
    let (clear, tag) = body(true);
    assert_eq!(clear, vec![0x33u8; 64]);
    assert_eq!(tag, [0u8; 16]);
    let (sealed, _) = body(false);
    assert_ne!(sealed, vec![0x33u8; 64]);

    // Permutation off: natural order, sources first, then repair; on: a different order.
    insecure::configure(false, true);
    let natural: Vec<u32> = (0..102).map(|seq| order.esi(&prp, seq)).collect();
    assert_eq!(natural, (0..102).collect::<Vec<u32>>());
    let mut batch = [0u32; 8];
    order.fill(&prp, 98, &mut batch);
    assert_eq!(batch, [98, 99, 100, 101, 102, 103, 104, 105]);
    insecure::configure(false, false);
    let permuted: Vec<u32> = (0..100).map(|seq| order.esi(&prp, seq)).collect();
    assert_ne!(permuted, (0..100).collect::<Vec<u32>>());

    // Transfers work in every combination.
    for (seed, (no_aead, no_permutation)) in
        [(false, false), (true, false), (false, true), (true, true)]
            .into_iter()
            .enumerate()
    {
        insecure::configure(no_aead, no_permutation);
        fetch_once(seed as u64).await;
    }
    insecure::configure(false, false);
}
