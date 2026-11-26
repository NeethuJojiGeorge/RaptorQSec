//! Microbenchmarks of the per-packet work on the data path: the packet AEAD and the keyed ESI
//! permutation, with RaptorQ coding as the reference they compete with for the sender and
//! receive threads. Default data packets: 1352-byte symbols, 1397-byte UDP payloads, K = the
//! default block size (`DEFAULT_BLOCK_SYMBOLS`).
//!
//! `cargo bench -p transport --bench crypto`

use std::hint::black_box;
use std::sync::Arc;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use raptorq::{
    EncodingPacket, ObjectTransmissionInformation, PayloadId, SourceBlockDecoder,
    SourceBlockEncoder,
};
use transport::crypto::{
    AeadAlgorithm, DEFAULT_ROUNDS, Direction, FeistelPrp, KeyRing, SessionSecrets, SymbolOrder,
};
use transport::wire::packet::{Header, PacketType, data_packet_len, open_packet, seal_packet};

const SYMBOL_SIZE: u16 = 1352;
const K: u32 = transport::layout::DEFAULT_BLOCK_SYMBOLS;

fn header(packet_number: u64) -> Header {
    Header {
        packet_type: PacketType::Data,
        session_id: 1,
        packet_number,
    }
}

/// Sealing (sender thread) and opening (client receive thread) one data packet.
fn packet_aead(c: &mut Criterion) {
    let len = data_packet_len(SYMBOL_SIZE);
    let mut group = c.benchmark_group("packet");
    group.throughput(Throughput::Bytes(len as u64));
    for aead in [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::Aes256Gcm] {
        let secrets = Arc::new(SessionSecrets::new(&[7; 32], aead));

        let mut keys = KeyRing::new(secrets.clone(), Direction::ServerToClient);
        let mut packet = vec![0x5a; len];
        let mut packet_number = 0u64;
        group.bench_function(format!("seal {aead}"), |b| {
            b.iter(|| {
                packet_number += 1;
                seal_packet(&mut keys, &header(packet_number), black_box(&mut packet));
            })
        });

        let mut sender = KeyRing::new(secrets.clone(), Direction::ServerToClient);
        let mut receiver = KeyRing::new(secrets, Direction::ServerToClient);
        let mut sealed = vec![0x5a; len];
        seal_packet(&mut sender, &header(1), &mut sealed);
        group.bench_function(format!("open {aead}"), |b| {
            b.iter_batched_ref(
                || sealed.clone(),
                |datagram| assert!(open_packet(&mut receiver, &header(1), datagram).is_some()),
                BatchSize::SmallInput,
            )
        });
    }
    group.finish();
}

/// ESIs of the keyed transmission order, as the sender computes them (batches of 32).
fn esi_permutation(c: &mut Criterion) {
    let secrets = SessionSecrets::new(&[7; 32], AeadAlgorithm::Aes256Gcm);
    let prp = FeistelPrp::new(
        &secrets.permutation_key(Direction::ServerToClient),
        DEFAULT_ROUNDS,
    );
    let order = SymbolOrder::new(1, 2, K);
    let mut group = c.benchmark_group("esi");
    let mut out = [0u32; 32];

    group.throughput(Throughput::Elements(out.len() as u64));
    let mut seq = 0u64;
    group.bench_function("source batch of 32", |b| {
        b.iter(|| {
            order.fill(&prp, black_box(seq), &mut out);
            seq = (seq + 32) % u64::from(K - 32);
        })
    });
    let mut seq = u64::from(K);
    group.bench_function("repair batch of 32", |b| {
        b.iter(|| {
            order.fill(&prp, black_box(seq), &mut out);
            seq += 32;
        })
    });

    group.throughput(Throughput::Elements(1));
    let mut seq = 0u64;
    group.bench_function("single source esi", |b| {
        b.iter(|| {
            seq = (seq + 1) % u64::from(K);
            order.esi(&prp, black_box(seq))
        })
    });
    group.finish();
}

/// RaptorQ coding per symbol, for comparison: what the sender and client do besides the
/// cryptography.
fn coding(c: &mut Criterion) {
    let oti = ObjectTransmissionInformation::new(0, SYMBOL_SIZE, 0, 1, 1);
    let symbol = usize::from(SYMBOL_SIZE);
    let data: Vec<u8> = (0..K as usize * symbol)
        .map(|i| (i.wrapping_mul(7) ^ (i >> 5)) as u8)
        .collect();
    let encoder = SourceBlockEncoder::new(0, &oti, &data);
    let mut group = c.benchmark_group("coding");

    // Per block, reported per source symbol (the encoding plan is cached after the first).
    group.throughput(Throughput::Elements(u64::from(K)));
    group.bench_function("encoder setup per block", |b| {
        b.iter(|| SourceBlockEncoder::new(0, &oti, black_box(&data)))
    });

    group.throughput(Throughput::Elements(1));
    let mut buf = vec![0u8; symbol];
    let mut esi = 0u32;
    group.bench_function("encode source symbol", |b| {
        b.iter(|| {
            esi = (esi + 1) % K;
            encoder.encode_symbol_into(black_box(esi), &mut buf);
        })
    });
    let mut esi = K;
    group.bench_function("encode repair symbol", |b| {
        b.iter(|| {
            esi += 1;
            encoder.encode_symbol_into(black_box(esi), &mut buf);
        })
    });

    // Decoding one block from K + 2 symbols, 10% of them repair (as at 10% loss).
    let packet = |esi: u32| {
        let mut symbol_data = vec![0u8; symbol];
        encoder.encode_symbol_into(esi, &mut symbol_data);
        EncodingPacket::new(PayloadId::new(0, esi), symbol_data)
    };
    let mut packets: Vec<EncodingPacket> = (0..K).filter(|esi| esi % 10 != 0).map(packet).collect();
    let missing = K as usize + 2 - packets.len();
    packets.extend((K..K + missing as u32).map(packet));
    let block_len = data.len() as u64;
    group.throughput(Throughput::Elements(u64::from(K)));
    group.bench_function("decode block, 10% repair", |b| {
        b.iter_batched(
            || packets.clone(),
            |packets| {
                let mut decoder = SourceBlockDecoder::new(0, &oti, block_len);
                assert!(decoder.decode(packets).is_some());
            },
            BatchSize::LargeInput,
        )
    });
    group.finish();
}

criterion_group!(benches, packet_aead, esi_permutation, coding);
criterion_main!(benches);
