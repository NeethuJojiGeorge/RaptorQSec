//! Diagnostics: decoding cost and failure rate at exactly K received symbols, with the repair
//! ESIs the sender uses with the keyed permutation (random in the repair space) and without it
//! (`--insecure-no-permutation`: consecutive from K). Ignored by default:
//!
//! `cargo test --release -p transport --test decode_order -- --ignored --nocapture`

use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use raptorq::{
    EncodingPacket, ObjectTransmissionInformation, PayloadId, SourceBlockDecoder,
    SourceBlockEncoder,
};
use transport::crypto::{
    AeadAlgorithm, DEFAULT_ROUNDS, Direction, FeistelPrp, SessionSecrets, SymbolOrder,
};

const SYMBOL_SIZE: u16 = 1352;
const K: u32 = 1024;
const TRIALS: usize = 200;

#[derive(Default)]
struct Outcome {
    first_attempt: Duration,
    failures_at_k: usize,
    extra_symbols: usize,
}

/// Sends a block's symbols in `esis` order through independent loss `loss` and decodes as the
/// client does: at exactly K received symbols, then once more per additional symbol.
fn trial(
    encoder: &SourceBlockEncoder,
    oti: &ObjectTransmissionInformation,
    esis: &[u32],
    lost: &[bool],
) -> (Duration, bool, usize) {
    let symbol = |esi: u32| {
        let mut data = vec![0u8; usize::from(SYMBOL_SIZE)];
        encoder.encode_symbol_into(esi, &mut data);
        EncodingPacket::new(PayloadId::new(0, esi), data)
    };
    let mut received = esis
        .iter()
        .zip(lost)
        .filter(|&(_, &lost)| !lost)
        .map(|(&esi, _)| esi);
    let mut decoder = SourceBlockDecoder::new(0, oti, u64::from(K) * u64::from(SYMBOL_SIZE));
    let first: Vec<EncodingPacket> = received.by_ref().take(K as usize).map(symbol).collect();
    assert_eq!(first.len(), K as usize, "not enough symbols sent");
    let start = Instant::now();
    let decoded = decoder.decode(first).is_some();
    let elapsed = start.elapsed();
    if decoded {
        return (elapsed, false, 0);
    }
    let mut extra = 0;
    for esi in received {
        extra += 1;
        if decoder.decode(std::iter::once(symbol(esi))).is_some() {
            return (elapsed, true, extra);
        }
    }
    panic!("block did not decode");
}

#[test]
#[ignore]
fn decoding_cost_by_repair_esi_order() {
    let oti = ObjectTransmissionInformation::new(0, SYMBOL_SIZE, 0, 1, 1);
    let data: Vec<u8> = (0..K as usize * usize::from(SYMBOL_SIZE))
        .map(|i| (i.wrapping_mul(7) ^ (i >> 5)) as u8)
        .collect();
    let encoder = SourceBlockEncoder::new(0, &oti, &data);
    let secrets = SessionSecrets::new(&[7; 32], AeadAlgorithm::Aes256Gcm);
    let prp = FeistelPrp::new(
        &secrets.permutation_key(Direction::ServerToClient),
        DEFAULT_ROUNDS,
    );

    for loss in [0.02, 0.1, 0.3] {
        // Enough symbols for K received plus failures.
        let sent = (f64::from(K) / (1.0 - loss) * 1.3) as usize + 64;
        let mut outcomes = [Outcome::default(), Outcome::default()];
        let mut rng = StdRng::seed_from_u64(42);
        for block in 0..TRIALS as u32 {
            // Same losses (by transmission position) for both orders.
            let lost: Vec<bool> = (0..sent).map(|_| rng.random_bool(loss)).collect();
            let order = SymbolOrder::new(1, block, K);
            let consecutive: Vec<u32> = (0..sent as u32).collect();
            let mut permuted: Vec<u32> = (0..sent as u64).map(|seq| order.esi(&prp, seq)).collect();
            // The receiver stores source symbols by ESI, so only the repair ESIs matter; keep
            // the source part in natural order to compare exactly that.
            permuted[..K as usize].sort_unstable();
            for (outcome, esis) in outcomes.iter_mut().zip([&consecutive, &permuted]) {
                let (time, failed, extra) = trial(&encoder, &oti, esis, &lost);
                outcome.first_attempt += time;
                outcome.failures_at_k += usize::from(failed);
                outcome.extra_symbols += extra;
            }
        }
        for (name, outcome) in ["consecutive", "permuted"].iter().zip(&outcomes) {
            println!(
                "loss {:>4.0}%  repair ESIs {name:<11}  decode at K: {:>6.2} ms mean, \
                 {:>3}/{TRIALS} failed, {} extra symbols in total",
                loss * 100.0,
                outcome.first_attempt.as_secs_f64() * 1e3 / TRIALS as f64,
                outcome.failures_at_k,
                outcome.extra_symbols,
            );
        }
    }
}
