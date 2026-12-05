//! Research benchmark helpers for QBC-HBS parameter studies.
//!
//! These helpers measure the local Rust implementation and derive the
//! size / hash-count / calldata-cost figures researchers need when
//! comparing tree heights. They are measurement tools, not security
//! claims: timings depend on the host, and gas estimates use the
//! EIP-2028 calldata schedule (4 gas per zero byte, 16 per non-zero
//! byte) as an approximation that must be re-measured on the target
//! chain before any production decision.

use std::hint::black_box;
use std::time::Instant;

use crate::hbs::{CHAIN_COUNT, CHAIN_STEPS};
use crate::{verify_hbs, QbcHbsKeyPair, QbcHbsSigner};

/// Timing summary for one measured operation.
#[derive(Debug, Clone, PartialEq)]
pub struct BenchReport {
    pub label: String,
    pub iterations: usize,
    pub total_ns: u128,
}

impl BenchReport {
    pub fn per_op_ns(&self) -> f64 {
        if self.iterations == 0 {
            return 0.0;
        }
        self.total_ns as f64 / self.iterations as f64
    }

    pub fn ops_per_second(&self) -> f64 {
        let per_op = self.per_op_ns();
        if per_op == 0.0 {
            return 0.0;
        }
        1_000_000_000.0 / per_op
    }

    pub fn to_table_row(&self) -> String {
        format!(
            "{:<28} iterations={:<6} per_op={:>12.0}ns ops_per_sec={:>12.1}",
            self.label,
            self.iterations,
            self.per_op_ns(),
            self.ops_per_second()
        )
    }
}

/// Measure `operation` over `iterations` runs. The return value is passed
/// through `black_box` so the optimizer cannot delete the work.
pub fn measure<T, F: FnMut() -> T>(
    label: &str,
    iterations: usize,
    mut operation: F,
) -> BenchReport {
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(operation());
    }
    BenchReport {
        label: label.to_string(),
        iterations,
        total_ns: start.elapsed().as_nanos(),
    }
}

/// Exact QBC-HBS v2 signature size in bytes for a tree height:
/// leaf index word + randomizer word + 67 revealed chain values + path
/// offset word + path length word + `height` Merkle siblings.
pub fn signature_size_bytes(height: u8) -> usize {
    (1 + 1 + CHAIN_COUNT + 1) * 32 + 32 + height as usize * 32
}

/// Public key size: ABI `(uint8 version, uint8 height, bytes32
/// key_identifier, bytes32 root)`.
pub fn public_key_size_bytes() -> usize {
    4 * 32
}

/// Number of leaves in a tree of the given height.
pub fn leaf_count(height: u8) -> usize {
    1usize << height
}

/// Hash evaluations a verifier performs: one message hash, completing
/// 67 chains, one leaf hash, and `height` Merkle node hashes. Returns
/// `(worst_case, expected)` where expected assumes uniform message-hash
/// nibbles (average remaining chain length 7.5 steps).
pub fn verify_hash_count(height: u8) -> (usize, f64) {
    let worst = CHAIN_COUNT * CHAIN_STEPS as usize + 2 + height as usize;
    let expected = CHAIN_COUNT as f64 * (CHAIN_STEPS as f64 / 2.0) + 2.0 + height as f64;
    (worst, expected)
}

/// Hash evaluations to build every leaf commitment for a tree.
/// Key generation is exponential in height; this figure is the reason
/// interactive heights must stay modest.
pub fn keygen_hash_count(height: u8) -> usize {
    leaf_count(height) * (CHAIN_COUNT * CHAIN_STEPS as usize + 1)
        + leaf_count(height).saturating_sub(1)
}

/// Approximate calldata gas under the EIP-2028 schedule.
pub fn calldata_gas_estimate(data: &[u8]) -> u64 {
    data.iter()
        .map(|byte| if *byte == 0 { 4 } else { 16 })
        .sum()
}

/// One row of a parameter study for a tree height.
#[derive(Debug, Clone, PartialEq)]
pub struct ParameterRow {
    pub height: u8,
    pub leaves: usize,
    pub signature_bytes: usize,
    pub verify_hashes_worst: usize,
    pub verify_hashes_expected: f64,
    pub keygen_hashes: usize,
}

impl ParameterRow {
    pub fn for_height(height: u8) -> Self {
        let (worst, expected) = verify_hash_count(height);
        Self {
            height,
            leaves: leaf_count(height),
            signature_bytes: signature_size_bytes(height),
            verify_hashes_worst: worst,
            verify_hashes_expected: expected,
            keygen_hashes: keygen_hash_count(height),
        }
    }

    pub fn to_table_row(&self) -> String {
        format!(
            "height={:<3} leaves={:<7} signature={}B verify_hashes_worst={} verify_hashes_expected={:.1} keygen_hashes={}",
            self.height,
            self.leaves,
            self.signature_bytes,
            self.verify_hashes_worst,
            self.verify_hashes_expected,
            self.keygen_hashes
        )
    }
}

/// Parameter rows for a height range, for research tables.
pub fn parameter_table(heights: &[u8]) -> Vec<ParameterRow> {
    heights
        .iter()
        .map(|h| ParameterRow::for_height(*h))
        .collect()
}

/// Measured keygen/sign/verify timings for one height.
///
/// `iterations` sign/verify rounds are capped at the leaf count because
/// each signature burns a leaf. Returns an error string for invalid
/// heights instead of panicking.
pub fn benchmark_hbs(
    seed: [u8; 32],
    height: u8,
    iterations: usize,
) -> Result<Vec<BenchReport>, &'static str> {
    let keygen = measure("hbs_keygen", 1, || {
        QbcHbsKeyPair::from_seed_and_identifier(seed, [0x5b; 32], height).map(|kp| kp.root())
    });
    let keypair = QbcHbsKeyPair::from_seed_and_identifier(seed, [0x5b; 32], height)?;
    let public_key = keypair.public_key();
    let rounds = iterations.min(keypair.leaf_count()).max(1);
    let digest = crate::keccak256(b"qbc benchmark digest");
    let mut signer = QbcHbsSigner::new(keypair);
    let mut signatures = Vec::with_capacity(rounds);
    let sign = measure("hbs_sign", rounds, || {
        let signature = signer.sign_next(&digest).expect("leaf available");
        signatures.push(signature.clone());
        signature
    });
    let mut index = 0usize;
    let verify = measure("hbs_verify", rounds, || {
        let signature = &signatures[index % signatures.len()];
        index += 1;
        verify_hbs(&public_key, &digest, signature)
    });
    Ok(vec![keygen, sign, verify])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_and_hash_figures_are_exact() {
        // (1 + 1 + 67 + 1) * 32 + 32 + height * 32
        assert_eq!(signature_size_bytes(0), 2272);
        assert_eq!(signature_size_bytes(2), 2336);
        assert_eq!(signature_size_bytes(10), 2592);
        assert_eq!(public_key_size_bytes(), 128);
        assert_eq!(leaf_count(10), 1024);
        let (worst, expected) = verify_hash_count(10);
        assert_eq!(worst, 67 * 15 + 2 + 10);
        assert!((expected - (67.0 * 7.5 + 12.0)).abs() < f64::EPSILON);
        assert_eq!(calldata_gas_estimate(&[0, 1, 0, 255]), 4 + 16 + 4 + 16);
    }

    #[test]
    fn parameter_table_rows() {
        let rows = parameter_table(&[2, 4, 8]);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2].leaves, 256);
        assert!(rows[0].to_table_row().contains("height=2"));
    }

    #[test]
    fn benchmark_runs_and_reports() {
        let reports = benchmark_hbs([5u8; 32], 2, 4).unwrap();
        assert_eq!(reports.len(), 3);
        assert_eq!(reports[1].iterations, 4);
        assert!(reports[2].per_op_ns() > 0.0);
        assert!(benchmark_hbs([5u8; 32], 0, 1).is_err());
    }
}
