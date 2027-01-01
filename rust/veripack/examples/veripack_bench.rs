//! Reproducible microbenchmark for `nfoldx/veripack` canonical wire codec,
//! `hash_tree_root`, and `RedactedMultiproof` selective disclosure (Gates B1-B2).
//!
//! Run with: `cargo run --release --manifest-path rust/Cargo.toml --features field-proofs --example veripack_bench`

use std::time::Instant;
use veripack::{
    build_redacted_multiproof, verify_redacted_multiproof, Chunk, VeriPack,
};

#[derive(Debug, Clone, PartialEq, Eq, VeriPack)]
struct BenchRecord {
    version: u32,
    subject_hash: Chunk,
    payload_hash: Chunk,
    pre_root: Chunk,
    post_root: Chunk,
    amount: u128,
    fee_bps: u16,
    active: bool,
}

fn main() {
    let rec = BenchRecord {
        version: 1,
        subject_hash: [0x11; 32],
        payload_hash: [0x22; 32],
        pre_root: [0x33; 32],
        post_root: [0x44; 32],
        amount: 99_500_000_000u128,
        fee_bps: 300,
        active: true,
    };

    let iters: usize = 50_000;

    let t0 = Instant::now();
    let mut wire_len = 0usize;
    for _ in 0..iters {
        let bytes = rec.to_veripack_bytes();
        wire_len = bytes.len();
        let decoded = BenchRecord::from_veripack_bytes(&bytes).unwrap();
        std::hint::black_box(decoded);
    }
    let encode_decode_ns = t0.elapsed().as_nanos() as f64 / iters as f64;

    let t1 = Instant::now();
    let mut root = [0u8; 32];
    for _ in 0..iters {
        root = rec.hash_tree_root();
        std::hint::black_box(root);
    }
    let root_us = (t1.elapsed().as_nanos() as f64 / iters as f64) / 1000.0;

    let chunks = [
        rec.version.hash_tree_root(),
        rec.subject_hash.hash_tree_root(),
        rec.payload_hash.hash_tree_root(),
        rec.pre_root.hash_tree_root(),
        rec.post_root.hash_tree_root(),
        rec.amount.hash_tree_root(),
        rec.fee_bps.hash_tree_root(),
        rec.active.hash_tree_root(),
    ];
    // Prove 3 fields (amount, fee_bps, active) while redacting the 4 private 32-byte commitments
    let mproof = build_redacted_multiproof(&chunks, &[5, 6, 7]).unwrap();
    let proof_bytes = (mproof.revealed.len() + mproof.redacted_siblings.len()) * 36;

    let t2 = Instant::now();
    for _ in 0..iters {
        let ok = verify_redacted_multiproof(&mproof, &root);
        debug_assert!(ok);
        std::hint::black_box(ok);
    }
    let verify_us = (t2.elapsed().as_nanos() as f64 / iters as f64) / 1000.0;

    println!(
        "veripack_bench: wire_bytes={wire_len} encode+decode={encode_decode_ns:.1}ns hash_tree_root={root_us:.3}us multiproof_revealed={} multiproof_siblings={} multiproof_bytes={proof_bytes} verify_multiproof={verify_us:.3}us",
        mproof.revealed.len(),
        mproof.redacted_siblings.len(),
    );
}
