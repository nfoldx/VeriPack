# VeriPack (`nfoldx/VeriPack`)

[![crates.io](https://img.shields.io/crates/v/veripack)](https://crates.io/crates/veripack)
[![docs.rs](https://img.shields.io/docsrs/veripack)](https://docs.rs/veripack)
[![npm](https://img.shields.io/npm/v/@nfoldx/veripack?label=%40nfoldx%2Fveripack)](https://www.npmjs.com/package/@nfoldx/veripack)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

**VeriPack** (`veripack.schema.v1`) is `nfoldx`'s Verifiable Core canonical, float-free, SSZ-style Merkleizable wire and storage codec replacing legacy `Fracpack` / `psio` across Muabase.

## Install

```bash
# Rust (no_std + alloc, includes #[derive(VeriPack)] by default)
cargo add veripack

# TypeScript / Node.js (zero dependencies, byte-for-byte parity with Rust)
npm install @nfoldx/veripack
```

## Architectural Intent & Design Invariants

- **100% Hermetic (`no_std + alloc`, zero async):** Depends only on `sha2` (plus optional `veripack-derive`). Zero coupling to `psibase`, `psio`, `veritrie`, or `verivm`.
- **Strict 1:1 Canonical Decoding:** Decoders reject trailing bytes, truncated inputs, non-canonical `bool` values (`!= 0 && != 1`), invalid UTF-8, invalid union tags, out-of-bounds lengths, and non-canonical map key order.
- **Float-Free by Construction:** Supports fixed ints (`u8`–`u128`, `i8`–`i128`), `bool`, `[u8; N]`, length-prefixed `ByteList`/`String`/`Vec<T>`, sorted `BTreeMap<K, V>`, structs, and tagged enums. **`#[derive(VeriPack)]` compile-time rejects `f32` and `f64`** (witnessed by `compile_fail` doctests in `rust/veripack/src/lib.rs`).
- **32-Byte Chunked SHA-256 Merkleization:** Every type computes a deterministic `hash_tree_root` with generalized-index field-inclusion proofs (`build_field_inclusion_proof` / `verify_field_inclusion_proof`).
- **Scoped npm Package:** Published as `@nfoldx/veripack` (avoiding unscoped npm `veripack` collisions) with zero runtime dependencies and bit-for-bit parity against Rust.

## Repository Layout

```text
veripack/
├── README.md                           # Overview, decisions, and verification commands
├── SPEC.md                             # Wire + SHA-256 Merkleization + valueRedacted spec
├── GATES.md                            # Promotion gates B1–B4
├── conformance/vectors/veripack-v1.json # Cross-language golden vectors (Rust + TS)
├── rust/
│   ├── veripack/                       # no_std+alloc codec, Merkleizer, field proofs, conformance tests
│   └── veripack-derive/                # #[derive(VeriPack)] proc-macro rejecting f32/f64
├── ts/                                 # Zero-dependency @nfoldx/veripack ESM + .d.ts + conformance tests
├── cpp/                                # C++20 reference header
└── solidity/                           # EVM 0x02 SHA-256 precompile verifier interface
```

## Verification

```bash
cargo test --manifest-path rust/Cargo.toml
node --test ts/test/conformance.test.mjs
```

---

Part of the [**nFold Labs**](https://github.com/nfoldx) Verifiable Core alongside [`VeriVM`](https://github.com/nfoldx/VeriVM), [`VeriTrie`](https://github.com/nfoldx/VeriTrie), and [`muabase`](https://github.com/nfoldx/muabase).
