# VeriPack (`nfoldx/veripack`)

**VeriPack** is a hermetic, polyglot SSZ + EIP-7495 (`ProgressiveContainer`) + EIP-7916 (`ProgressiveList`) wire codec and SHA-256 Merkleizer engineered for deterministic Wasm services, zero-copy column projection, 3-Zone field-level `valueRedacted` selective-disclosure multiproofs, and EVM `0x02` SHA-256 precompile verification.

## Design Invariants

- **100% Hermetic:** Zero coupling to `psibase`, `psio`, `veritrie`, or `verivm`.
- **Two-Layer Separation:**
  - **Layer 1 (Wire & Column Projection):** Compact zero-copy bytes with O(1) fixed-field and offset-table projection.
  - **Layer 2 (Merkleizer & Multiproofs):** Canonical SHA-256 `hash_tree_root` and generalized-index multiproofs supporting field-level `valueRedacted` redaction.
- **Exact Integer Math Only:** Native little-endian `u128` (16 bytes) and fixed-width integers (`u8`..`u128`); **zero `f64` / IEEE-754 floats** anywhere in the type system or wire grammar.

## Repository Layout

```text
veripack/
├── README.md                  # Overview and build/test commands
├── SPEC.md                    # 2-layer wire + SHA-256 Merkleization + valueRedacted spec
├── GATES.md                   # Promotion gates B1–B4
├── rust/                      # Rust workspace (no_std-friendly core + wasm32 target)
├── cpp/                       # C++20 zero-copy header library
├── ts/                        # Zero-dependency TypeScript codec & proof verifier
├── solidity/                  # EVM 0x02 SHA-256 precompile multiproof verifier
└── conformance/vectors/       # Cross-language golden wire + hash_tree_root vectors
```

## Quick Verification

```bash
cargo test --manifest-path rust/Cargo.toml
```

See [`SPEC.md`](./SPEC.md) for the wire & Merkleization specification and [`GATES.md`](./GATES.md) for the B1–B4 promotion gates.
