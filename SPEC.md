# VeriPack Specification (`veripack.schema.v1`)

VeriPack is the canonical serialization and Merkleization pillar of the [`nfoldx`](https://github.com/nfoldx) Verifiable Core. It defines a two-layer deterministic wire and SHA-256 Merkleization format (`veripack.schema.v1`) shared bit-for-bit across Rust (`no_std + alloc`), TypeScript (`@nfoldx/veripack`), C++20, and Solidity verifiers.

## 1. Type System & Numeric Invariants (`veripack.schema.v1`)

- **Supported Primitive Types:** `bool`, fixed-width little-endian integers (`u8`–`u128`, `i8`–`i128`), and fixed byte arrays (`[u8; N]`).
- **Forbidden Types:** **Zero `f32` / `f64` / IEEE-754 floating-point types.** `#[derive(VeriPack)]` rejects floats at compile time. Financial quantities, shares, basis points, and timestamps MUST use exact scaled integers (`u64` / `u128`).
- **Composite Types (Implemented in `v1`):**
  - `Struct` (ordered fixed/variable field sequence, canonical layout)
  - `ByteList` / `String` (length-prefixed `u32` little-endian + strict UTF-8 validation for `String`)
  - `Vec<T>` (length-prefixed homogeneous sequence)
  - `BTreeMap<K, V>` (length-prefixed key-value pairs in strictly ascending canonical key order)
  - Tagged `Enum` / `Option<T>` (`u8` discriminant tag + canonical variant payload)
- **Planned Schema Extensions (`v2` roadmap):**
  - `ProgressiveContainer(active_fields)` (EIP-7495) for forward-compatible schema evolution without invalidating existing `hash_tree_root` generalized indices.
  - `ProgressiveList[T]` (EIP-7916) for progressive-depth Merkleization of large unbounded lists.

## 2. Layer 1 — Strict Canonical Wire Encoding

Layer 1 encodes values into deterministic little-endian byte slices designed for zero-overhead reading inside `wasm32-unknown-unknown` and native Rust/C++20 hosts:

1. **Deterministic 1:1 Encoding:** Every logical value has exactly one valid byte representation.
2. **Strict Canonical Decoding:** Decoders MUST reject trailing bytes, truncated inputs, out-of-bounds lengths, non-canonical `bool` values (`!= 0 && != 1`), invalid UTF-8, invalid union tags, and non-canonical `BTreeMap` key order.
3. **Target Performance:** ≤ 1.1× `fracpack` decode latency (Gate B1) and ≤ +15 KiB Wasm binary delta per service (Gate B3).

## 3. Layer 2 — SHA-256 `hash_tree_root` & Field-Level `valueRedacted` Multiproofs

Layer 2 maps every Layer 1 value onto a canonical binary SHA-256 Merkle tree of 32-byte chunks:

1. **Chunking:** Basic values pack little-endian into 32-byte zero-padded chunks (`u128` occupies 16 bytes; two `u128`s pack into one 32-byte chunk in vectors/lists).
2. **EIP-7495 `ProgressiveContainer`:** Active fields are mixed with `active_fields` bitvector via `mix_in_active_fields(merkleize_progressive(chunks), active_fields)`. Adding new optional fields in future protocol versions preserves deterministic generalized indices for all existing fields.
3. **EIP-7916 `ProgressiveList`:** Chunks are grouped into progressively expanding subtrees (1, 4, 16, 64, ... chunks) mixed with element length, keeping proof depth logarithmic in *actual* length rather than theoretical max capacity.
4. **Private-Edge Field-Level `valueRedacted` Multiproofs:**
   - A prover can reveal a subset of fields (e.g., `tangibleRatioBps`, `solvencyStatus`, `intentHash`) while replacing private/sensitive fields with their 32-byte leaf chunk digest (`valueRedacted: true`).
   - Verifiers reconstruct the exact `hash_tree_root` from revealed field values + redacted 32-byte digests + generalized-index branch siblings using SHA-256 (`0x02` precompile on EVM, < 150k gas — Gate B4).
   - Zero PII ever enters Layer 2 commitments or on-chain verifiers.

## 4. Cross-Language Conformance

Every implementation (`rust/`, `cpp/`, `ts/`, `solidity/`) MUST pass 100% of the shared golden vectors under `conformance/vectors/` verifying bit-for-bit identical Layer 1 wire bytes, Layer 2 `hash_tree_root` digests, and `valueRedacted` multiproof verification.
