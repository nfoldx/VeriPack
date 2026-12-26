# VeriPack Specification (v0.1 — Hermetic Incubation)

VeriPack defines a two-layer deterministic serialization and Merkleization system combining standard SSZ with **EIP-7495 (`ProgressiveContainer`)** and **EIP-7916 (`ProgressiveList`)**.

## 1. Type System & Numeric Invariants

- **Supported Primitive Types:** `bool`, `uint8`, `uint16`, `uint32`, `uint64`, **`uint128` (native 16-byte little-endian)**, `uint256`, `ByteVector[N]`, `Bitvector[N]`, `Bitlist[N]`.
- **Forbidden Types:** **Zero `f32` / `f64` / IEEE-754 floating-point types.** Financial quantities, shares, basis points, and timestamps MUST use exact scaled integers (`u64` / `u128`).
- **Composite Types:**
  - `Container` (fixed field list, SSZ canonical layout)
  - `ProgressiveContainer(active_fields)` (EIP-7495: forward-compatible schema evolution without invalidating existing `hash_tree_root` commitments)
  - `Vector[T, N]` (fixed-length homogeneous sequence)
  - `List[T, N]` (bounded homogeneous sequence)
  - `ProgressiveList[T]` (EIP-7916: unbounded-capacity progressive subtree Merkleization without giant fixed-depth zero-hash padding)
  - `Union` / `Optional[T]`

## 2. Layer 1 — Compact Zero-Copy Wire & Column Projection

Layer 1 encodes values into deterministic little-endian byte slices designed for zero-copy reading inside `wasm32-unknown-unknown` and native C++20/Rust hosts:

1. **Fixed-size fields** reside inline at compile-time-known byte offsets, enabling O(1) column projection (`read_u128_at(buf, field_offset)`) without deserializing unrelated fields.
2. **Variable-size fields** store a 4-byte little-endian offset in the fixed section pointing into the heap section; consecutive offsets bound each slice in O(1).
3. **Strict Canonical Decoding:** Decoders MUST reject trailing bytes, non-monotonic offsets, out-of-range offsets, non-canonical `bool` values (`!= 0 && != 1`), and unset padding bits.
4. **Target Performance:** ≤ 1.1× `fracpack` decode latency (Gate B1) and ≤ +15 KiB Wasm binary delta per service (Gate B3).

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
