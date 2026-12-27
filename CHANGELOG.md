# Changelog

## 0.1.0 (Initial Release)

### Stable
- `veripack` and `veripack-derive` crates (`no_std + alloc`, zero async) implementing `veripack.schema.v1` canonical wire encoding and SHA-256 `hash_tree_root`.
- `@nfoldx/veripack` zero-dependency ESM TypeScript/JavaScript package with bit-for-bit parity against Rust golden vectors.
- Compile-time rejection of `f32`/`f64` in `#[derive(VeriPack)]` and fixed-point decimal/basis-point helpers (`FixedDecimal`, `UFixed`, `Bps`).

### Feature-Gated / Experimental
- `field-proofs` feature: generalized-index field-inclusion proofs (`FieldInclusionProof`, `build_field_inclusion_proof`, `verify_field_inclusion_proof`).
- `canonical-float` feature: reserved opt-in feature flag.
- C++ (`cpp/`) and Solidity (`solidity/`) headers remain reference stubs and are not published in v0.1.0.
