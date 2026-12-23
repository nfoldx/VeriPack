# VeriPack Promotion Gates (B1–B4)

`nfoldx/veripack` remains in hermetic incubation until **all four gates (B1–B4)** pass across all target implementations (`rust/`, `cpp/`, `ts/`, `solidity/`) and shared golden vectors (`conformance/vectors/`). Existing `fracpack` ABIs in `muabase` remain untouched until every gate is verified green.

| Gate | Name | Quantitative Target | Verification Method | Status |
| :--- | :--- | :--- | :--- | :--- |
| **B1** | **Decode Latency Parity** | **≤ 1.1×** `fracpack` zero-copy decode latency on canonical Muabase service records & receipts | Criterion (Rust) + GoogleBench/C++20 benchmark comparing `veripack` vs. `fracpack` on identical payload corpus | Pending |
| **B2** | **Merkleization Throughput** | **< 5 µs** `hash_tree_root` latency on canonical Muabase state records / receipts | Native x86-64 & ARM64 microbenchmark over representative `ProgressiveContainer` & `ProgressiveList` fixtures | Pending |
| **B3** | **Wasm Code-Size Delta** | **≤ +15 KiB** compiled `.wasm` binary size delta per canonical service (`wasm32-unknown-unknown`, release + `wasm-opt -Oz`) | Automated size diff across all 15 canonical Muabase Wasm service crates | Pending |
| **B4** | **EVM Precompile Gas** | **< 150,000 gas** for field-level `valueRedacted` multiproof verification via EVM `0x02` SHA-256 precompile | Foundry (`forge test --gas-report`) on `solidity/` verifier against `conformance/vectors/` | Pending |

## Non-Negotiable Constraints

1. **Zero Floating-Point Types:** No `f32`/`f64` support in any codec, schema, or vector. Native `u128` is first-class.
2. **100% Hermetic:** Zero dependencies on `psibase`, `psio`, `veritrie`, or `verivm`.
3. **Cross-Language Bit-Parity:** `rust/`, `cpp/`, `ts/`, and `solidity/` must agree on 100% of `conformance/vectors/`.
