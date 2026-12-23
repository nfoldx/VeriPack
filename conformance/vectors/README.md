# VeriPack Conformance Vectors

Cross-language golden test vectors shared by `rust/`, `cpp/`, `ts/`, and `solidity/`:

- **Layer 1 wire vectors:** Canonical little-endian bytes for primitives (`u128`, `bool`, `ByteVector`), `ProgressiveContainer` (EIP-7495), and `ProgressiveList` (EIP-7916), plus invalid-encoding rejection cases.
- **Layer 2 Merkle vectors:** Expected SHA-256 `hash_tree_root` digests and generalized-index `valueRedacted` multiproofs.
