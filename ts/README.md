# `@nfoldx/veripack`

[![npm version](https://img.shields.io/npm/v/@nfoldx/veripack)](https://www.npmjs.com/package/@nfoldx/veripack)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/nfoldx/VeriPack)

Zero-dependency TypeScript implementation of **VeriPack (`veripack.schema.v1`)** — the canonical, float-free, SSZ-style Merkleizable wire and storage codec shared across the [nFold Verifiable Core](https://github.com/nfoldx/VeriPack) stack (byte-for-byte compatible with the Rust [`veripack`](https://crates.io/crates/veripack) crate).

## Install

```bash
npm install @nfoldx/veripack
```

## Features

- **Canonical float-free codec (`VeriPackWriter` / `VeriPackReader`)**: Zero-copy `DataView` / `BigInt` (`u8`–`u128`) encoding with strict non-canonical and trailing-byte rejection.
- **Exact fixed-point decimal helpers**: `parseDecimalToScaledBigInt` and `formatScaledBigInt` keep money paths free of IEEE-754 `Number` rounding errors.
- **SSZ-style SHA-256 Merkleization**: `packBytesToChunks`, `merkleizeChunks`, `hashTreeRootBytes`, `hashTreeRootString`, and `hashTaggedUnion`.
- **Selective disclosure (`RedactedMultiproof`)**: `buildRedactedMultiproof` and `verifyRedactedMultiproof` prove revealed fields against a container root while redacting private siblings.

## Quick Example

```ts
import {
  VeriPackWriter,
  VeriPackReader,
  packBytesToChunks,
  merkleizeChunks,
  buildRedactedMultiproof,
  verifyRedactedMultiproof,
  parseDecimalToScaledBigInt,
} from "@nfoldx/veripack";

const amountCents = parseDecimalToScaledBigInt("93.00", 2);

const bytes = new VeriPackWriter()
  .writeU64(amountCents)
  .writeString("USD")
  .toBytes();

const reader = new VeriPackReader(bytes);
const decodedAmount = reader.readU64();
const currency = reader.readString();
reader.finish();

const chunks = packBytesToChunks(bytes);
const root = merkleizeChunks(chunks);
const proof = buildRedactedMultiproof(chunks, [0]);
const ok = verifyRedactedMultiproof(proof, root); // true
```

## License

Dual-licensed under `MIT OR Apache-2.0`. See [github.com/nfoldx/VeriPack](https://github.com/nfoldx/VeriPack).
