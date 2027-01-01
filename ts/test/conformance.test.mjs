import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  SCHEMA_VERSION,
  VeriPackWriter,
  VeriPackReader,
  VeriPackError,
  bytesToHex,
  hexToBytes,
  padChunk,
  merkleizeChunks,
  hashTreeRootBytes,
  hashTreeRootCanonicalF32,
  hashTreeRootCanonicalF64,
  hashTaggedUnion,
  buildFieldInclusionProof,
  verifyFieldInclusionProof,
  buildRedactedMultiproof,
  verifyRedactedMultiproof,
  validateSchemaType,
  parseDecimalToScaledBigInt,
  formatScaledBigInt,
} from "../src/index.mjs";

const VECTORS = JSON.parse(
  readFileSync(new URL("../../conformance/vectors/veripack-v1.json", import.meta.url), "utf8"),
);

test("GIVEN veripack-v1.json golden vectors WHEN encoded, decoded, and Merkleized in TS THEN matches Rust byte-for-byte", () => {
  assert.equal(VECTORS.version, SCHEMA_VERSION);

  // 1. Primitives
  for (const p of VECTORS.primitives) {
    const w = new VeriPackWriter();
    let wire;
    if (p.type === "bool") {
      wire = w.writeBool(p.value).toBytes();
      const r = new VeriPackReader(wire);
      assert.equal(r.readBool(), p.value);
      r.finish();
    } else if (p.type === "u8") {
      wire = w.writeU8(p.value).toBytes();
      const r = new VeriPackReader(wire);
      assert.equal(r.readU8(), p.value);
      r.finish();
    } else if (p.type === "u16") {
      wire = w.writeU16(p.value).toBytes();
      const r = new VeriPackReader(wire);
      assert.equal(r.readU16(), p.value);
      r.finish();
    } else if (p.type === "u64") {
      wire = w.writeU64(BigInt(p.value)).toBytes();
      const r = new VeriPackReader(wire);
      assert.equal(r.readU64(), BigInt(p.value));
      r.finish();
    } else if (p.type === "u128") {
      wire = w.writeU128(BigInt(p.value)).toBytes();
      const r = new VeriPackReader(wire);
      assert.equal(r.readU128(), BigInt(p.value));
      r.finish();
    } else if (p.type === "[u8; 32]") {
      const b = hexToBytes(p.valueHex);
      wire = w.writeFixedBytes(b, 32).toBytes();
      const r = new VeriPackReader(wire);
      assert.equal(bytesToHex(r.readFixedBytes(32)), p.valueHex);
      r.finish();
    }
    assert.equal(bytesToHex(wire), p.canonicalHex, p.name);
    assert.equal(bytesToHex(padChunk(wire)), p.hashTreeRootHex, p.name);
  }

  // 2. Length-prefixed bytes
  for (const b of VECTORS.lengthPrefixedBytes) {
    const raw = new TextEncoder().encode(b.utf8);
    const wire = new VeriPackWriter().writeBytes(raw).toBytes();
    assert.equal(bytesToHex(wire), b.canonicalHex, b.name);
    const r = new VeriPackReader(wire);
    assert.deepEqual(r.readBytes(), raw);
    r.finish();
    assert.equal(bytesToHex(hashTreeRootBytes(raw)), b.hashTreeRootHex, b.name);
  }

  // 3. Container + Field-Inclusion Proofs
  const c = VECTORS.containers[0];
  const f = c.fields;
  const amount = BigInt(f[0].value);
  const feeBps = f[1].value;
  const active = f[2].value;
  const commitment = hexToBytes(f[3].valueHex);

  const wire = new VeriPackWriter()
    .writeU128(amount)
    .writeU16(feeBps)
    .writeBool(active)
    .writeFixedBytes(commitment, 32)
    .toBytes();
  assert.equal(bytesToHex(wire), c.canonicalHex);

  const r = new VeriPackReader(wire);
  assert.equal(r.readU128(), amount);
  assert.equal(r.readU16(), feeBps);
  assert.equal(r.readBool(), active);
  assert.equal(bytesToHex(r.readFixedBytes(32)), f[3].valueHex);
  r.finish();

  const fieldChunks = [
    padChunk(new VeriPackWriter().writeU128(amount).toBytes()),
    padChunk(new VeriPackWriter().writeU16(feeBps).toBytes()),
    padChunk(new VeriPackWriter().writeBool(active).toBytes()),
    commitment,
  ];
  const root = merkleizeChunks(fieldChunks);
  assert.equal(bytesToHex(root), c.hashTreeRootHex);

  for (const fp of c.fieldInclusionProofs) {
    const proof = buildFieldInclusionProof(fieldChunks, fp.fieldIndex);
    assert.equal(proof.generalizedIndex, fp.generalizedIndex);
    assert.equal(bytesToHex(proof.leaf), fp.leafHex);
    assert.deepEqual(proof.branch.map(bytesToHex), fp.branchHex);
    assert.equal(verifyFieldInclusionProof(proof, root), true);

    const tampered = { ...proof, leaf: new Uint8Array(proof.leaf) };
    tampered.leaf[0] ^= 0xff;
    assert.equal(verifyFieldInclusionProof(tampered, root), false);
  }
  for (const mp of c.redactedMultiproofs) {
    const proof = buildRedactedMultiproof(fieldChunks, mp.revealedIndices);
    assert.deepEqual(
      proof.revealed.map((n) => ({ generalizedIndex: n.generalizedIndex, chunkHex: bytesToHex(n.chunk) })),
      mp.revealed,
      mp.name,
    );
    assert.deepEqual(
      proof.redactedSiblings.map((n) => ({ generalizedIndex: n.generalizedIndex, chunkHex: bytesToHex(n.chunk) })),
      mp.redactedSiblings,
      mp.name,
    );
    assert.equal(verifyRedactedMultiproof(proof, root), true, mp.name);
  }

  // 4. Tagged Union
  const u = VECTORS.taggedUnions[0];
  const payloadVal = BigInt(u.payloadValue);
  const uWire = new VeriPackWriter().writeU8(u.tag).writeU64(payloadVal).toBytes();
  assert.equal(bytesToHex(uWire), u.canonicalHex);
  const uRoot = hashTaggedUnion(
    padChunk(new VeriPackWriter().writeU64(payloadVal).toBytes()),
    u.tag,
  );
  assert.equal(bytesToHex(uRoot), u.hashTreeRootHex);

  // 5. Malformed / Non-Canonical Rejections
  for (const bad of VECTORS.rejectedMalformed) {
    const raw = hexToBytes(bad.inputHex);
    assert.throws(
      () => {
        const reader = new VeriPackReader(raw);
        if (bad.type === "bool") reader.readBool();
        else if (bad.type === "u16") reader.readU16();
        else if (bad.type === "u128") reader.readU128();
        else if (bad.type === "bytes") reader.readBytes();
        else if (bad.type === "union(2)") {
          const tag = reader.readU8();
          if (tag >= 2) throw new VeriPackError("INVALID_UNION_TAG");
        }
        reader.finish();
      },
      (err) => err instanceof VeriPackError && err.code === bad.reason,
      bad.name,
    );
  }

  // 6. Float Rejections
  for (const fl of VECTORS.rejectedFloats) {
    assert.throws(
      () => validateSchemaType(fl.schemaType),
      (err) => err instanceof VeriPackError && err.code === fl.reason,
      fl.name,
    );
  }
});

test("GIVEN exact decimal helpers WHEN parsing and formatting scaled BigInts THEN matches Rust fixed-point invariants", () => {
  assert.equal(parseDecimalToScaledBigInt("123.45", 6), 123_450_000n);
  assert.equal(formatScaledBigInt(123_450_000n, 6), "123.450000");

  assert.equal(parseDecimalToScaledBigInt(".5", 6), 500_000n);
  assert.equal(formatScaledBigInt(500_000n, 6), "0.500000");

  assert.equal(parseDecimalToScaledBigInt("42", 0), 42n);
  assert.equal(formatScaledBigInt(42n, 0), "42");

  assert.equal(parseDecimalToScaledBigInt("-0.05", 2, { signed: true }), -5n);
  assert.equal(formatScaledBigInt(-5n, 2), "-0.05");

  const i128MinStr = "-170141183460469231731687303715884105728";
  const i128Min = parseDecimalToScaledBigInt(i128MinStr, 0, { signed: true });
  assert.equal(formatScaledBigInt(i128Min, 0), i128MinStr);

  // Reject raw JS numbers (floats)
  assert.throws(
    () => parseDecimalToScaledBigInt(12.34, 6),
    (err) => err instanceof VeriPackError && err.code === "FLOAT_FORBIDDEN",
  );
  // Reject negative for unsigned
  assert.throws(
    () => parseDecimalToScaledBigInt("-1.0", 6),
    (err) => err instanceof VeriPackError && err.code === "NEGATIVE_UNSIGNED",
  );
  // Reject excess fractional precision (no silent truncation)
  assert.throws(
    () => parseDecimalToScaledBigInt("1.234", 2),
    (err) => err instanceof VeriPackError && err.code === "PRECISION_EXCEEDED",
  );
  // Reject invalid syntax & overflow & invalid scale
  assert.throws(
    () => parseDecimalToScaledBigInt(".", 2),
    (err) => err instanceof VeriPackError && err.code === "INVALID_DECIMAL",
  );
  assert.throws(
    () => parseDecimalToScaledBigInt("170141183460469231731687303715884105728", 0, { signed: true }),
    (err) => err instanceof VeriPackError && err.code === "OUT_OF_RANGE",
  );
  assert.throws(
    () => parseDecimalToScaledBigInt("1", 39),
    (err) => err instanceof VeriPackError && err.code === "INVALID_SCALE",
  );
});

test("GIVEN CanonicalF32/F64 WHEN encoding and decoding in TS THEN enforces 1:1 finite parity with Rust", () => {
  // Exact wire parity with Rust CanonicalF32(1.5) and CanonicalF64(-42.25)
  const w32 = new VeriPackWriter().writeCanonicalF32(1.5).toBytes();
  assert.equal(bytesToHex(w32), "0000c03f");
  const r32 = new VeriPackReader(w32);
  assert.equal(r32.readCanonicalF32(), 1.5);
  r32.finish();
  assert.equal(bytesToHex(hashTreeRootCanonicalF32(1.5)), bytesToHex(padChunk(w32)));

  const w64 = new VeriPackWriter().writeCanonicalF64(-42.25).toBytes();
  assert.equal(bytesToHex(w64), "00000000002045c0");
  const r64 = new VeriPackReader(w64);
  assert.equal(r64.readCanonicalF64(), -42.25);
  r64.finish();
  assert.equal(bytesToHex(hashTreeRootCanonicalF64(-42.25)), bytesToHex(padChunk(w64)));

  // -0.0 normalizes to +0.0 on write
  assert.equal(bytesToHex(new VeriPackWriter().writeCanonicalF32(-0).toBytes()), "00000000");
  assert.equal(
    bytesToHex(new VeriPackWriter().writeCanonicalF64(-0).toBytes()),
    "0000000000000000",
  );

  // Reject NaN, ±Inf, f32 overflow, and non-numbers on write
  for (const bad of [NaN, Infinity, -Infinity, 1e40, "1.5"]) {
    assert.throws(
      () => new VeriPackWriter().writeCanonicalF32(bad),
      (err) => err instanceof VeriPackError && err.code === "NON_CANONICAL_FLOAT",
    );
  }
  for (const bad of [NaN, Infinity, -Infinity, "1.5"]) {
    assert.throws(
      () => new VeriPackWriter().writeCanonicalF64(bad),
      (err) => err instanceof VeriPackError && err.code === "NON_CANONICAL_FLOAT",
    );
  }

  // Reject wire -0.0, qNaN, sNaN, +Inf, -Inf on decode
  for (const badHex of ["00000080", "0000c07f", "0100807f", "0000807f", "000080ff"]) {
    assert.throws(
      () => new VeriPackReader(hexToBytes(badHex)).readCanonicalF32(),
      (err) => err instanceof VeriPackError && err.code === "NON_CANONICAL_FLOAT",
      badHex,
    );
  }
  for (const badHex of [
    "0000000000000080",
    "000000000000f87f",
    "010000000000f07f",
    "000000000000f07f",
    "000000000000f0ff",
  ]) {
    assert.throws(
      () => new VeriPackReader(hexToBytes(badHex)).readCanonicalF64(),
      (err) => err instanceof VeriPackError && err.code === "NON_CANONICAL_FLOAT",
      badHex,
    );
  }
});

test("GIVEN multi-field chunks WHEN building and verifying RedactedMultiproof in TS THEN deduplicates siblings and rejects tampering", async () => {
  const { buildRedactedMultiproof, verifyRedactedMultiproof } = await import("../src/index.mjs");
  const chunks = Array.from({ length: 8 }, (_, i) => new Uint8Array(32).fill(i + 1));
  const root = merkleizeChunks(chunks);

  const proof = buildRedactedMultiproof(chunks, [5, 6, 7]);
  assert.equal(proof.revealed.length, 3);
  assert.deepEqual(
    proof.redactedSiblings.map((s) => s.generalizedIndex),
    [2, 12],
  );
  assert.equal(verifyRedactedMultiproof(proof, root), true);

  // Tampering fails verification
  const tampered = {
    revealed: proof.revealed.map((r, i) =>
      i === 0 ? { ...r, chunk: new Uint8Array(r.chunk).map((b, j) => (j === 0 ? b ^ 0xff : b)) } : r,
    ),
    redactedSiblings: proof.redactedSiblings,
  };
  assert.equal(verifyRedactedMultiproof(tampered, root), false);

  // Dropping a sibling fails verification
  assert.equal(
    verifyRedactedMultiproof({ revealed: proof.revealed, redactedSiblings: proof.redactedSiblings.slice(0, 1) }, root),
    false,
  );
});


