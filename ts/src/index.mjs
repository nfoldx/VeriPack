/**
 * @nfoldx/veripack (veripack.schema.v1)
 *
 * Zero-dependency canonical, float-free, SSZ-style Merkleizable wire codec
 * and generalized-index field-inclusion proof verifier.
 * Bit-for-bit identical to the Rust `veripack` crate.
 */

export const SCHEMA_VERSION = "veripack.schema.v1";
export const CHUNK_BYTES = 32;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256(data) {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  const len = bytes.length;
  const bitLen = BigInt(len) * 8n;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setBigUint64(paddedLen - 8, bitLen, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = hex.replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new VeriPackError("INVALID_HEX", `Invalid hex string: ${hex}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export class VeriPackError extends Error {
  constructor(code, message) {
    super(message ?? code);
    this.name = "VeriPackError";
    this.code = code;
  }
}

export function validateSchemaType(typeName) {
  const t = String(typeName ?? "").trim();
  if (t === "f32" || t === "f64" || t === "float" || t === "double") {
    throw new VeriPackError("FLOAT_FORBIDDEN", `VeriPack forbids floating-point type '${t}'`);
  }
}

export function padChunk(bytes) {
  const chunk = new Uint8Array(CHUNK_BYTES);
  chunk.set(bytes.subarray(0, Math.min(bytes.length, CHUNK_BYTES)), 0);
  return chunk;
}

export function hashPair(left, right) {
  const combined = new Uint8Array(CHUNK_BYTES * 2);
  combined.set(left, 0);
  combined.set(right, CHUNK_BYTES);
  return sha256(combined);
}

export function packBytesToChunks(bytes) {
  if (bytes.length === 0) {
    return [new Uint8Array(CHUNK_BYTES)];
  }
  const chunks = [];
  for (let i = 0; i < bytes.length; i += CHUNK_BYTES) {
    chunks.push(padChunk(bytes.subarray(i, i + CHUNK_BYTES)));
  }
  return chunks;
}

function nextPowerOfTwo(n) {
  let p = 1;
  while (p < n) p <<= 1;
  return p;
}

export function merkleizeChunks(chunks) {
  if (chunks.length === 0) {
    return new Uint8Array(CHUNK_BYTES);
  }
  const leafCount = nextPowerOfTwo(chunks.length);
  let layer = chunks.map((c) => new Uint8Array(c));
  while (layer.length < leafCount) {
    layer.push(new Uint8Array(CHUNK_BYTES));
  }
  while (layer.length > 1) {
    const next = [];
    for (let i = 0; i < layer.length; i += 2) {
      next.push(hashPair(layer[i], layer[i + 1]));
    }
    layer = next;
  }
  return layer[0];
}

export function mixInLength(root, length) {
  const lenBytes = new Uint8Array(8);
  new DataView(lenBytes.buffer).setBigUint64(0, BigInt(length), true);
  return hashPair(root, padChunk(lenBytes));
}

export function hashTaggedUnion(payloadRoot, tag) {
  return hashPair(payloadRoot, padChunk(new Uint8Array([tag & 0xff])));
}

export function buildFieldInclusionProof(chunks, fieldIndex) {
  if (chunks.length === 0 || fieldIndex < 0 || fieldIndex >= chunks.length) {
    throw new VeriPackError("INVALID_PROOF_INDEX", `Invalid fieldIndex ${fieldIndex}`);
  }
  const leafCount = nextPowerOfTwo(chunks.length);
  let layer = chunks.map((c) => new Uint8Array(c));
  while (layer.length < leafCount) {
    layer.push(new Uint8Array(CHUNK_BYTES));
  }
  const leaf = new Uint8Array(layer[fieldIndex]);
  const generalizedIndex = leafCount + fieldIndex;
  const branch = [];
  let idx = fieldIndex;

  while (layer.length > 1) {
    branch.push(new Uint8Array(layer[idx ^ 1]));
    const next = [];
    for (let i = 0; i < layer.length; i += 2) {
      next.push(hashPair(layer[i], layer[i + 1]));
    }
    layer = next;
    idx >>= 1;
  }

  return { generalizedIndex, leaf, branch };
}

export function verifyFieldInclusionProof(proof, expectedRoot) {
  if (!proof || proof.generalizedIndex <= 0) return false;
  let gindex = proof.generalizedIndex;
  let current = proof.leaf;
  for (const sibling of proof.branch) {
    if (gindex <= 1) return false;
    if ((gindex & 1) === 0) {
      current = hashPair(current, sibling);
    } else {
      current = hashPair(sibling, current);
    }
    gindex >>= 1;
  }
  if (gindex !== 1 || current.length !== expectedRoot.length) return false;
  for (let i = 0; i < CHUNK_BYTES; i++) {
    if (current[i] !== expectedRoot[i]) return false;
  }
  return true;
}

export class VeriPackWriter {
  constructor() {
    this._parts = [];
    this._length = 0;
  }

  _push(bytes) {
    this._parts.push(bytes);
    this._length += bytes.length;
  }

  writeBool(v) {
    if (typeof v !== "boolean") {
      throw new VeriPackError("INVALID_BOOL", "Expected boolean");
    }
    this._push(new Uint8Array([v ? 1 : 0]));
    return this;
  }

  writeU8(v) {
    const n = Number(v);
    if (!Number.isInteger(n) || n < 0 || n > 0xff) {
      throw new VeriPackError("OUT_OF_RANGE", `Invalid u8: ${v}`);
    }
    this._push(new Uint8Array([n]));
    return this;
  }

  writeU16(v) {
    const n = Number(v);
    if (!Number.isInteger(n) || n < 0 || n > 0xffff) {
      throw new VeriPackError("OUT_OF_RANGE", `Invalid u16: ${v}`);
    }
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, n, true);
    this._push(b);
    return this;
  }

  writeU32(v) {
    const n = Number(v);
    if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
      throw new VeriPackError("OUT_OF_RANGE", `Invalid u32: ${v}`);
    }
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n, true);
    this._push(b);
    return this;
  }

  writeU64(v) {
    const n = typeof v === "bigint" ? v : BigInt(v);
    if (n < 0n || n > 0xffffffffffffffffn) {
      throw new VeriPackError("OUT_OF_RANGE", `Invalid u64: ${v}`);
    }
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, n, true);
    this._push(b);
    return this;
  }

  writeU128(v) {
    const n = typeof v === "bigint" ? v : BigInt(v);
    const max = (1n << 128n) - 1n;
    if (n < 0n || n > max) {
      throw new VeriPackError("OUT_OF_RANGE", `Invalid u128: ${v}`);
    }
    const b = new Uint8Array(16);
    const dv = new DataView(b.buffer);
    dv.setBigUint64(0, n & 0xffffffffffffffffn, true);
    dv.setBigUint64(8, n >> 64n, true);
    this._push(b);
    return this;
  }

  writeFixedBytes(bytes, expectedLen) {
    if (!(bytes instanceof Uint8Array) || bytes.length !== expectedLen) {
      throw new VeriPackError("LENGTH_MISMATCH", `Expected ${expectedLen} bytes`);
    }
    this._push(new Uint8Array(bytes));
    return this;
  }

  writeBytes(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    this.writeU32(arr.length);
    this._push(new Uint8Array(arr));
    return this;
  }

  writeString(str) {
    if (typeof str !== "string") {
      throw new VeriPackError("INVALID_STRING", "Expected string");
    }
    const encoded = TEXT_ENCODER.encode(str);
    return this.writeBytes(encoded);
  }

  writeCanonicalF32(v) {
    if (typeof v !== "number") {
      throw new VeriPackError("NON_CANONICAL_FLOAT", "Expected finite number for CanonicalF32");
    }
    const f = Math.fround(v);
    if (!Number.isFinite(f)) {
      throw new VeriPackError("NON_CANONICAL_FLOAT", `Non-finite CanonicalF32: ${v}`);
    }
    const normalized = f === 0 ? 0 : f;
    const b = new Uint8Array(4);
    new DataView(b.buffer).setFloat32(0, normalized, true);
    this._push(b);
    return this;
  }

  writeCanonicalF64(v) {
    if (typeof v !== "number" || !Number.isFinite(v)) {
      throw new VeriPackError("NON_CANONICAL_FLOAT", `Non-finite CanonicalF64: ${v}`);
    }
    const normalized = v === 0 ? 0 : v;
    const b = new Uint8Array(8);
    new DataView(b.buffer).setFloat64(0, normalized, true);
    this._push(b);
    return this;
  }

  toBytes() {
    const out = new Uint8Array(this._length);
    let offset = 0;
    for (const part of this._parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }
}

export class VeriPackReader {
  constructor(bytes) {
    this._bytes = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    this._offset = 0;
  }

  remaining() {
    return this._bytes.length - this._offset;
  }

  readExact(len) {
    if (this.remaining() < len) {
      throw new VeriPackError("TRUNCATED_INPUT", `Need ${len} bytes, have ${this.remaining()}`);
    }
    const slice = this._bytes.subarray(this._offset, this._offset + len);
    this._offset += len;
    return slice;
  }

  readBool() {
    const b = this.readExact(1)[0];
    if (b === 0) return false;
    if (b === 1) return true;
    throw new VeriPackError("NON_CANONICAL_BOOL", `Non-canonical bool byte: 0x${b.toString(16)}`);
  }

  readU8() {
    return this.readExact(1)[0];
  }

  readU16() {
    const s = this.readExact(2);
    return new DataView(s.buffer, s.byteOffset, 2).getUint16(0, true);
  }

  readU32() {
    const s = this.readExact(4);
    return new DataView(s.buffer, s.byteOffset, 4).getUint32(0, true);
  }

  readU64() {
    const s = this.readExact(8);
    return new DataView(s.buffer, s.byteOffset, 8).getBigUint64(0, true);
  }

  readU128() {
    const s = this.readExact(16);
    const dv = new DataView(s.buffer, s.byteOffset, 16);
    const lo = dv.getBigUint64(0, true);
    const hi = dv.getBigUint64(8, true);
    return (hi << 64n) | lo;
  }

  readFixedBytes(len) {
    return new Uint8Array(this.readExact(len));
  }

  readBytes() {
    const declared = this.readU32();
    if (declared > this.remaining()) {
      throw new VeriPackError(
        "LENGTH_OUT_OF_BOUNDS",
        `Declared length ${declared} exceeds remaining ${this.remaining()}`,
      );
    }
    return new Uint8Array(this.readExact(declared));
  }

  readString() {
    const bytes = this.readBytes();
    try {
      return TEXT_DECODER.decode(bytes);
    } catch {
      throw new VeriPackError("INVALID_UTF8", "Invalid UTF-8 bytes");
    }
  }

  readCanonicalF32() {
    const s = this.readExact(4);
    const dv = new DataView(s.buffer, s.byteOffset, 4);
    const bits = dv.getUint32(0, true);
    if (bits === 0x80000000 || (bits & 0x7f800000) === 0x7f800000) {
      throw new VeriPackError(
        "NON_CANONICAL_FLOAT",
        `Non-canonical f32 bits: 0x${bits.toString(16).padStart(8, "0")}`,
      );
    }
    return dv.getFloat32(0, true);
  }

  readCanonicalF64() {
    const s = this.readExact(8);
    const dv = new DataView(s.buffer, s.byteOffset, 8);
    const bits = dv.getBigUint64(0, true);
    if (bits === 0x8000000000000000n || (bits & 0x7ff0000000000000n) === 0x7ff0000000000000n) {
      throw new VeriPackError(
        "NON_CANONICAL_FLOAT",
        `Non-canonical f64 bits: 0x${bits.toString(16).padStart(16, "0")}`,
      );
    }
    return dv.getFloat64(0, true);
  }

  finish() {
    const rem = this.remaining();
    if (rem !== 0) {
      throw new VeriPackError("TRAILING_BYTES", `Unexpected ${rem} trailing bytes`);
    }
  }
}

export function hashTreeRootBytes(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return mixInLength(merkleizeChunks(packBytesToChunks(arr)), arr.length);
}

export function hashTreeRootString(str) {
  return hashTreeRootBytes(TEXT_ENCODER.encode(str));
}

export function hashTreeRootCanonicalF32(v) {
  return padChunk(new VeriPackWriter().writeCanonicalF32(v).toBytes());
}

export function hashTreeRootCanonicalF64(v) {
  return padChunk(new VeriPackWriter().writeCanonicalF64(v).toBytes());
}

const U128_MAX = (1n << 128n) - 1n;
const I128_MIN = -(1n << 127n);
const I128_MAX = (1n << 127n) - 1n;

/**
 * Parse an exact base-10 decimal string (e.g. "12.345", "-0.05") into a scaled
 * BigInt without ever using IEEE-754 floating-point arithmetic.
 * Rejects non-string inputs (including raw JS number floats), excess fractional
 * digits (no silent truncation), invalid syntax, and u128/i128 overflow.
 */
export function parseDecimalToScaledBigInt(input, scale, options = {}) {
  if (typeof input !== "string") {
    throw new VeriPackError(
      "FLOAT_FORBIDDEN",
      "Expected exact decimal string; raw JS numbers are forbidden",
    );
  }
  if (!Number.isInteger(scale) || scale < 0 || scale > 38) {
    throw new VeriPackError("INVALID_SCALE", `Scale must be an integer in 0..=38, got ${scale}`);
  }
  const signed = Boolean(options.signed);
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    throw new VeriPackError("INVALID_DECIMAL", "Empty decimal string");
  }

  let negative = false;
  let body = trimmed;
  if (body.startsWith("-")) {
    if (!signed) {
      throw new VeriPackError("NEGATIVE_UNSIGNED", `Negative decimal '${input}' not allowed for unsigned type`);
    }
    negative = true;
    body = body.slice(1);
  }

  const parts = body.split(".");
  if (parts.length > 2) {
    throw new VeriPackError("INVALID_DECIMAL", `Invalid decimal syntax: '${input}'`);
  }
  const intPart = parts[0];
  const fracPart = parts.length === 2 ? parts[1] : "";
  if (intPart.length === 0 && fracPart.length === 0) {
    throw new VeriPackError("INVALID_DECIMAL", `Invalid decimal syntax: '${input}'`);
  }
  if (!/^\d*$/.test(intPart) || !/^\d*$/.test(fracPart)) {
    throw new VeriPackError("INVALID_DECIMAL", `Non-digit characters in decimal: '${input}'`);
  }
  if (fracPart.length > scale) {
    throw new VeriPackError(
      "PRECISION_EXCEEDED",
      `Decimal '${input}' has ${fracPart.length} fractional digits, exceeding scale ${scale}`,
    );
  }

  const paddedFrac = fracPart.padEnd(scale, "0");
  const combined = (intPart || "0") + paddedFrac;
  const magnitude = BigInt(combined);
  const value = negative ? -magnitude : magnitude;

  if (signed) {
    if (value < I128_MIN || value > I128_MAX) {
      throw new VeriPackError("OUT_OF_RANGE", `Decimal '${input}' overflows i128 at scale ${scale}`);
    }
  } else {
    if (value < 0n || value > U128_MAX) {
      throw new VeriPackError("OUT_OF_RANGE", `Decimal '${input}' overflows u128 at scale ${scale}`);
    }
  }
  return value;
}

/**
 * Format a scaled BigInt into an exact base-10 decimal string with `scale`
 * fractional digits (matching Rust `UFixed<SCALE>` / `FixedDecimal<SCALE>`).
 */
export function formatScaledBigInt(value, scale) {
  if (typeof value !== "bigint") {
    throw new VeriPackError("INVALID_DECIMAL", "Expected bigint value");
  }
  if (!Number.isInteger(scale) || scale < 0 || scale > 38) {
    throw new VeriPackError("INVALID_SCALE", `Scale must be an integer in 0..=38, got ${scale}`);
  }
  const negative = value < 0n;
  const digits = (negative ? -value : value).toString();
  const sign = negative ? "-" : "";
  if (scale === 0) {
    return sign + digits;
  }
  const padded = digits.padStart(scale + 1, "0");
  const splitIdx = padded.length - scale;
  return `${sign}${padded.slice(0, splitIdx)}.${padded.slice(splitIdx)}`;
}

// --- Deduplicated Multi-Field Selective Disclosure (valueRedacted Multiproofs) ---

export function buildRedactedMultiproof(chunks, revealedIndices) {
  if (!Array.isArray(chunks) || chunks.length === 0 || !Array.isArray(revealedIndices) || revealedIndices.length === 0) {
    throw new VeriPackError("INVALID_PROOF_INDEX", "chunks and revealedIndices must be non-empty");
  }
  const unique = [...new Set(revealedIndices)].sort((a, b) => a - b);
  for (const idx of unique) {
    if (!Number.isInteger(idx) || idx < 0 || idx >= chunks.length) {
      throw new VeriPackError("INVALID_PROOF_INDEX", `Invalid field index ${idx}`);
    }
  }

  const leafCount = nextPowerOfTwo(chunks.length);
  const tree = new Array(leafCount * 2);
  for (let i = 0; i < leafCount; i++) {
    tree[leafCount + i] = i < chunks.length ? new Uint8Array(chunks[i]) : new Uint8Array(CHUNK_BYTES);
  }
  for (let p = leafCount - 1; p >= 1; p--) {
    tree[p] = hashPair(tree[p * 2], tree[p * 2 + 1]);
  }

  const covered = new Set();
  const revealed = [];
  for (const i of unique) {
    const g = leafCount + i;
    revealed.push({ generalizedIndex: g, chunk: new Uint8Array(tree[g]) });
    let cur = g;
    while (cur >= 1) {
      covered.add(cur);
      cur >>= 1;
    }
  }

  const helperIndices = new Set();
  for (const node of covered) {
    if (node > 1) {
      const sib = node ^ 1;
      if (!covered.has(sib)) {
        helperIndices.add(sib);
      }
    }
  }
  const redactedSiblings = [...helperIndices]
    .sort((a, b) => a - b)
    .map((g) => ({ generalizedIndex: g, chunk: new Uint8Array(tree[g]) }));

  return { revealed, redactedSiblings };
}

export function verifyRedactedMultiproof(proof, expectedRoot) {
  if (!proof || !Array.isArray(proof.revealed) || proof.revealed.length === 0) {
    return false;
  }
  const nodes = new Map();
  for (const item of [...proof.revealed, ...(proof.redactedSiblings || [])]) {
    if (!Number.isInteger(item.generalizedIndex) || item.generalizedIndex <= 0 || nodes.has(item.generalizedIndex)) {
      return false;
    }
    nodes.set(item.generalizedIndex, item.chunk);
  }
  while (nodes.size > 0) {
    let maxG = 0;
    for (const g of nodes.keys()) {
      if (g > maxG) maxG = g;
    }
    if (maxG === 1) break;
    const chunk = nodes.get(maxG);
    nodes.delete(maxG);
    const sibG = maxG ^ 1;
    if (!nodes.has(sibG)) return false;
    const sibChunk = nodes.get(sibG);
    nodes.delete(sibG);
    const parentChunk = (maxG & 1) === 0 ? hashPair(chunk, sibChunk) : hashPair(sibChunk, chunk);
    const parentG = maxG >> 1;
    if (nodes.has(parentG)) return false;
    nodes.set(parentG, parentChunk);
  }
  if (nodes.size !== 1 || !nodes.has(1)) return false;
  const root = nodes.get(1);
  if (root.length !== expectedRoot.length) return false;
  for (let i = 0; i < CHUNK_BYTES; i++) {
    if (root[i] !== expectedRoot[i]) return false;
  }
  return true;
}


