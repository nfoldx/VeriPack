export declare const SCHEMA_VERSION: "veripack.schema.v1";
export declare const CHUNK_BYTES: 32;

export declare class VeriPackError extends Error {
  code: string;
  constructor(code: string, message?: string);
}

export interface FieldInclusionProof {
  generalizedIndex: number;
  leaf: Uint8Array;
  branch: Uint8Array[];
}

export declare function sha256(data: Uint8Array): Uint8Array;
export declare function bytesToHex(bytes: Uint8Array): string;
export declare function hexToBytes(hex: string): Uint8Array;
export declare function validateSchemaType(typeName: string): void;
export declare function padChunk(bytes: Uint8Array): Uint8Array;
export declare function hashPair(left: Uint8Array, right: Uint8Array): Uint8Array;
export declare function packBytesToChunks(bytes: Uint8Array): Uint8Array[];
export declare function merkleizeChunks(chunks: Uint8Array[]): Uint8Array;
export declare function mixInLength(root: Uint8Array, length: number): Uint8Array;
export declare function hashTaggedUnion(payloadRoot: Uint8Array, tag: number): Uint8Array;
export declare function buildFieldInclusionProof(chunks: Uint8Array[], fieldIndex: number): FieldInclusionProof;
export declare function verifyFieldInclusionProof(proof: FieldInclusionProof, expectedRoot: Uint8Array): boolean;
export declare function hashTreeRootBytes(bytes: Uint8Array): Uint8Array;
export declare function hashTreeRootString(str: string): Uint8Array;
export declare function hashTreeRootCanonicalF32(v: number): Uint8Array;
export declare function hashTreeRootCanonicalF64(v: number): Uint8Array;
export declare function parseDecimalToScaledBigInt(
  input: string,
  scale: number,
  options?: { signed?: boolean },
): bigint;
export declare function formatScaledBigInt(value: bigint, scale: number): string;

export declare class VeriPackWriter {
  writeBool(v: boolean): this;
  writeU8(v: number): this;
  writeU16(v: number): this;
  writeU32(v: number): this;
  writeU64(v: number | bigint): this;
  writeU128(v: number | bigint): this;
  writeFixedBytes(bytes: Uint8Array, expectedLen: number): this;
  writeBytes(bytes: Uint8Array): this;
  writeString(str: string): this;
  writeCanonicalF32(v: number): this;
  writeCanonicalF64(v: number): this;
  toBytes(): Uint8Array;
}

export declare class VeriPackReader {
  constructor(bytes: Uint8Array);
  remaining(): number;
  readExact(len: number): Uint8Array;
  readBool(): boolean;
  readU8(): number;
  readU16(): number;
  readU32(): number;
  readU64(): bigint;
  readU128(): bigint;
  readFixedBytes(len: number): Uint8Array;
  readBytes(): Uint8Array;
  readString(): string;
  readCanonicalF32(): number;
  readCanonicalF64(): number;
  finish(): void;
}

export interface MultiproofNode {
  generalizedIndex: number;
  chunk: Uint8Array;
}

export interface RedactedMultiproof {
  revealed: MultiproofNode[];
  redactedSiblings: MultiproofNode[];
}

export declare function buildRedactedMultiproof(
  chunks: Uint8Array[],
  revealedIndices: number[],
): RedactedMultiproof;
export declare function verifyRedactedMultiproof(
  proof: RedactedMultiproof,
  expectedRoot: Uint8Array,
): boolean;


