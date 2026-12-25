//! VeriPack (`veripack.schema.v1`) — Canonical, float-free, SSZ-style Merkleizable
//! wire and storage codec for Zone 1 verifiable state machines.
//!
//! - Zero async, `no_std` + `alloc`, minimal dependencies (`sha2`).
//! - Zero `f32` / `f64` support by construction.
//! - Strict 1:1 canonical decoding: rejects trailing bytes, truncated inputs,
//!   non-canonical `bool` values (`!= 0 && != 1`), invalid UTF-8, invalid union
//!   tags, and non-canonical map key ordering.
//! - 32-byte chunked SHA-256 `hash_tree_root` and generalized-index field-inclusion proofs.

#![no_std]

pub extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

#[cfg(feature = "derive")]
pub use veripack_derive::VeriPack;

pub const SCHEMA_VERSION: &str = "veripack.schema.v1";
pub const CHUNK_BYTES: usize = 32;

/// Canonical 32-byte Merkle chunk / SHA-256 digest.
pub type Chunk = [u8; CHUNK_BYTES];

/// Strict canonical decoding and schema validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VeriPackError {
    TruncatedInput,
    TrailingBytes(usize),
    NonCanonicalBool(u8),
    LengthOutOfBounds { declared: usize, remaining: usize },
    InvalidUtf8,
    InvalidUnionTag(u8),
    NonCanonicalMapOrder,
    FloatForbidden,
    InvalidProofIndex,
}

/// Zero-copy sequential reader enforcing strict bounds and exact consumption.
pub struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub const fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], VeriPackError> {
        if self.remaining() < len {
            return Err(VeriPackError::TruncatedInput);
        }
        let start = self.offset;
        self.offset += len;
        Ok(&self.bytes[start..self.offset])
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], VeriPackError> {
        let slice = self.read_exact(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub fn read_u32_len(&mut self) -> Result<usize, VeriPackError> {
        let arr = self.read_array::<4>()?;
        let declared = u32::from_le_bytes(arr) as usize;
        if declared > self.remaining() {
            return Err(VeriPackError::LengthOutOfBounds {
                declared,
                remaining: self.remaining(),
            });
        }
        Ok(declared)
    }

    pub fn finish(self) -> Result<(), VeriPackError> {
        let rem = self.remaining();
        if rem != 0 {
            return Err(VeriPackError::TrailingBytes(rem));
        }
        Ok(())
    }
}

/// Core VeriPack canonical wire + SHA-256 `hash_tree_root` trait.
///
/// `#[derive(VeriPack)]` compile-time rejects `f32` and `f64` fields:
///
/// ```compile_fail
/// use veripack::VeriPack;
/// #[derive(VeriPack)]
/// struct BadF32 { price: f32 }
/// ```
///
/// ```compile_fail
/// use veripack::VeriPack;
/// #[derive(VeriPack)]
/// struct BadF64 { ratio: f64 }
/// ```
pub trait VeriPack: Sized {
    fn encode(&self, buf: &mut Vec<u8>);
    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError>;
    fn hash_tree_root(&self) -> Chunk;

    fn to_veripack_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.encode(&mut buf);
        buf
    }

    fn from_veripack_bytes(bytes: &[u8]) -> Result<Self, VeriPackError> {
        let mut reader = Reader::new(bytes);
        let val = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(val)
    }
}

/// Validate a schema type identifier, rejecting IEEE-754 floating-point types.
pub fn validate_schema_type(type_name: &str) -> Result<(), VeriPackError> {
    match type_name.trim() {
        "f32" | "f64" | "float" | "double" => Err(VeriPackError::FloatForbidden),
        _ => Ok(()),
    }
}

/// SHA-256 of two concatenated 32-byte chunks.
#[inline]
pub fn hash_pair(left: &Chunk, right: &Chunk) -> Chunk {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    let digest = hasher.finalize();
    let mut out = [0u8; CHUNK_BYTES];
    out.copy_from_slice(&digest);
    out
}

/// Right-pad `bytes` (up to 32 bytes) into a canonical 32-byte Merkle chunk.
#[inline]
pub fn pad_chunk(bytes: &[u8]) -> Chunk {
    let mut chunk = [0u8; CHUNK_BYTES];
    let n = bytes.len().min(CHUNK_BYTES);
    chunk[..n].copy_from_slice(&bytes[..n]);
    chunk
}

/// Pack an arbitrary byte slice into 32-byte zero-padded chunks (at least 1 zero chunk if empty).
pub fn pack_bytes_to_chunks(bytes: &[u8]) -> Vec<Chunk> {
    if bytes.is_empty() {
        return alloc::vec![[0u8; CHUNK_BYTES]];
    }
    let mut chunks = Vec::with_capacity((bytes.len() + CHUNK_BYTES - 1) / CHUNK_BYTES);
    for slice in bytes.chunks(CHUNK_BYTES) {
        chunks.push(pad_chunk(slice));
    }
    chunks
}

/// Mix a root with a `u64` little-endian length chunk (`SHA-256(root || len_chunk)`).
#[inline]
pub fn mix_in_length(root: Chunk, length: usize) -> Chunk {
    let len_chunk = pad_chunk(&(length as u64).to_le_bytes());
    hash_pair(&root, &len_chunk)
}

/// Compute `hash_tree_root` for a tagged union (`SHA-256(payload_root || tag_chunk)`).
#[inline]
pub fn hash_tagged_union(payload_root: Chunk, tag: u8) -> Chunk {
    let tag_chunk = pad_chunk(&[tag]);
    hash_pair(&payload_root, &tag_chunk)
}

/// Merkleize a slice of 32-byte chunks into a binary SHA-256 Merkle root,
/// padding to the next power of two with zero chunks (`[0u8; 32]`).
pub fn merkleize_chunks(chunks: &[Chunk]) -> Chunk {
    if chunks.is_empty() {
        return [0u8; CHUNK_BYTES];
    }
    let leaf_count = chunks.len().next_power_of_two();
    let mut layer = Vec::with_capacity(leaf_count);
    layer.extend_from_slice(chunks);
    layer.resize(leaf_count, [0u8; CHUNK_BYTES]);

    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.chunks_exact(2) {
            next.push(hash_pair(&pair[0], &pair[1]));
        }
        layer = next;
    }
    layer[0]
}

/// Generalized-index Merkle inclusion proof for a single 32-byte field chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldInclusionProof {
    pub generalized_index: usize,
    pub leaf: Chunk,
    pub branch: Vec<Chunk>,
}

/// Build a Merkle inclusion proof for `field_index` over `chunks`.
pub fn build_field_inclusion_proof(
    chunks: &[Chunk],
    field_index: usize,
) -> Result<FieldInclusionProof, VeriPackError> {
    if chunks.is_empty() || field_index >= chunks.len() {
        return Err(VeriPackError::InvalidProofIndex);
    }
    let leaf_count = chunks.len().next_power_of_two();
    let mut layer = Vec::with_capacity(leaf_count);
    layer.extend_from_slice(chunks);
    layer.resize(leaf_count, [0u8; CHUNK_BYTES]);

    let leaf = layer[field_index];
    let generalized_index = leaf_count + field_index;
    let mut branch = Vec::new();
    let mut idx = field_index;

    while layer.len() > 1 {
        let sibling_idx = idx ^ 1;
        branch.push(layer[sibling_idx]);
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.chunks_exact(2) {
            next.push(hash_pair(&pair[0], &pair[1]));
        }
        layer = next;
        idx /= 2;
    }

    Ok(FieldInclusionProof {
        generalized_index,
        leaf,
        branch,
    })
}

/// Verify a generalized-index field-inclusion proof against `expected_root`.
pub fn verify_field_inclusion_proof(proof: &FieldInclusionProof, expected_root: &Chunk) -> bool {
    if proof.generalized_index == 0 {
        return false;
    }
    let mut gindex = proof.generalized_index;
    let mut current = proof.leaf;
    for sibling in &proof.branch {
        if gindex <= 1 {
            return false;
        }
        if gindex & 1 == 0 {
            current = hash_pair(&current, sibling);
        } else {
            current = hash_pair(sibling, &current);
        }
        gindex >>= 1;
    }
    gindex == 1 && &current == expected_root
}

// --- Primitive implementations (strictly float-free) ---

impl VeriPack for bool {
    fn encode(&self, buf: &mut Vec<u8>) {
        buf.push(u8::from(*self));
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        let b = reader.read_array::<1>()?[0];
        match b {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(VeriPackError::NonCanonicalBool(other)),
        }
    }

    fn hash_tree_root(&self) -> Chunk {
        pad_chunk(&[u8::from(*self)])
    }
}

macro_rules! impl_veripack_int {
    ($($t:ty),* $(,)?) => {
        $(
            impl VeriPack for $t {
                fn encode(&self, buf: &mut Vec<u8>) {
                    buf.extend_from_slice(&self.to_le_bytes());
                }

                fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
                    const N: usize = core::mem::size_of::<$t>();
                    let arr = reader.read_array::<N>()?;
                    Ok(<$t>::from_le_bytes(arr))
                }

                fn hash_tree_root(&self) -> Chunk {
                    pad_chunk(&self.to_le_bytes())
                }
            }
        )*
    };
}

impl_veripack_int!(u8, u16, u32, u64, u128, i8, i16, i32, i64, i128);

impl<const N: usize> VeriPack for [u8; N] {
    fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(self);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        reader.read_array::<N>()
    }

    fn hash_tree_root(&self) -> Chunk {
        let chunks = pack_bytes_to_chunks(self);
        merkleize_chunks(&chunks)
    }
}

/// Length-prefixed canonical byte vector (`u32 LE` byte length + raw bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteList(pub Vec<u8>);

impl VeriPack for ByteList {
    fn encode(&self, buf: &mut Vec<u8>) {
        let len = u32::try_from(self.0.len()).expect("ByteList exceeds u32::MAX");
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&self.0);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        let len = reader.read_u32_len()?;
        let slice = reader.read_exact(len)?;
        Ok(Self(slice.to_vec()))
    }

    fn hash_tree_root(&self) -> Chunk {
        let chunks = pack_bytes_to_chunks(&self.0);
        mix_in_length(merkleize_chunks(&chunks), self.0.len())
    }
}

impl VeriPack for String {
    fn encode(&self, buf: &mut Vec<u8>) {
        let bytes = self.as_bytes();
        let len = u32::try_from(bytes.len()).expect("String exceeds u32::MAX");
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(bytes);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        let len = reader.read_u32_len()?;
        let slice = reader.read_exact(len)?;
        let s = core::str::from_utf8(slice).map_err(|_| VeriPackError::InvalidUtf8)?;
        Ok(String::from(s))
    }

    fn hash_tree_root(&self) -> Chunk {
        let bytes = self.as_bytes();
        let chunks = pack_bytes_to_chunks(bytes);
        mix_in_length(merkleize_chunks(&chunks), bytes.len())
    }
}

impl<T: VeriPack> VeriPack for Vec<T> {
    fn encode(&self, buf: &mut Vec<u8>) {
        let len = u32::try_from(self.len()).expect("Vec exceeds u32::MAX");
        buf.extend_from_slice(&len.to_le_bytes());
        for item in self {
            item.encode(buf);
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        let len_bytes = reader.read_array::<4>()?;
        let count = u32::from_le_bytes(len_bytes) as usize;
        if count > reader.remaining() {
            return Err(VeriPackError::LengthOutOfBounds {
                declared: count,
                remaining: reader.remaining(),
            });
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(T::decode(reader)?);
        }
        Ok(out)
    }

    fn hash_tree_root(&self) -> Chunk {
        let chunks: Vec<Chunk> = self.iter().map(|item| item.hash_tree_root()).collect();
        mix_in_length(merkleize_chunks(&chunks), self.len())
    }
}

impl<K: VeriPack + Ord, V: VeriPack> VeriPack for BTreeMap<K, V> {
    fn encode(&self, buf: &mut Vec<u8>) {
        let len = u32::try_from(self.len()).expect("BTreeMap exceeds u32::MAX");
        buf.extend_from_slice(&len.to_le_bytes());
        for (k, v) in self {
            k.encode(buf);
            v.encode(buf);
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        let len_bytes = reader.read_array::<4>()?;
        let count = u32::from_le_bytes(len_bytes) as usize;
        if count > reader.remaining() {
            return Err(VeriPackError::LengthOutOfBounds {
                declared: count,
                remaining: reader.remaining(),
            });
        }
        let mut map = BTreeMap::new();
        let mut prev_key: Option<K> = None;
        for _ in 0..count {
            let k = K::decode(reader)?;
            if let Some(prev) = &prev_key {
                if &k <= prev {
                    return Err(VeriPackError::NonCanonicalMapOrder);
                }
            }
            let v = V::decode(reader)?;
            prev_key = Some(K::from_veripack_bytes(&k.to_veripack_bytes())?);
            map.insert(k, v);
        }
        Ok(map)
    }

    fn hash_tree_root(&self) -> Chunk {
        let chunks: Vec<Chunk> = self
            .iter()
            .map(|(k, v)| hash_pair(&k.hash_tree_root(), &v.hash_tree_root()))
            .collect();
        mix_in_length(merkleize_chunks(&chunks), self.len())
    }
}
