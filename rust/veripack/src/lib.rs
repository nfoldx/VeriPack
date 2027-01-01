//! VeriPack (`veripack.schema.v1`) — Canonical, float-free, SSZ-style Merkleizable
//! wire and storage codec for Verifiable Core state machines.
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
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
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
    NonCanonicalFloat,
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
#[cfg(feature = "field-proofs")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldInclusionProof {
    pub generalized_index: usize,
    pub leaf: Chunk,
    pub branch: Vec<Chunk>,
}

/// Build a Merkle inclusion proof for `field_index` over `chunks`.
#[cfg(feature = "field-proofs")]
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
#[cfg(feature = "field-proofs")]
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

/// Deduplicated multi-field selective-disclosure Merkle proof (`valueRedacted` multiproof).
///
/// Reveals an arbitrary subset of field chunks while redacting all other fields into the
/// minimal set of sibling subtree hashes needed to reconstruct `hash_tree_root`.
#[cfg(feature = "field-proofs")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedMultiproof {
    /// Sorted `(generalized_index, leaf_chunk)` pairs for revealed fields.
    pub revealed: Vec<(usize, Chunk)>,
    /// Sorted `(generalized_index, subtree_chunk)` pairs for redacted/auxiliary siblings.
    pub redacted_siblings: Vec<(usize, Chunk)>,
}

/// Build a minimal deduplicated `RedactedMultiproof` revealing `revealed_indices` over `chunks`.
#[cfg(feature = "field-proofs")]
pub fn build_redacted_multiproof(
    chunks: &[Chunk],
    revealed_indices: &[usize],
) -> Result<RedactedMultiproof, VeriPackError> {
    if chunks.is_empty() || revealed_indices.is_empty() {
        return Err(VeriPackError::InvalidProofIndex);
    }
    let mut indices: Vec<usize> = revealed_indices.to_vec();
    indices.sort_unstable();
    indices.dedup();
    if indices.iter().any(|&i| i >= chunks.len()) {
        return Err(VeriPackError::InvalidProofIndex);
    }

    let leaf_count = chunks.len().next_power_of_two();
    let mut tree = alloc::vec![[0u8; CHUNK_BYTES]; leaf_count * 2];
    for (i, c) in chunks.iter().enumerate() {
        tree[leaf_count + i] = *c;
    }
    for p in (1..leaf_count).rev() {
        tree[p] = hash_pair(&tree[p * 2], &tree[p * 2 + 1]);
    }

    let mut covered = alloc::collections::BTreeSet::new();
    let mut revealed = Vec::with_capacity(indices.len());
    for i in indices {
        let g = leaf_count + i;
        revealed.push((g, tree[g]));
        let mut cur = g;
        while cur >= 1 {
            covered.insert(cur);
            cur >>= 1;
        }
    }

    let mut helper_indices = alloc::collections::BTreeSet::new();
    for &node in &covered {
        if node > 1 {
            let sib = node ^ 1;
            if !covered.contains(&sib) {
                helper_indices.insert(sib);
            }
        }
    }
    let redacted_siblings = helper_indices.into_iter().map(|g| (g, tree[g])).collect();

    Ok(RedactedMultiproof {
        revealed,
        redacted_siblings,
    })
}

/// Verify a `RedactedMultiproof` against `expected_root` in a single bottom-up pass.
#[cfg(feature = "field-proofs")]
pub fn verify_redacted_multiproof(proof: &RedactedMultiproof, expected_root: &Chunk) -> bool {
    if proof.revealed.is_empty() {
        return false;
    }
    let mut nodes: BTreeMap<usize, Chunk> = BTreeMap::new();
    for &(g, chunk) in proof.revealed.iter().chain(proof.redacted_siblings.iter()) {
        if g == 0 || nodes.insert(g, chunk).is_some() {
            return false;
        }
    }
    while let Some((&max_g, _)) = nodes.iter().next_back() {
        if max_g == 1 {
            break;
        }
        let chunk = nodes.remove(&max_g).unwrap();
        let sib_g = max_g ^ 1;
        let Some(sib_chunk) = nodes.remove(&sib_g) else {
            return false;
        };
        let parent_chunk = if max_g & 1 == 0 {
            hash_pair(&chunk, &sib_chunk)
        } else {
            hash_pair(&sib_chunk, &chunk)
        };
        if nodes.insert(max_g >> 1, parent_chunk).is_some() {
            return false;
        }
    }
    nodes.len() == 1 && nodes.get(&1) == Some(expected_root)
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

// --- Exact Fixed-Point & Basis-Points Wrappers (Zero Wire-Format Change) ---

/// Errors returned when parsing exact base-10 decimals into scaled integers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecimalError {
    ScaleTooLarge(u8),
    InvalidSyntax,
    NegativeUnsigned,
    PrecisionExceeded { found: usize, max: u8 },
    Overflow,
}

/// Basis points (`1 bp = 0.01%`, `10_000 bps = 100%`).
///
/// Serializes and Merkleizes identically to `u16` (zero wire-format overhead).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct Bps(pub u16);

impl Bps {
    /// 100.00% (`10_000` basis points).
    pub const ONE_HUNDRED_PERCENT: Self = Self(10_000);

    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u16 {
        self.0
    }

    pub const fn is_within_100_percent(self) -> bool {
        self.0 <= Self::ONE_HUNDRED_PERCENT.0
    }

    /// Exact integer floor application: `floor(amount * bps / 10_000)`.
    /// Returns `None` on `u128` multiplication overflow.
    pub const fn apply_floor(self, amount: u128) -> Option<u128> {
        match amount.checked_mul(self.0 as u128) {
            Some(prod) => Some(prod / 10_000),
            None => None,
        }
    }
}

impl VeriPack for Bps {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.0.encode(buf);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        Ok(Self(u16::decode(reader)?))
    }

    fn hash_tree_root(&self) -> Chunk {
        self.0.hash_tree_root()
    }
}

fn parse_unsigned_decimal_magnitude(input: &str, scale: u8) -> Result<u128, DecimalError> {
    if scale > 38 {
        return Err(DecimalError::ScaleTooLarge(scale));
    }
    let mut parts = input.split('.');
    let int_part = parts.next().unwrap_or("");
    let frac_part = parts.next();
    if parts.next().is_some() {
        return Err(DecimalError::InvalidSyntax);
    }
    let frac_str = frac_part.unwrap_or("");
    if int_part.is_empty() && frac_str.is_empty() {
        return Err(DecimalError::InvalidSyntax);
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DecimalError::InvalidSyntax);
    }
    if frac_str.len() > scale as usize {
        return Err(DecimalError::PrecisionExceeded {
            found: frac_str.len(),
            max: scale,
        });
    }

    let mut acc: u128 = 0;
    for b in int_part.bytes() {
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u128))
            .ok_or(DecimalError::Overflow)?;
    }
    for b in frac_str.bytes() {
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u128))
            .ok_or(DecimalError::Overflow)?;
    }
    let pad_zeros = (scale as usize) - frac_str.len();
    for _ in 0..pad_zeros {
        acc = acc.checked_mul(10).ok_or(DecimalError::Overflow)?;
    }
    Ok(acc)
}

fn fmt_scaled_digits(
    f: &mut fmt::Formatter<'_>,
    negative: bool,
    abs: u128,
    scale: u8,
) -> fmt::Result {
    let sign = if negative { "-" } else { "" };
    if scale == 0 {
        return write!(f, "{sign}{abs}");
    }
    let digits = format!("{abs}");
    let scale_usize = scale as usize;
    if digits.len() <= scale_usize {
        let zeros = scale_usize - digits.len();
        write!(f, "{sign}0.")?;
        for _ in 0..zeros {
            f.write_str("0")?;
        }
        f.write_str(&digits)
    } else {
        let split = digits.len() - scale_usize;
        write!(f, "{sign}{}.{}", &digits[..split], &digits[split..])
    }
}

/// Unsigned exact fixed-point decimal with compile-time scale `10^-SCALE`.
///
/// Serializes and Merkleizes identically to `u128` (zero wire-format overhead),
/// while preventing unit/scale mismatches at compile time.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct UFixed<const SCALE: u8>(pub u128);

impl<const SCALE: u8> UFixed<SCALE> {
    pub const SCALE: u8 = SCALE;

    pub const fn from_raw(raw: u128) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u128 {
        self.0
    }

    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Parse an exact base-10 unsigned decimal string without using floats.
    pub fn parse_decimal(input: &str) -> Result<Self, DecimalError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(DecimalError::InvalidSyntax);
        }
        if trimmed.starts_with('-') {
            return Err(DecimalError::NegativeUnsigned);
        }
        let mag = parse_unsigned_decimal_magnitude(trimmed, SCALE)?;
        Ok(Self(mag))
    }
}

impl<const SCALE: u8> fmt::Display for UFixed<SCALE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_scaled_digits(f, false, self.0, SCALE)
    }
}

impl<const SCALE: u8> VeriPack for UFixed<SCALE> {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.0.encode(buf);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        Ok(Self(u128::decode(reader)?))
    }

    fn hash_tree_root(&self) -> Chunk {
        self.0.hash_tree_root()
    }
}

/// Signed exact fixed-point decimal with compile-time scale `10^-SCALE`.
///
/// Serializes and Merkleizes identically to `i128` (zero wire-format overhead),
/// while preventing unit/scale mismatches at compile time.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct FixedDecimal<const SCALE: u8>(pub i128);

impl<const SCALE: u8> FixedDecimal<SCALE> {
    pub const SCALE: u8 = SCALE;

    pub const fn from_raw(raw: i128) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> i128 {
        self.0
    }

    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Parse an exact base-10 signed decimal string without using floats.
    pub fn parse_decimal(input: &str) -> Result<Self, DecimalError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(DecimalError::InvalidSyntax);
        }
        let (negative, body) = match trimmed.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, trimmed),
        };
        let mag = parse_unsigned_decimal_magnitude(body, SCALE)?;
        if negative {
            let min_mag = (i128::MAX as u128) + 1;
            if mag == min_mag {
                Ok(Self(i128::MIN))
            } else if mag <= i128::MAX as u128 {
                Ok(Self(-(mag as i128)))
            } else {
                Err(DecimalError::Overflow)
            }
        } else if mag <= i128::MAX as u128 {
            Ok(Self(mag as i128))
        } else {
            Err(DecimalError::Overflow)
        }
    }
}

impl<const SCALE: u8> fmt::Display for FixedDecimal<SCALE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_scaled_digits(f, self.0 < 0, self.0.unsigned_abs(), SCALE)
    }
}

impl<const SCALE: u8> VeriPack for FixedDecimal<SCALE> {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.0.encode(buf);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        Ok(Self(i128::decode(reader)?))
    }

    fn hash_tree_root(&self) -> Chunk {
        self.0.hash_tree_root()
    }
}

// --- Opt-in Canonical Finite IEEE-754 Wrappers (`feature = "canonical-float"`) ---
//
// Bare `f32`/`f64` remain compile-time rejected by `#[derive(VeriPack)]` and
// `validate_schema_type`. These opt-in wrappers exist for cross-chain/non-financial
// payloads (e.g., Solana/AntelopeIO interop, telemetry, coordinates) and enforce
// strict 1:1 canonicality:
//   - Rejects `NaN` and `±Infinity` on both construction and decode.
//   - Normalizes `-0.0` -> `+0.0` on construction (`try_new`).
//   - Rejects wire `-0.0` (`0x8000_0000` / `0x8000_0000_0000_0000`) on decode.
// Note: Not compatible with Verifiable Core `VeriVM` float-free Wasm arithmetic.

/// Opt-in canonical finite IEEE-754 `f32` wrapper (excludes `NaN`, `±Inf`, and `-0.0`).
#[cfg(feature = "canonical-float")]
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct CanonicalF32(u32);

#[cfg(feature = "canonical-float")]
impl CanonicalF32 {
    const NEG_ZERO_BITS: u32 = 0x8000_0000;
    const EXP_MASK: u32 = 0x7f80_0000;

    /// Construct from a finite `f32`, normalizing `-0.0` to `+0.0`.
    pub fn try_new(v: f32) -> Result<Self, VeriPackError> {
        if !v.is_finite() {
            return Err(VeriPackError::NonCanonicalFloat);
        }
        let bits = if v == 0.0 { 0 } else { v.to_bits() };
        Ok(Self(bits))
    }

    /// Construct from raw IEEE-754 little-endian bit representation, rejecting
    /// `NaN`, `±Infinity`, and `-0.0`.
    pub const fn from_canonical_bits(bits: u32) -> Result<Self, VeriPackError> {
        if bits == Self::NEG_ZERO_BITS || (bits & Self::EXP_MASK) == Self::EXP_MASK {
            return Err(VeriPackError::NonCanonicalFloat);
        }
        Ok(Self(bits))
    }

    pub const fn to_bits(self) -> u32 {
        self.0
    }

    pub fn as_f32(self) -> f32 {
        f32::from_bits(self.0)
    }
}

#[cfg(feature = "canonical-float")]
impl PartialOrd for CanonicalF32 {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(feature = "canonical-float")]
impl Ord for CanonicalF32 {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_f32().total_cmp(&other.as_f32())
    }
}

#[cfg(feature = "canonical-float")]
impl fmt::Display for CanonicalF32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_f32())
    }
}

#[cfg(feature = "canonical-float")]
impl VeriPack for CanonicalF32 {
    fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.0.to_le_bytes());
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        let bits = u32::from_le_bytes(reader.read_array::<4>()?);
        Self::from_canonical_bits(bits)
    }

    fn hash_tree_root(&self) -> Chunk {
        pad_chunk(&self.0.to_le_bytes())
    }
}

/// Opt-in canonical finite IEEE-754 `f64` wrapper (excludes `NaN`, `±Inf`, and `-0.0`).
#[cfg(feature = "canonical-float")]
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct CanonicalF64(u64);

#[cfg(feature = "canonical-float")]
impl CanonicalF64 {
    const NEG_ZERO_BITS: u64 = 0x8000_0000_0000_0000;
    const EXP_MASK: u64 = 0x7ff0_0000_0000_0000;

    /// Construct from a finite `f64`, normalizing `-0.0` to `+0.0`.
    pub fn try_new(v: f64) -> Result<Self, VeriPackError> {
        if !v.is_finite() {
            return Err(VeriPackError::NonCanonicalFloat);
        }
        let bits = if v == 0.0 { 0 } else { v.to_bits() };
        Ok(Self(bits))
    }

    /// Construct from raw IEEE-754 little-endian bit representation, rejecting
    /// `NaN`, `±Infinity`, and `-0.0`.
    pub const fn from_canonical_bits(bits: u64) -> Result<Self, VeriPackError> {
        if bits == Self::NEG_ZERO_BITS || (bits & Self::EXP_MASK) == Self::EXP_MASK {
            return Err(VeriPackError::NonCanonicalFloat);
        }
        Ok(Self(bits))
    }

    pub const fn to_bits(self) -> u64 {
        self.0
    }

    pub fn as_f64(self) -> f64 {
        f64::from_bits(self.0)
    }
}

#[cfg(feature = "canonical-float")]
impl PartialOrd for CanonicalF64 {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(feature = "canonical-float")]
impl Ord for CanonicalF64 {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_f64().total_cmp(&other.as_f64())
    }
}

#[cfg(feature = "canonical-float")]
impl fmt::Display for CanonicalF64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_f64())
    }
}

#[cfg(feature = "canonical-float")]
impl VeriPack for CanonicalF64 {
    fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.0.to_le_bytes());
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, VeriPackError> {
        let bits = u64::from_le_bytes(reader.read_array::<8>()?);
        Self::from_canonical_bits(bits)
    }

    fn hash_tree_root(&self) -> Chunk {
        pad_chunk(&self.0.to_le_bytes())
    }
}
