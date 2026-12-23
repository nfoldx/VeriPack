//! VeriPack Core — Hermetic SSZ + EIP-7495/7916 codec & Merkleizer stub.
//!
//! Enforces native little-endian `u128` encoding with zero floating-point types
//! and zero coupling to `psibase`, `psio`, `veritrie`, or `verivm`.

#![no_std]

pub const CHUNK_BYTES: usize = 32;
pub const U128_BYTES: usize = 16;

/// Canonical 32-byte Merkle chunk / digest.
pub type Chunk = [u8; CHUNK_BYTES];

/// Encode a native `u128` into a 16-byte little-endian Layer 1 wire buffer.
#[inline]
pub const fn encode_u128_le(value: u128) -> [u8; U128_BYTES] {
    value.to_le_bytes()
}

/// Decode a native `u128` from a 16-byte little-endian Layer 1 wire slice.
#[inline]
pub fn decode_u128_le(bytes: &[u8]) -> Option<u128> {
    if bytes.len() != U128_BYTES {
        return None;
    }
    let mut arr = [0u8; U128_BYTES];
    arr.copy_from_slice(bytes);
    Some(u128::from_le_bytes(arr))
}

/// Pack a native `u128` into a canonical 32-byte zero-padded Layer 2 Merkle chunk.
#[inline]
pub fn u128_to_chunk(value: u128) -> Chunk {
    let mut chunk = [0u8; CHUNK_BYTES];
    chunk[..U128_BYTES].copy_from_slice(&value.to_le_bytes());
    chunk
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u128_roundtrip_and_chunk_padding() {
        let v: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
        let wire = encode_u128_le(v);
        assert_eq!(decode_u128_le(&wire), Some(v));
        assert_eq!(decode_u128_le(&wire[..15]), None);

        let chunk = u128_to_chunk(v);
        assert_eq!(&chunk[..16], &wire);
        assert_eq!(&chunk[16..], &[0u8; 16]);
    }
}
