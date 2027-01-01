#[cfg(feature = "field-proofs")]
use veripack::{build_field_inclusion_proof, verify_field_inclusion_proof};
use veripack::{
    validate_schema_type, Bps, ByteList, Chunk, DecimalError, FixedDecimal, UFixed, VeriPack,
    VeriPackError,
};

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn decode_hex_32(hex: &str) -> Chunk {
    let bytes = decode_hex(hex);
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, VeriPack)]
struct SettlementRecordV1 {
    amount: u128,
    fee_bps: u16,
    active: bool,
    commitment: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, VeriPack)]
enum SampleUnion {
    Empty,
    Amount(u64),
}

#[test]
fn veripack_v1_golden_conformance_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../conformance/vectors/veripack-v1.json"
    ))
    .unwrap();
    assert_eq!(vectors["version"].as_str().unwrap(), "veripack.schema.v1");

    // 1. Primitives
    for p in vectors["primitives"].as_array().unwrap() {
        let expected_hex = p["canonicalHex"].as_str().unwrap();
        let expected_root = p["hashTreeRootHex"].as_str().unwrap();
        match p["type"].as_str().unwrap() {
            "bool" => {
                let v = p["value"].as_bool().unwrap();
                let wire = v.to_veripack_bytes();
                assert_eq!(encode_hex(&wire), expected_hex);
                assert_eq!(bool::from_veripack_bytes(&wire).unwrap(), v);
                assert_eq!(encode_hex(&v.hash_tree_root()), expected_root);
            }
            "u8" => {
                let v = p["value"].as_u64().unwrap() as u8;
                let wire = v.to_veripack_bytes();
                assert_eq!(encode_hex(&wire), expected_hex);
                assert_eq!(u8::from_veripack_bytes(&wire).unwrap(), v);
                assert_eq!(encode_hex(&v.hash_tree_root()), expected_root);
            }
            "u16" => {
                let v = p["value"].as_u64().unwrap() as u16;
                let wire = v.to_veripack_bytes();
                assert_eq!(encode_hex(&wire), expected_hex);
                assert_eq!(u16::from_veripack_bytes(&wire).unwrap(), v);
                assert_eq!(encode_hex(&v.hash_tree_root()), expected_root);
            }
            "u64" => {
                let v: u64 = p["value"].as_str().unwrap().parse().unwrap();
                let wire = v.to_veripack_bytes();
                assert_eq!(encode_hex(&wire), expected_hex);
                assert_eq!(u64::from_veripack_bytes(&wire).unwrap(), v);
                assert_eq!(encode_hex(&v.hash_tree_root()), expected_root);
            }
            "u128" => {
                let v: u128 = p["value"].as_str().unwrap().parse().unwrap();
                let wire = v.to_veripack_bytes();
                assert_eq!(encode_hex(&wire), expected_hex);
                assert_eq!(u128::from_veripack_bytes(&wire).unwrap(), v);
                assert_eq!(encode_hex(&v.hash_tree_root()), expected_root);
            }
            "[u8; 32]" => {
                let v = decode_hex_32(p["valueHex"].as_str().unwrap());
                let wire = v.to_veripack_bytes();
                assert_eq!(encode_hex(&wire), expected_hex);
                assert_eq!(<[u8; 32]>::from_veripack_bytes(&wire).unwrap(), v);
                assert_eq!(encode_hex(&v.hash_tree_root()), expected_root);
            }
            other => panic!("unexpected primitive vector type: {other}"),
        }
    }

    // 2. Length-prefixed bytes
    for b in vectors["lengthPrefixedBytes"].as_array().unwrap() {
        let bl = ByteList(b["utf8"].as_str().unwrap().as_bytes().to_vec());
        let wire = bl.to_veripack_bytes();
        assert_eq!(encode_hex(&wire), b["canonicalHex"].as_str().unwrap());
        assert_eq!(ByteList::from_veripack_bytes(&wire).unwrap(), bl);
        assert_eq!(
            encode_hex(&bl.hash_tree_root()),
            b["hashTreeRootHex"].as_str().unwrap()
        );
    }

    // 3. Container + Field-Inclusion Proofs
    let c = &vectors["containers"][0];
    let fields = c["fields"].as_array().unwrap();
    let rec = SettlementRecordV1 {
        amount: fields[0]["value"].as_str().unwrap().parse().unwrap(),
        fee_bps: fields[1]["value"].as_u64().unwrap() as u16,
        active: fields[2]["value"].as_bool().unwrap(),
        commitment: decode_hex_32(fields[3]["valueHex"].as_str().unwrap()),
    };
    let wire = rec.to_veripack_bytes();
    assert_eq!(encode_hex(&wire), c["canonicalHex"].as_str().unwrap());
    assert_eq!(SettlementRecordV1::from_veripack_bytes(&wire).unwrap(), rec);
    let root = rec.hash_tree_root();
    assert_eq!(encode_hex(&root), c["hashTreeRootHex"].as_str().unwrap());

    #[cfg(feature = "field-proofs")]
    {
        let field_chunks = vec![
            rec.amount.hash_tree_root(),
            rec.fee_bps.hash_tree_root(),
            rec.active.hash_tree_root(),
            rec.commitment.hash_tree_root(),
        ];
        for fp in c["fieldInclusionProofs"].as_array().unwrap() {
            let idx = fp["fieldIndex"].as_u64().unwrap() as usize;
            let proof = build_field_inclusion_proof(&field_chunks, idx).unwrap();
            assert_eq!(
                proof.generalized_index,
                fp["generalizedIndex"].as_u64().unwrap() as usize
            );
            assert_eq!(encode_hex(&proof.leaf), fp["leafHex"].as_str().unwrap());
            let expected_branch: Vec<String> = fp["branchHex"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            let actual_branch: Vec<String> = proof.branch.iter().map(|b| encode_hex(b)).collect();
            assert_eq!(actual_branch, expected_branch);
            assert!(verify_field_inclusion_proof(&proof, &root));

            let mut tampered = proof.clone();
            tampered.leaf[0] ^= 0xff;
            assert!(!verify_field_inclusion_proof(&tampered, &root));
        }
        for mp in c["redactedMultiproofs"].as_array().unwrap() {
            let indices: Vec<usize> = mp["revealedIndices"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap() as usize)
                .collect();
            let proof = veripack::build_redacted_multiproof(&field_chunks, &indices).unwrap();
            let expected_revealed: Vec<(usize, String)> = mp["revealed"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| {
                    (
                        n["generalizedIndex"].as_u64().unwrap() as usize,
                        n["chunkHex"].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            let actual_revealed: Vec<(usize, String)> = proof
                .revealed
                .iter()
                .map(|(g, ch)| (*g, encode_hex(ch)))
                .collect();
            assert_eq!(actual_revealed, expected_revealed);

            let expected_siblings: Vec<(usize, String)> = mp["redactedSiblings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| {
                    (
                        n["generalizedIndex"].as_u64().unwrap() as usize,
                        n["chunkHex"].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            let actual_siblings: Vec<(usize, String)> = proof
                .redacted_siblings
                .iter()
                .map(|(g, ch)| (*g, encode_hex(ch)))
                .collect();
            assert_eq!(actual_siblings, expected_siblings);
            assert!(veripack::verify_redacted_multiproof(&proof, &root));
        }
    }

    // 4. Tagged Unions
    let u = &vectors["taggedUnions"][0];
    let val = SampleUnion::Amount(u["payloadValue"].as_str().unwrap().parse().unwrap());
    let u_wire = val.to_veripack_bytes();
    assert_eq!(encode_hex(&u_wire), u["canonicalHex"].as_str().unwrap());
    assert_eq!(SampleUnion::from_veripack_bytes(&u_wire).unwrap(), val);
    assert_eq!(
        encode_hex(&val.hash_tree_root()),
        u["hashTreeRootHex"].as_str().unwrap()
    );

    // 5. Malformed / Non-Canonical Rejections
    for bad in vectors["rejectedMalformed"].as_array().unwrap() {
        let raw = decode_hex(bad["inputHex"].as_str().unwrap());
        match bad["type"].as_str().unwrap() {
            "bool" => assert!(matches!(
                bool::from_veripack_bytes(&raw),
                Err(VeriPackError::NonCanonicalBool(_))
            )),
            "u16" => assert!(matches!(
                u16::from_veripack_bytes(&raw),
                Err(VeriPackError::TrailingBytes(_))
            )),
            "u128" => assert!(matches!(
                u128::from_veripack_bytes(&raw),
                Err(VeriPackError::TruncatedInput)
            )),
            "bytes" => assert!(matches!(
                ByteList::from_veripack_bytes(&raw),
                Err(VeriPackError::LengthOutOfBounds { .. })
            )),
            "union(2)" => assert!(matches!(
                SampleUnion::from_veripack_bytes(&raw),
                Err(VeriPackError::InvalidUnionTag(2))
            )),
            other => panic!("unexpected malformed vector type: {other}"),
        }
    }

    // 6. Float Rejections
    for f in vectors["rejectedFloats"].as_array().unwrap() {
        assert_eq!(
            validate_schema_type(f["schemaType"].as_str().unwrap()),
            Err(VeriPackError::FloatForbidden)
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, VeriPack)]
struct FixedPointOrder {
    price: UFixed<6>,
    pnl: FixedDecimal<2>,
    fee: Bps,
}

#[test]
fn fixed_point_wrappers_wire_and_decimal_invariants() {
    // Wire & Merkle identity with raw integer primitives
    let price = UFixed::<6>::parse_decimal("123.45").unwrap();
    assert_eq!(price.raw(), 123_450_000u128);
    assert_eq!(price.to_string(), "123.450000");
    assert_eq!(price.to_veripack_bytes(), 123_450_000u128.to_veripack_bytes());
    assert_eq!(price.hash_tree_root(), 123_450_000u128.hash_tree_root());
    assert_eq!(
        UFixed::<6>::from_veripack_bytes(&price.to_veripack_bytes()).unwrap(),
        price
    );

    let pnl = FixedDecimal::<2>::parse_decimal("-0.05").unwrap();
    assert_eq!(pnl.raw(), -5i128);
    assert_eq!(pnl.to_string(), "-0.05");
    assert_eq!(pnl.to_veripack_bytes(), (-5i128).to_veripack_bytes());
    assert_eq!(pnl.hash_tree_root(), (-5i128).hash_tree_root());
    assert_eq!(
        FixedDecimal::<2>::from_veripack_bytes(&pnl.to_veripack_bytes()).unwrap(),
        pnl
    );

    let fee = Bps::new(250);
    assert!(fee.is_within_100_percent());
    assert_eq!(fee.apply_floor(1_000_000), Some(25_000));
    assert_eq!(fee.to_veripack_bytes(), 250u16.to_veripack_bytes());
    assert_eq!(fee.hash_tree_root(), 250u16.hash_tree_root());
    assert!(!Bps::new(15_000).is_within_100_percent());

    // Struct derive round-trip
    let order = FixedPointOrder { price, pnl, fee };
    let wire = order.to_veripack_bytes();
    assert_eq!(FixedPointOrder::from_veripack_bytes(&wire).unwrap(), order);

    // Boundary cases: scale 0, leading dot, i128::MIN, u128::MAX
    assert_eq!(UFixed::<0>::parse_decimal("42").unwrap().to_string(), "42");
    assert_eq!(UFixed::<6>::parse_decimal(".5").unwrap().to_string(), "0.500000");
    let min_dec = FixedDecimal::<0>::parse_decimal("-170141183460469231731687303715884105728").unwrap();
    assert_eq!(min_dec.raw(), i128::MIN);
    assert_eq!(min_dec.to_string(), "-170141183460469231731687303715884105728");

    // Rejections: negative unsigned, precision exceeded, invalid syntax, overflow, scale > 38
    assert_eq!(UFixed::<6>::parse_decimal("-1.0"), Err(DecimalError::NegativeUnsigned));
    assert_eq!(
        UFixed::<2>::parse_decimal("1.234"),
        Err(DecimalError::PrecisionExceeded { found: 3, max: 2 })
    );
    assert_eq!(UFixed::<2>::parse_decimal(""), Err(DecimalError::InvalidSyntax));
    assert_eq!(UFixed::<2>::parse_decimal("."), Err(DecimalError::InvalidSyntax));
    assert_eq!(UFixed::<2>::parse_decimal("1.2.3"), Err(DecimalError::InvalidSyntax));
    assert_eq!(UFixed::<2>::parse_decimal("12a"), Err(DecimalError::InvalidSyntax));
    assert_eq!(
        FixedDecimal::<0>::parse_decimal("170141183460469231731687303715884105728"),
        Err(DecimalError::Overflow)
    );
    assert_eq!(UFixed::<39>::parse_decimal("1"), Err(DecimalError::ScaleTooLarge(39)));
}

#[cfg(feature = "canonical-float")]
#[test]
fn canonical_float_wrappers_enforce_1_to_1_finite_invariants() {
    use veripack::{CanonicalF32, CanonicalF64};

    #[derive(Debug, Clone, PartialEq, Eq, VeriPack)]
    struct TelemetryPoint {
        lat: CanonicalF64,
        lon: CanonicalF64,
        alt_m: CanonicalF32,
    }

    // Presence & exact IEEE-754 LE wire parity with TS
    let f32_val = CanonicalF32::try_new(1.5).unwrap();
    assert_eq!(encode_hex(&f32_val.to_veripack_bytes()), "0000c03f");
    assert_eq!(
        CanonicalF32::from_veripack_bytes(&f32_val.to_veripack_bytes()).unwrap(),
        f32_val
    );

    let f64_val = CanonicalF64::try_new(-42.25).unwrap();
    assert_eq!(encode_hex(&f64_val.to_veripack_bytes()), "00000000002045c0");
    assert_eq!(
        CanonicalF64::from_veripack_bytes(&f64_val.to_veripack_bytes()).unwrap(),
        f64_val
    );

    // -0.0 normalizes to +0.0 on construction
    let neg_zero_32 = CanonicalF32::try_new(-0.0).unwrap();
    assert_eq!(neg_zero_32.to_bits(), 0);
    assert_eq!(encode_hex(&neg_zero_32.to_veripack_bytes()), "00000000");

    let neg_zero_64 = CanonicalF64::try_new(-0.0).unwrap();
    assert_eq!(neg_zero_64.to_bits(), 0);
    assert_eq!(
        encode_hex(&neg_zero_64.to_veripack_bytes()),
        "0000000000000000"
    );

    // Struct derive round-trip
    let pt = TelemetryPoint {
        lat: CanonicalF64::try_new(37.7749).unwrap(),
        lon: CanonicalF64::try_new(-122.4194).unwrap(),
        alt_m: CanonicalF32::try_new(15.25).unwrap(),
    };
    let wire = pt.to_veripack_bytes();
    assert_eq!(TelemetryPoint::from_veripack_bytes(&wire).unwrap(), pt);

    // Rejections on construction: NaN, +Inf, -Inf
    assert_eq!(CanonicalF32::try_new(f32::NAN), Err(VeriPackError::NonCanonicalFloat));
    assert_eq!(CanonicalF32::try_new(f32::INFINITY), Err(VeriPackError::NonCanonicalFloat));
    assert_eq!(CanonicalF32::try_new(f32::NEG_INFINITY), Err(VeriPackError::NonCanonicalFloat));
    assert_eq!(CanonicalF64::try_new(f64::NAN), Err(VeriPackError::NonCanonicalFloat));
    assert_eq!(CanonicalF64::try_new(f64::INFINITY), Err(VeriPackError::NonCanonicalFloat));
    assert_eq!(CanonicalF64::try_new(f64::NEG_INFINITY), Err(VeriPackError::NonCanonicalFloat));

    // Rejections on wire decode: -0.0, qNaN, sNaN, +Inf, -Inf
    for bad32 in [
        0x8000_0000u32, // -0.0
        0x7fc0_0000u32, // qNaN
        0x7f80_0001u32, // sNaN
        0x7f80_0000u32, // +Inf
        0xff80_0000u32, // -Inf
    ] {
        assert_eq!(
            CanonicalF32::from_veripack_bytes(&bad32.to_le_bytes()),
            Err(VeriPackError::NonCanonicalFloat)
        );
    }
    for bad64 in [
        0x8000_0000_0000_0000u64, // -0.0
        0x7ff8_0000_0000_0000u64, // qNaN
        0x7ff0_0000_0000_0001u64, // sNaN
        0x7ff0_0000_0000_0000u64, // +Inf
        0xfff0_0000_0000_0000u64, // -Inf
    ] {
        assert_eq!(
            CanonicalF64::from_veripack_bytes(&bad64.to_le_bytes()),
            Err(VeriPackError::NonCanonicalFloat)
        );
    }
}

#[cfg(feature = "field-proofs")]
#[test]
fn redacted_multiproof_deduplication_and_tamper_rejection() {
    use veripack::{build_redacted_multiproof, merkleize_chunks, verify_redacted_multiproof};

    // 8-field container: reveal fields [5, 6, 7] while redacting fields [0..5]
    let chunks: Vec<Chunk> = (0u8..8).map(|i| [i.wrapping_add(1); 32]).collect();
    let root = merkleize_chunks(&chunks);

    let proof = build_redacted_multiproof(&chunks, &[5, 6, 7]).unwrap();
    // Adjacent fields [6, 7] share parent; [5] needs only sibling 4 (gindex 12) + left subtree root (gindex 2)
    assert_eq!(proof.revealed.len(), 3);
    assert_eq!(proof.redacted_siblings.len(), 2);
    assert_eq!(
        proof
            .redacted_siblings
            .iter()
            .map(|(g, _)| *g)
            .collect::<Vec<_>>(),
        vec![2, 12]
    );
    assert!(verify_redacted_multiproof(&proof, &root));

    // Tampering any revealed chunk fails verification
    let mut bad_leaf = proof.clone();
    bad_leaf.revealed[0].1[0] ^= 0xff;
    assert!(!verify_redacted_multiproof(&bad_leaf, &root));

    // Dropping a required redacted sibling fails verification
    let mut missing_sib = proof.clone();
    missing_sib.redacted_siblings.pop();
    assert!(!verify_redacted_multiproof(&missing_sib, &root));

    // Single-field multiproof and full-reveal multiproof (0 siblings) both verify
    let single = build_redacted_multiproof(&chunks, &[0]).unwrap();
    assert_eq!(single.redacted_siblings.len(), 3);
    assert!(verify_redacted_multiproof(&single, &root));

    let all = build_redacted_multiproof(&chunks, &[0, 1, 2, 3, 4, 5, 6, 7]).unwrap();
    assert!(all.redacted_siblings.is_empty());
    assert!(verify_redacted_multiproof(&all, &root));

    // Out-of-bounds or empty indices rejected
    assert_eq!(
        build_redacted_multiproof(&chunks, &[]),
        Err(VeriPackError::InvalidProofIndex)
    );
    assert_eq!(
        build_redacted_multiproof(&chunks, &[8]),
        Err(VeriPackError::InvalidProofIndex)
    );
}


