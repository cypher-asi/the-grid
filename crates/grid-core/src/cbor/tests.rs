use serde::{Deserialize, Serialize};

use super::*;
use crate::{ProgramDescriptor, ProgramId, SectorId};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Sample {
    n: u64,
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    opt: Option<u32>,
}

fn sample() -> Sample {
    Sample {
        n: 500,
        data: vec![1, 2, 3],
        opt: None,
    }
}

#[test]
fn round_trip_struct() {
    let value = sample();
    let bytes = encode_canonical(&value).expect("encode");
    let decoded: Sample = decode_canonical(&bytes).expect("decode");
    assert_eq!(decoded, value);
}

#[test]
fn round_trip_grid_types() {
    let pid = ProgramId::from([7u8; 32]);
    let bytes = encode_canonical(&pid).expect("encode");
    assert_eq!(decode_canonical::<ProgramId>(&bytes).expect("decode"), pid);

    let sid = SectorId::from_bytes(vec![9u8; 5]);
    let bytes = encode_canonical(&sid).expect("encode");
    assert_eq!(decode_canonical::<SectorId>(&bytes).expect("decode"), sid);

    let desc = ProgramDescriptor {
        name: "p".into(),
        version: "1".into(),
    };
    let bytes = desc.encode_canonical().expect("encode");
    assert_eq!(
        ProgramDescriptor::decode_canonical(&bytes).expect("decode"),
        desc
    );
}

#[test]
fn trailing_bytes_rejected() {
    let mut bytes = encode_canonical(&sample()).expect("encode");
    bytes.push(0x00);
    assert!(decode_canonical::<Sample>(&bytes).is_err());
    assert!(decode_cbor_lenient::<Sample>(&bytes).is_err());
}

#[test]
fn trailing_second_item_rejected() {
    let mut bytes = encode_canonical(&1u64).expect("encode");
    bytes.extend_from_slice(&encode_canonical(&2u64).expect("encode"));
    assert!(decode_canonical::<u64>(&bytes).is_err());
    assert!(decode_cbor_lenient::<u64>(&bytes).is_err());
}

#[test]
fn non_minimal_integer_rejected() {
    // 1 encoded with a one-byte argument (0x18 0x01) instead of inline (0x01).
    let non_minimal = [0x18, 0x01];
    assert!(decode_canonical::<u64>(&non_minimal).is_err());
    assert_eq!(decode_canonical::<u64>(&[0x01]).expect("minimal"), 1);
}

#[test]
fn non_minimal_integer_in_struct_rejected() {
    let canonical = encode_canonical(&sample()).expect("encode");
    // 500 is encoded as 0x19 0x01 0xF4; re-encode it with a 4-byte argument.
    let pos = canonical
        .windows(3)
        .position(|w| w == [0x19, 0x01, 0xF4])
        .expect("500 present");
    let mut bytes = canonical[..pos].to_vec();
    bytes.extend_from_slice(&[0x1A, 0x00, 0x00, 0x01, 0xF4]);
    bytes.extend_from_slice(&canonical[pos + 3..]);

    assert!(decode_canonical::<Sample>(&bytes).is_err());
    assert_eq!(
        decode_cbor_lenient::<Sample>(&bytes).expect("lenient"),
        sample()
    );
}

#[test]
fn explicit_null_for_skipped_field_rejected() {
    // Map of 3 pairs where `opt` is an explicit null; canonical form omits it.
    let mut bytes = vec![0xA3];
    bytes.extend_from_slice(&[0x61, b'n', 0x19, 0x01, 0xF4]);
    bytes.extend_from_slice(&[0x64, b'd', b'a', b't', b'a', 0x43, 1, 2, 3]);
    bytes.extend_from_slice(&[0x63, b'o', b'p', b't', 0xF6]);
    assert!(decode_canonical::<Sample>(&bytes).is_err());
    assert_eq!(
        decode_cbor_lenient::<Sample>(&bytes).expect("lenient"),
        sample()
    );
}

#[test]
fn lenient_accepts_non_canonical_encoding() {
    // Indefinite-length byte string (0x5F ... 0xFF) holding one chunk.
    let indefinite = [0x5F, 0x42, 0xAA, 0xBB, 0xFF];
    let lenient: serde_bytes::ByteBuf = decode_cbor_lenient(&indefinite).expect("lenient");
    assert_eq!(lenient.as_slice(), &[0xAA, 0xBB]);
    assert!(decode_canonical::<serde_bytes::ByteBuf>(&indefinite).is_err());

    assert_eq!(
        decode_cbor_lenient::<u64>(&[0x18, 0x01]).expect("lenient"),
        1
    );
}

#[test]
fn empty_input_rejected() {
    assert!(decode_canonical::<u64>(&[]).is_err());
    assert!(decode_cbor_lenient::<u64>(&[]).is_err());
}
