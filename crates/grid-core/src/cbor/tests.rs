use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{decode_canonical, decode_cbor_lenient, encode_canonical};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Pair {
    a: u8,
    b: u8,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct WithOptional {
    a: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<u8>,
}

#[test]
fn round_trips_still_work() {
    let pair = Pair { a: 1, b: 2 };
    let bytes = encode_canonical(&pair).unwrap();
    assert_eq!(decode_canonical::<Pair>(&bytes).unwrap(), pair);

    let big = u64::MAX;
    let bytes = encode_canonical(&big).unwrap();
    assert_eq!(decode_canonical::<u64>(&bytes).unwrap(), big);

    let blob = serde_bytes::ByteBuf::from(vec![7u8; 300]);
    let bytes = encode_canonical(&blob).unwrap();
    assert_eq!(
        decode_canonical::<serde_bytes::ByteBuf>(&bytes).unwrap(),
        blob
    );

    let map: BTreeMap<String, u32> = [("z".into(), 1), ("a".into(), 2)].into();
    let bytes = encode_canonical(&map).unwrap();
    assert_eq!(
        decode_canonical::<BTreeMap<String, u32>>(&bytes).unwrap(),
        map
    );

    for value in [
        WithOptional { a: 1, note: None },
        WithOptional {
            a: 1,
            note: Some(9),
        },
    ] {
        let bytes = encode_canonical(&value).unwrap();
        assert_eq!(decode_canonical::<WithOptional>(&bytes).unwrap(), value);
    }
}

#[test]
fn trailing_bytes_rejected() {
    let mut bytes = encode_canonical(&Pair { a: 1, b: 2 }).unwrap();
    bytes.push(0x00);
    assert!(decode_canonical::<Pair>(&bytes).is_err());
    assert!(decode_cbor_lenient::<Pair>(&bytes).is_err());
}

#[test]
fn empty_input_rejected() {
    assert!(decode_canonical::<u8>(&[]).is_err());
}

/// Each case is a valid but non-canonical encoding of a value whose
/// canonical form is known. Strict decoding must reject it; lenient decoding
/// accepts it, which shows the rejection comes from the canonical-form check.
#[test]
fn non_canonical_integers_rejected() {
    let cases: &[(&str, &[u8])] = &[
        ("1 as one-byte argument", &[0x18, 0x01]),
        ("1 as two-byte argument", &[0x19, 0x00, 0x01]),
        (
            "1 as eight-byte argument",
            &[0x1b, 0, 0, 0, 0, 0, 0, 0, 0x01],
        ),
    ];
    for (name, bytes) in cases {
        assert!(decode_canonical::<u64>(bytes).is_err(), "{name}");
        assert_eq!(decode_cbor_lenient::<u64>(bytes).unwrap(), 1, "{name}");
    }
}

#[test]
fn non_minimal_byte_string_length_rejected() {
    let bytes = [0x58, 0x02, 0xAA, 0xBB];
    assert!(decode_canonical::<serde_bytes::ByteBuf>(&bytes).is_err());
    let lenient: serde_bytes::ByteBuf = decode_cbor_lenient(&bytes).unwrap();
    assert_eq!(lenient.as_slice(), &[0xAA, 0xBB]);
}

#[test]
fn indefinite_length_array_rejected() {
    let bytes = [0x9f, 0x01, 0x02, 0xff];
    assert!(decode_canonical::<Vec<u32>>(&bytes).is_err());
    assert_eq!(decode_cbor_lenient::<Vec<u32>>(&bytes).unwrap(), vec![1, 2]);
}

#[test]
fn non_canonical_maps_rejected() {
    let canonical = encode_canonical(&Pair { a: 1, b: 2 }).unwrap();
    assert_eq!(canonical, [0xa2, 0x61, b'a', 0x01, 0x61, b'b', 0x02]);

    let cases: &[(&str, &[u8])] = &[
        (
            "indefinite-length map",
            &[0xbf, 0x61, b'a', 0x01, 0x61, b'b', 0x02, 0xff],
        ),
        (
            "fields out of order",
            &[0xa2, 0x61, b'b', 0x02, 0x61, b'a', 0x01],
        ),
        (
            "unknown extra field",
            &[0xa3, 0x61, b'a', 0x01, 0x61, b'b', 0x02, 0x61, b'c', 0x03],
        ),
    ];
    for (name, bytes) in cases {
        assert!(decode_canonical::<Pair>(bytes).is_err(), "{name}");
        assert_eq!(
            decode_cbor_lenient::<Pair>(bytes).unwrap(),
            Pair { a: 1, b: 2 },
            "{name}"
        );
    }
}

#[test]
fn explicit_null_for_skipped_field_rejected() {
    // {"a": 1, "note": null}: canonical form omits `note`.
    let bytes = [0xa2, 0x61, b'a', 0x01, 0x64, b'n', b'o', b't', b'e', 0xf6];
    assert!(decode_canonical::<WithOptional>(&bytes).is_err());
    assert_eq!(
        decode_cbor_lenient::<WithOptional>(&bytes).unwrap(),
        WithOptional { a: 1, note: None }
    );
}
