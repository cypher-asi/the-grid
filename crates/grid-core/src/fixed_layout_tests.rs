use super::*;
use crate::FieldDef;

fn layout() -> FixedLayout {
    let field = |key: &str, kind, optional| LayoutField {
        key: key.into(),
        kind,
        optional,
    };
    FixedLayout {
        name: "test".into(),
        version: 1,
        fields: vec![
            field("n", LayoutKind::U64, false),
            field("flag", LayoutKind::Bool, true),
            field("tag", LayoutKind::Bytes(FieldRows::Fixed(1)), true),
            field("body", LayoutKind::Text(FieldRows::Rest), false),
        ],
    }
}

fn record() -> Vec<FieldValue> {
    vec![
        FieldValue::U64(u64::MAX - 5),
        FieldValue::Bool(true),
        FieldValue::Bytes(vec![1, 2, 3, 4]),
        FieldValue::Text("hello".into()),
    ]
}

#[test]
fn plan_places_fields_on_rows_and_rest_takes_the_remainder() {
    let plan = layout().plan(10).expect("fits");
    let rows: Vec<(usize, usize)> = plan.fields.iter().map(|f| (f.row, f.rows)).collect();
    assert_eq!(rows, vec![(1, 1), (2, 1), (3, 1), (4, 6)]);
    assert_eq!(plan.fields[2].capacity_bytes(), 3 * 10);
    assert_eq!(plan.fields[3].capacity_bytes(), 3 * (72 - 1));
    assert!(layout().plan(4).is_err(), "no rows left for the rest");
}

#[test]
fn records_round_trip() {
    let plan = layout().plan(10).expect("fits");
    let content = plan.encode(&record()).expect("encodes");
    assert_eq!(content.len(), plan.content_len());
    assert_eq!(plan.decode(&content).expect("decodes"), record());
    let mut sparse = record();
    sparse[1] = FieldValue::Absent;
    sparse[2] = FieldValue::Absent;
    sparse[3] = FieldValue::Text(String::new());
    let content = plan.encode(&sparse).expect("encodes");
    assert_eq!(plan.decode(&content).expect("decodes"), sparse);
}

#[test]
fn encoding_rejects_missing_wrong_or_oversized_values() {
    let plan = layout().plan(10).expect("fits");
    let mut missing = record();
    missing[0] = FieldValue::Absent;
    assert!(plan.encode(&missing).is_err(), "required field absent");
    let mut wrong = record();
    wrong[1] = FieldValue::U64(1);
    assert!(plan.encode(&wrong).is_err(), "wrong type");
    let mut big = record();
    big[2] = FieldValue::Bytes(vec![0; 31]);
    assert!(plan.encode(&big).is_err(), "too long");
}

#[test]
fn decoding_rejects_non_canonical_records() {
    let plan = layout().plan(10).expect("fits");
    let content = plan.encode(&record()).expect("encodes");
    // Content index of plaintext element e is e - 1; 3 bytes per element.
    let at = |elem: usize| 3 * (elem - 1);
    let cases: [(&str, usize, u8); 6] = [
        ("reserved slot", at(5), 1),
        ("u64 top limb over 16 bits", at(12 + 2) + 2, 1),
        ("unused slot of a u64 row", at(12 + 5), 1),
        ("bool of 2", at(24 + 1), 2),
        ("byte after the length", at(36 + 3) + 1, 9),
        ("length over capacity", at(36 + 1), 31),
    ];
    for (label, index, value) in cases {
        let mut bad = content.clone();
        bad[index] = value;
        assert!(plan.decode(&bad).is_err(), "{label}");
    }
    let mut absent_but_set = plan
        .encode(&[
            FieldValue::U64(1),
            FieldValue::Absent,
            FieldValue::Absent,
            FieldValue::Text(String::new()),
        ])
        .expect("encodes");
    absent_but_set[at(24 + 1)] = 1;
    assert!(plan.decode(&absent_but_set).is_err(), "absent with value");
}

#[test]
fn layout_checks_against_its_schema_and_hashes_stably() {
    let schema = FieldSchema {
        program_name: "test".into(),
        version: 1,
        fields: vec![
            FieldDef {
                key: "n".into(),
                value_type: CborType::UnsignedInt,
                optional: false,
            },
            FieldDef {
                key: "flag".into(),
                value_type: CborType::Bool,
                optional: true,
            },
            FieldDef {
                key: "tag".into(),
                value_type: CborType::ByteString,
                optional: true,
            },
            FieldDef {
                key: "body".into(),
                value_type: CborType::TextString,
                optional: false,
            },
        ],
    };
    assert!(layout().check_against(&schema).is_ok());
    let mut other = layout();
    other.fields[0].kind = LayoutKind::Bool;
    assert!(other.check_against(&schema).is_err());
    assert_eq!(layout().hash(), layout().hash());
    assert_ne!(layout().hash(), other.hash());
}
