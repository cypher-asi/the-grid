use zeroize::Zeroizing;

use super::*;

fn key() -> Secret {
    Zeroizing::new([0x42; 32])
}

fn writer(limits: RekeyLimits) -> RecordWriter<Vec<u8>> {
    RecordWriter::new(Vec::new(), key(), limits)
}

fn reader(bytes: &[u8], limits: RekeyLimits) -> RecordReader<&[u8]> {
    RecordReader::new(bytes, key(), limits)
}

/// Split a byte stream into length-prefixed records.
fn split_records(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        out.push(bytes[..4 + len].to_vec());
        bytes = &bytes[4 + len..];
    }
    out
}

async fn encode(messages: &[(u16, Vec<u8>)], limits: RekeyLimits) -> Vec<u8> {
    let mut w = writer(limits);
    for (p, m) in messages {
        w.send(*p, m).await.unwrap();
    }
    w.into_inner()
}

async fn decode_all(bytes: &[u8], limits: RekeyLimits) -> Result<Vec<(u16, Vec<u8>)>, Error> {
    let mut r = reader(bytes, limits);
    let mut out = Vec::new();
    loop {
        match r.recv().await {
            Ok(m) => out.push(m),
            Err(Error::Closed) => return Ok(out),
            Err(e) => return Err(e),
        }
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[tokio::test]
async fn round_trip_small_empty_and_fragmented() {
    let big = pattern(3 * MAX_FRAME + 5);
    let msgs = vec![(1u16, b"hi".to_vec()), (2, Vec::new()), (4, big)];
    let bytes = encode(&msgs, RekeyLimits::default()).await;
    // 1 + 1 + 4 records (3 * MAX_FRAME + 5 bytes over MAX_FRAGMENT-byte bodies).
    assert_eq!(split_records(&bytes).len(), 6);
    assert_eq!(
        decode_all(&bytes, RekeyLimits::default()).await.unwrap(),
        msgs
    );
}

#[tokio::test]
async fn exact_fragment_boundary() {
    let msgs = vec![
        (1u16, pattern(MAX_FRAGMENT)),
        (1, pattern(MAX_FRAGMENT + 1)),
    ];
    let bytes = encode(&msgs, RekeyLimits::default()).await;
    assert_eq!(split_records(&bytes).len(), 3);
    assert_eq!(
        decode_all(&bytes, RekeyLimits::default()).await.unwrap(),
        msgs
    );
}

#[tokio::test]
async fn max_message_accepted_and_over_rejected() {
    let msgs = vec![(3u16, pattern(MAX_MESSAGE))];
    let bytes = encode(&msgs, RekeyLimits::default()).await;
    assert_eq!(
        decode_all(&bytes, RekeyLimits::default()).await.unwrap(),
        msgs
    );

    let mut w = writer(RekeyLimits::default());
    let err = w.send(3, &pattern(MAX_MESSAGE + 1)).await.unwrap_err();
    assert!(matches!(err, Error::TooLong { .. }));
    assert!(w.into_inner().is_empty(), "nothing written");
}

#[tokio::test]
async fn reassembly_over_max_message_closes() {
    let mut w = writer(RekeyLimits::default());
    let chunk = pattern(MAX_FRAGMENT);
    for _ in 0..=(MAX_MESSAGE / MAX_FRAGMENT) {
        w.write_data(1, FLAG_MORE, &chunk).await.unwrap();
    }
    w.write_data(1, 0, &chunk).await.unwrap();
    let bytes = w.into_inner();
    let mut r = reader(&bytes, RekeyLimits::default());
    assert!(matches!(r.recv().await, Err(Error::TooLong { .. })));
    assert!(matches!(r.recv().await, Err(Error::Closed)));
}

#[tokio::test]
async fn fragment_protocol_change_and_unknown_flags_close() {
    let mut w = writer(RekeyLimits::default());
    w.write_data(1, FLAG_MORE, b"a").await.unwrap();
    w.write_data(2, 0, b"b").await.unwrap();
    let bytes = w.into_inner();
    assert!(matches!(
        decode_all(&bytes, RekeyLimits::default()).await,
        Err(Error::Protocol(_))
    ));

    let mut w = writer(RekeyLimits::default());
    w.write_record(1, 0x04, b"a").await.unwrap();
    let bytes = w.into_inner();
    assert!(matches!(
        decode_all(&bytes, RekeyLimits::default()).await,
        Err(Error::Protocol(_))
    ));
}

#[tokio::test]
async fn malformed_rekey_record_closes() {
    for (protocol, flags, body) in [(1u16, FLAG_REKEY, &b""[..]), (0, 0x03, b""), (0, 2, b"x")] {
        let mut w = writer(RekeyLimits::default());
        w.write_record(protocol, flags, body).await.unwrap();
        let bytes = w.into_inner();
        assert!(matches!(
            decode_all(&bytes, RekeyLimits::default()).await,
            Err(Error::Protocol(_))
        ));
    }
}

async fn three_records() -> Vec<Vec<u8>> {
    let msgs = vec![
        (1u16, b"a".to_vec()),
        (1, b"b".to_vec()),
        (1, b"c".to_vec()),
    ];
    split_records(&encode(&msgs, RekeyLimits::default()).await)
}

#[tokio::test]
async fn replay_reorder_drop_and_flip_fail() {
    let r = three_records().await;
    let cases: Vec<Vec<u8>> = vec![
        [r[0].clone(), r[0].clone()].concat(),
        [r[1].clone(), r[0].clone()].concat(),
        [r[0].clone(), r[2].clone()].concat(),
        {
            let mut f = r[0].clone();
            f[10] ^= 0x01;
            f
        },
        {
            let mut f = r[0].clone();
            let last = f.len() - 1;
            f[last] ^= 0x80;
            f
        },
    ];
    for bytes in cases {
        let res = decode_all(&bytes, RekeyLimits::default()).await;
        assert!(matches!(res, Err(Error::Decrypt(_))), "{res:?}");
    }
}

#[tokio::test]
async fn bad_lengths_and_truncation_fail() {
    let r = three_records().await;
    let mut huge = ((MAX_FRAME + TAG_LEN + 1) as u32).to_be_bytes().to_vec();
    huge.extend_from_slice(&[0u8; 64]);
    let tiny = ((MIN_CIPHERTEXT - 1) as u32).to_be_bytes().to_vec();
    let truncated = r[0][..r[0].len() - 1].to_vec();
    assert!(matches!(
        decode_all(&huge, RekeyLimits::default()).await,
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        decode_all(&tiny, RekeyLimits::default()).await,
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        decode_all(&truncated, RekeyLimits::default()).await,
        Err(Error::Io { .. })
    ));
}

#[tokio::test]
async fn rekey_by_record_count() {
    let limits = RekeyLimits::new(4, u64::MAX).unwrap();
    let msgs: Vec<(u16, Vec<u8>)> = (0..20u8).map(|i| (1, vec![i; 10])).collect();
    let bytes = encode(&msgs, limits).await;
    // 3 data records per key, then a rekey record: 20 data + 6 rekeys.
    assert_eq!(split_records(&bytes).len(), 26);
    assert_eq!(decode_all(&bytes, limits).await.unwrap(), msgs);
    // A receiver with default limits accepts early rekeys too.
    assert_eq!(
        decode_all(&bytes, RekeyLimits::default()).await.unwrap(),
        msgs
    );
}

#[tokio::test]
async fn rekey_by_bytes_and_inside_fragmented_message() {
    let limits = RekeyLimits::new(1 << 20, 20_000).unwrap();
    let msgs = vec![(2u16, pattern(5 * MAX_FRAME)), (2, b"tail".to_vec())];
    let bytes = encode(&msgs, limits).await;
    assert_eq!(decode_all(&bytes, limits).await.unwrap(), msgs);
    let rekeys = split_records(&bytes)
        .iter()
        .filter(|r| r.len() == 4 + MIN_CIPHERTEXT)
        .count();
    // Full fragments have 16400 ciphertext bytes, so a key carries two:
    // d d R d d R d d(tail).
    assert_eq!(rekeys, 2);
}

#[tokio::test]
async fn rekey_changes_the_key() {
    let limits = RekeyLimits::new(2, u64::MAX).unwrap();
    let msgs = vec![(1u16, b"x".to_vec()), (1, b"x".to_vec())];
    let recs = split_records(&encode(&msgs, limits).await);
    // data, rekey, data: same plaintext and counter 0 under different keys.
    assert_eq!(recs.len(), 3);
    assert_ne!(recs[0], recs[2]);
}

#[tokio::test]
async fn peer_that_skips_rekey_is_cut_off() {
    let msgs: Vec<(u16, Vec<u8>)> = (0..5u8).map(|i| (1, vec![i])).collect();
    let bytes = encode(&msgs, RekeyLimits::default()).await;
    let strict = RekeyLimits::new(4, u64::MAX).unwrap();
    let mut r = reader(&bytes, strict);
    for m in msgs.iter().take(3) {
        assert_eq!(&r.recv().await.unwrap(), m);
    }
    assert!(matches!(r.recv().await, Err(Error::Protocol(_))));
    assert!(matches!(r.recv().await, Err(Error::Closed)));
}

#[test]
fn limits_validation() {
    assert!(RekeyLimits::new(1, 1).is_err());
    assert!(RekeyLimits::new(2, 0).is_err());
    let d = RekeyLimits::default();
    assert_eq!((d.records(), d.bytes()), (1 << 20, 1 << 30));
}
