use p3_field::PrimeCharacteristicRing;
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;

use super::*;

fn fixture(bucket: Bucket, content: &[u8]) -> (Key, SectorIds, Sealed) {
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let key = Key::random(&mut rng);
    let nonce = Nonce::random(&mut rng);
    let ids = SectorIds::from_bytes(&[1u8; 32], &[2u8; 32]);
    let sealed = encrypt(&key, &nonce, &ids, bucket, content).expect("fits");
    (key, ids, sealed)
}

#[test]
fn round_trips_every_length_class() {
    for len in [0usize, 1, 2, 3, 4, 100, 1020, 1041] {
        let content: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
        let (key, ids, sealed) = fixture(Bucket::OneK, &content);
        let back = decrypt(&key, &sealed, &ids, Bucket::OneK).expect("decrypts");
        assert_eq!(back, content, "len {len}");
    }
}

#[test]
fn rejects_content_over_capacity() {
    let err = encode_plaintext(&vec![0u8; 1042], Bucket::OneK).unwrap_err();
    assert_eq!(
        err,
        StarkError::ContentTooLarge {
            len: 1042,
            max: 1041
        }
    );
}

#[test]
fn decryption_with_other_ids_fails() {
    let (key, _, sealed) = fixture(Bucket::OneK, b"hello");
    let other = SectorIds::from_bytes(&[1u8; 32], &[3u8; 32]);
    assert_eq!(
        decrypt(&key, &sealed, &other, Bucket::OneK),
        Err(StarkError::TagMismatch)
    );
}

#[test]
fn tampered_ciphertext_fails() {
    let (key, ids, mut sealed) = fixture(Bucket::OneK, b"hello");
    sealed.ciphertext[5] += Val::ONE;
    assert_eq!(
        decrypt(&key, &sealed, &ids, Bucket::OneK),
        Err(StarkError::TagMismatch)
    );
}

#[test]
fn blob_round_trips_and_rejects_non_canonical() {
    let (_, _, sealed) = fixture(Bucket::FourK, b"blob");
    let bytes = sealed.to_bytes();
    assert_eq!(bytes.len(), Sealed::blob_len(Bucket::FourK));
    assert_eq!(Sealed::from_bytes(&bytes, Bucket::FourK), Ok(sealed));
    let mut bad = bytes;
    bad[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        Sealed::from_bytes(&bad, Bucket::FourK),
        Err(StarkError::NonCanonical { index: 10 })
    );
}

#[test]
fn decode_rejects_bad_padding() {
    let mut pt = encode_plaintext(b"abcd", Bucket::OneK).expect("fits");
    let mut tail = pt.clone();
    tail[2] = Val::from_u32(0x00_0165);
    assert!(
        decode_plaintext(&tail, Bucket::OneK).is_err(),
        "byte after content"
    );
    pt[50] = Val::ONE;
    assert!(
        decode_plaintext(&pt, Bucket::OneK).is_err(),
        "element after content"
    );
}

#[test]
fn hash_depends_on_ids_and_every_part() {
    let (_, ids, sealed) = fixture(Bucket::OneK, b"x");
    let base = ciphertext_hash(&sealed, &ids);
    let other = SectorIds::from_bytes(&[9u8; 32], &[2u8; 32]);
    assert_ne!(base, ciphertext_hash(&sealed, &other));
    let mut t = sealed.clone();
    t.tag[0] += Val::ONE;
    assert_ne!(base, ciphertext_hash(&t, &ids));
    let mut n = sealed;
    n.nonce.0[0] += Val::ONE;
    assert_ne!(base, ciphertext_hash(&n, &ids));
}
