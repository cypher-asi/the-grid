use zid::{
    derive_machine_keypair, derive_machine_keypair_from_shares, generate_identity, shamir_combine,
    shamir_split, sign_with_shares, verify_shares, IdentityId, MachineId, NeuralKey, ShamirShare,
};

use crate::caps;

const ID: IdentityId = IdentityId::new([0x04; 16]);
const MID: MachineId = MachineId::new([0x0A; 16]);

#[test]
fn split_combine_round_trip() {
    let secret = [0x5Cu8; 32];
    let shares = shamir_split(&secret, 5, 3, &mut rand::thread_rng()).unwrap();
    assert_eq!(*shamir_combine(&shares[..3]).unwrap(), secret);
    assert_eq!(*shamir_combine(&shares[2..]).unwrap(), secret);
    let mixed = [shares[4].clone(), shares[0].clone(), shares[2].clone()];
    assert_eq!(*shamir_combine(&mixed).unwrap(), secret);
}

#[test]
fn generate_and_verify_identity() {
    let bundle = generate_identity(3, 5, ID, &mut rand::thread_rng()).unwrap();
    assert_eq!(bundle.shares.len(), 5);
    assert_eq!(bundle.threshold, 3);
    assert_eq!(bundle.did, bundle.verifying_key.did());

    let info = verify_shares(&bundle.shares[1..4], ID).unwrap();
    assert_eq!(info.did, bundle.did);
    assert_eq!(info.verifying_key, bundle.verifying_key);
}

#[test]
fn shares_sign_and_verify() {
    let bundle = generate_identity(2, 3, ID, &mut rand::thread_rng()).unwrap();
    let sig = sign_with_shares(&bundle.shares[..2], ID, b"shares message").unwrap();
    assert!(bundle.verifying_key.verify(b"shares message", &sig).is_ok());
    assert!(bundle.verifying_key.verify(b"other message", &sig).is_err());
}

#[test]
fn machine_keypair_from_shares_matches_neural_key() {
    let mut rng = rand::thread_rng();
    let nk = NeuralKey::generate(&mut rng);
    let shares = shamir_split(&nk.to_bytes(), 3, 2, &mut rng).unwrap();

    let from_shares = derive_machine_keypair_from_shares(&shares[1..], ID, MID, 4, caps()).unwrap();
    let direct = derive_machine_keypair(&nk, ID, MID, 4, caps()).unwrap();
    assert_eq!(from_shares.public_key(), direct.public_key());

    let sig = from_shares.sign(b"machine").unwrap();
    assert!(direct.public_key().verify(b"machine", &sig).is_ok());
    let (sent, bundle) = direct.public_key().encapsulate().unwrap();
    let received = from_shares.decapsulate(&bundle).unwrap();
    assert_eq!(sent.as_bytes(), received.as_bytes());
}

#[test]
fn share_hex_round_trip() {
    let bundle = generate_identity(2, 3, ID, &mut rand::thread_rng()).unwrap();
    let decoded: Vec<ShamirShare> = bundle
        .shares
        .iter()
        .map(|s| ShamirShare::from_hex(&s.to_hex()).unwrap())
        .collect();
    for (a, b) in decoded.iter().zip(&bundle.shares) {
        assert_eq!(a.index(), b.index());
    }
    let info = verify_shares(&decoded[..2], ID).unwrap();
    assert_eq!(info.did, bundle.did);
}

#[test]
fn invalid_parameters_rejected() {
    let mut rng = rand::thread_rng();
    assert!(generate_identity(0, 5, ID, &mut rng).is_err());
    assert!(generate_identity(5, 3, ID, &mut rng).is_err());
    assert!(verify_shares(&[], ID).is_err());
    assert!(ShamirShare::from_hex("").is_err());
    assert!(ShamirShare::from_hex("not-valid-hex!").is_err());
}
