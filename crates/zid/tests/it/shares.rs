use zid::{
    derive_machine_keypair_from_shares, generate_identity, shamir_combine, shamir_split,
    sign_with_shares, verify_shares, MachineKeyCapabilities, NeuralKey, ShamirShare,
};

use crate::{IDENTITY, MACHINE};

#[test]
fn split_and_combine_round_trip() {
    let nk = NeuralKey::generate().unwrap();
    let secret = nk.to_bytes();
    let shares = shamir_split(&secret, 5, 3, &mut rand::thread_rng()).unwrap();
    assert_eq!(shares.len(), 5);
    for window in shares.windows(3) {
        assert_eq!(*shamir_combine(window).unwrap(), *secret);
    }
    assert_eq!(*shamir_combine(&shares).unwrap(), *secret);
}

#[test]
fn below_threshold_does_not_recover_secret() {
    let nk = NeuralKey::generate().unwrap();
    let secret = nk.to_bytes();
    let shares = shamir_split(&secret, 5, 3, &mut rand::thread_rng()).unwrap();
    if let Ok(recovered) = shamir_combine(&shares[..2]) {
        assert_ne!(*recovered, *secret);
    }
}

#[test]
fn shares_survive_hex_transport() {
    let nk = NeuralKey::generate().unwrap();
    let secret = nk.to_bytes();
    let shares = shamir_split(&secret, 3, 2, &mut rand::thread_rng()).unwrap();
    let decoded: Vec<ShamirShare> = shares
        .iter()
        .map(|s| ShamirShare::from_hex(&s.to_hex()).unwrap())
        .collect();
    assert_eq!(*shamir_combine(&decoded[1..]).unwrap(), *secret);
}

#[test]
fn derive_machine_keypair_from_shares_round_trip() {
    let nk = NeuralKey::generate().unwrap();
    let secret = nk.to_bytes();
    let shares = shamir_split(&secret, 5, 3, &mut rand::thread_rng()).unwrap();
    let caps = MachineKeyCapabilities::FULL_DEVICE;

    let direct = zid::derive_machine_keypair(&nk, IDENTITY, MACHINE, 4, caps).unwrap();
    let from_shares =
        derive_machine_keypair_from_shares(&shares[1..4], IDENTITY, MACHINE, 4, caps).unwrap();
    assert_eq!(direct.public_key(), from_shares.public_key());

    let (secret_a, bundle) = direct.public_key().encapsulate().unwrap();
    let secret_b = from_shares.decapsulate(&bundle).unwrap();
    assert_eq!(secret_a.as_bytes(), secret_b.as_bytes());
}

#[test]
fn generate_identity_end_to_end() {
    let bundle = generate_identity(3, 5, IDENTITY, &mut rand::thread_rng()).unwrap();
    assert_eq!(bundle.shares.len(), 5);
    assert_eq!(bundle.threshold, 3);
    assert_eq!(bundle.did, bundle.verifying_key.did());
    assert!(bundle.did.starts_with(zid::DID_PREFIX));

    let info = verify_shares(&bundle.shares[2..], IDENTITY).unwrap();
    assert_eq!(info.verifying_key, bundle.verifying_key);
    assert_eq!(info.did, bundle.did);

    let sig = sign_with_shares(&bundle.shares[..3], IDENTITY, b"threshold").unwrap();
    assert!(bundle.verifying_key.verify(b"threshold", &sig).is_ok());
    assert!(bundle.verifying_key.verify(b"other", &sig).is_err());
}

#[test]
fn shares_for_other_identity_id_give_other_key() {
    let bundle = generate_identity(2, 3, IDENTITY, &mut rand::thread_rng()).unwrap();
    let other = verify_shares(&bundle.shares, zid::IdentityId::new([0x33; 16])).unwrap();
    assert_ne!(other.did, bundle.did);
}
