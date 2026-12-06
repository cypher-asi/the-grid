//! `NodeId` must equal `zid::Fingerprint` for the same ML-DSA-87 key, and
//! signatures must interoperate.

use z2z::{verify, LocalSigner, NodeId, Signer};

#[test]
fn node_id_matches_zid_fingerprint() {
    let seed = [0x5au8; 32];
    let zk = zid::IdentitySigningKey::from_seed(&seed);
    let ours = LocalSigner::from_seed(&seed);
    let vk = ours.verifying_key();
    assert_eq!(zk.verifying_key().ml_dsa_bytes(), vk);
    assert_eq!(zk.fingerprint().as_bytes(), ours.node_id().as_bytes());
    assert_eq!(
        NodeId::from_verifying_key(&vk).as_bytes(),
        zk.fingerprint().as_bytes()
    );
}

#[test]
fn signatures_interoperate_with_zid() {
    let seed = [0x17u8; 32];
    let zk = zid::IdentitySigningKey::from_seed(&seed);
    let ours = LocalSigner::from_seed(&seed);
    let vk = ours.verifying_key();

    let zsig = zk.sign(b"from zid").unwrap();
    assert_eq!(
        verify(&vk, b"from zid", zsig.as_bytes()).unwrap(),
        ours.node_id()
    );

    let sig = ours.sign(b"from z2z").unwrap();
    let tagged = [&[1u8][..], &sig].concat();
    let zsig = zid::Signature::from_bytes(&tagged).unwrap();
    zk.verifying_key().verify(b"from z2z", &zsig).unwrap();
}
