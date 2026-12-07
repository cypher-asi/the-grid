//! Network IDs and signatures retain the ZID v2 fingerprint and empty context.

use z2z::{verify, LocalSigner, NodeId, Signer};

#[test]
fn node_id_matches_zid_v2_fingerprint() {
    let seed = [0x5au8; 32];
    let zk = zid::IdentitySigningKey::from_seed(&seed);
    let ours = LocalSigner::from_seed(&seed);
    let vk = ours.verifying_key();
    assert_eq!(zk.verifying_key().ml_dsa_bytes(), vk);
    assert_eq!(zk.fingerprint_v2().as_bytes(), ours.node_id().as_bytes());
    assert_eq!(NodeId::from_verifying_key(&vk), ours.node_id());
}

#[test]
fn network_signatures_use_only_the_legacy_context() {
    let seed = [0x17u8; 32];
    let zk = zid::IdentitySigningKey::from_seed(&seed);
    let ours = LocalSigner::from_seed(&seed);
    let ctx = zid::SigningContext::new(zid::SigningRole::Identity, "grid-append").unwrap();
    let msg = b"same message";

    let zsig = zk.sign(&ctx, msg).unwrap();
    assert!(verify(&ours.verifying_key(), msg, zsig.as_bytes()).is_err());

    let sig = ours.sign(msg).unwrap();
    let tagged = [&[1u8][..], &sig].concat();
    let legacy = zid::Signature::from_bytes(&tagged).unwrap();
    zk.verifying_key().verify_legacy(msg, &legacy).unwrap();
    assert!(zk.verifying_key().verify(&ctx, msg, &legacy).is_err());
}
