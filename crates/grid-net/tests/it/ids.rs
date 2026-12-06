//! Zode ids, addresses and the node key.

use grid_net::{format_zode_id, parse_addr, parse_zode_id, Addr, NodeKey, ZodeId};
use z2z::Signer;

#[test]
fn zode_id_formats_with_zx_and_parses_both_ways() {
    let id = NodeKey::from_seed(&[1; 32]).node_id();
    let shown = format_zode_id(&id);
    assert!(shown.starts_with("Zx"));
    assert_eq!(shown.len(), 2 + 64);
    assert_eq!(parse_zode_id(&shown).unwrap(), id);
    assert_eq!(parse_zode_id(&shown[2..]).unwrap(), id);
    assert!(parse_zode_id("Zx1234").is_err());
    assert!(parse_zode_id("").is_err());
    assert!(parse_zode_id(&shown.to_uppercase()).is_err());
}

#[test]
fn addresses_parse_with_or_without_zx() {
    let node = NodeKey::from_seed(&[2; 32]).node_id();
    let relay = NodeKey::from_seed(&[3; 32]).node_id();
    let direct = parse_addr(&format!("z2z://{node}@127.0.0.1:3690")).unwrap();
    assert_eq!(
        parse_addr(&format!("z2z://Zx{node}@127.0.0.1:3690")).unwrap(),
        direct
    );
    assert_eq!(direct.node(), node);
    assert_eq!(direct.to_string(), format!("z2z://{node}@127.0.0.1:3690"));

    let relayed = parse_addr(&format!(
        "z2z://Zx{node}@relay/Zx{relay}@relay.example:3691"
    ))
    .unwrap();
    assert!(
        matches!(&relayed, Addr::Relayed { target, relay: r, port: 3691, .. }
        if *target == node && *r == relay)
    );
    assert_eq!(parse_addr(&relayed.to_string()).unwrap(), relayed);

    for bad in [
        "",
        "/ip4/127.0.0.1/tcp/1",
        "z2z://Zx@127.0.0.1:1",
        &format!("z2z://{node}@127.0.0.1"),
        &format!("z2z://ZxZx{node}@127.0.0.1:1"),
    ] {
        assert!(parse_addr(bad).is_err(), "{bad}");
    }
}

#[test]
fn node_key_round_trips_through_its_seed_and_signs() {
    let key = NodeKey::generate().unwrap();
    let again = NodeKey::from_seed(key.seed());
    assert_eq!(again.node_id(), key.node_id());
    assert_eq!(key.clone().node_id(), key.node_id());
    assert_eq!(
        ZodeId::from_verifying_key(&key.verifying_key()),
        key.node_id()
    );
    assert_ne!(NodeKey::generate().unwrap().node_id(), key.node_id());

    let sig = key.sign(b"msg").unwrap();
    assert_eq!(
        z2z::verify(&key.verifying_key(), b"msg", &sig).unwrap(),
        key.node_id()
    );
    let via_trait = Signer::sign(&key, b"msg").unwrap();
    assert!(z2z::verify(&Signer::verifying_key(&key), b"other", &via_trait).is_err());
    assert!(!format!("{key:?}").contains(&format!("{:?}", key.seed())));
}
