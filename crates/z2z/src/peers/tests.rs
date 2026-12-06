use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::time::Instant;

use super::filter::{filter_addrs, is_dialable};
use super::record::{PeerRecord, MAX_RECORD_ADDRS};
use super::store::{Backoff, Inserted, PeerStore};
use super::{parse_records, records_message_from, MAX_EXCHANGE_RECORDS};
use crate::addr::{Addr, Host};
use crate::identity::{LocalSigner, NodeId, Signer};

fn signer(seed: u8) -> LocalSigner {
    LocalSigner::from_seed(&[seed; 32])
}

fn direct(node: NodeId, ip: IpAddr, port: u16) -> Addr {
    Addr::Direct {
        node,
        host: Host::Ip(ip),
        port,
    }
}

fn record(seed: u8, seq: u64) -> PeerRecord {
    let s = signer(seed);
    let addr = direct(
        s.node_id(),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, seed)),
        4000,
    );
    PeerRecord::sign(&s, vec![addr], seq).unwrap()
}

#[test]
fn record_roundtrips_and_verifies() {
    let s = signer(1);
    let relayed = Addr::Relayed {
        target: s.node_id(),
        relay: signer(2).node_id(),
        host: Host::Dns("relay.example".into()),
        port: 9,
    };
    let addrs = vec![
        direct(s.node_id(), IpAddr::V6(Ipv6Addr::LOCALHOST), 1),
        relayed,
    ];
    let r = PeerRecord::sign(&s, addrs.clone(), 7).unwrap();
    let back = PeerRecord::decode(&r.encode()).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.node_id(), s.node_id());
    assert_eq!(back.key(), s.verifying_key().as_slice());
    assert_eq!(back.addrs(), addrs.as_slice());
    assert_eq!(back.seq(), 7);
}

#[test]
fn every_tampered_region_is_rejected() {
    let enc = record(1, 5).encode();
    // version, node id, key, seq, count, addr length, addr, signature.
    let addr_start = 1 + 32 + 2592 + 8 + 1;
    for pos in [
        0,
        1,
        40,
        2000,
        1 + 32 + 2592 + 3,
        1 + 32 + 2592 + 8,
        addr_start + 1,
        addr_start + 10,
        enc.len() - 1,
        enc.len() - 2000,
    ] {
        let mut t = enc.clone();
        t[pos] ^= 0x01;
        assert!(PeerRecord::decode(&t).is_err(), "byte {pos}");
    }
}

#[test]
fn parsing_is_strict() {
    let enc = record(1, 5).encode();
    let mut long = enc.clone();
    long.push(0);
    assert!(PeerRecord::decode(&long).is_err());
    assert!(PeerRecord::decode(&enc[..enc.len() - 1]).is_err());
    assert!(PeerRecord::decode(&[]).is_err());
    // A key that does not match the node id, re-signed by that key.
    let (a, b) = (signer(1), signer(2));
    let rec_b = PeerRecord::sign(&b, vec![], 1).unwrap().encode();
    let mut forged = rec_b.clone();
    forged[1..33].copy_from_slice(a.node_id().as_bytes());
    assert!(PeerRecord::decode(&forged).is_err());
    // Non-canonical address text ("[::1]" is canonical, upper-case hex is not).
    let s = signer(3);
    let r = PeerRecord::sign(&s, vec![], 1).unwrap().encode();
    let text = format!("z2z://{}@10.0.0.1:01", s.node_id());
    let mut bad = r[..1 + 32 + 2592 + 8].to_vec();
    bad.push(1);
    bad.extend_from_slice(&u16::try_from(text.len()).unwrap().to_be_bytes());
    bad.extend_from_slice(text.as_bytes());
    bad.extend_from_slice(&r[r.len() - 4627..]);
    assert!(PeerRecord::decode(&bad).is_err());
}

#[test]
fn signing_checks_addresses() {
    let (a, b) = (signer(1), signer(2));
    let other = direct(b.node_id(), IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
    assert!(PeerRecord::sign(&a, vec![other], 1).is_err());
    let own = direct(a.node_id(), IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
    assert!(PeerRecord::sign(&a, vec![own.clone(), own], 1).is_err());
    let many = (1..=u16::try_from(MAX_RECORD_ADDRS + 1).unwrap())
        .map(|p| direct(a.node_id(), IpAddr::V4(Ipv4Addr::LOCALHOST), p))
        .collect();
    assert!(PeerRecord::sign(&a, many, 1).is_err());
}

#[test]
fn records_message_requires_senders_own_record_first() {
    let a = signer(1);
    let own = PeerRecord::sign(&a, vec![], 3).unwrap();
    let others: Vec<PeerRecord> = (2..5).map(|s| record(s, 1)).collect();
    let msg = records_message_from(&own, &others);
    let key = a.verifying_key();
    let got = parse_records(&msg, a.node_id(), &key).unwrap();
    assert_eq!(got.len(), 4);
    assert_eq!(got[0], own);
    // Claimed by another connection: refused.
    let b = signer(9);
    assert!(parse_records(&msg, b.node_id(), &b.verifying_key()).is_err());
    // Too many records.
    let many: Vec<PeerRecord> = (0..=MAX_EXCHANGE_RECORDS).map(|_| record(2, 1)).collect();
    assert!(parse_records(&records_message_from(&own, &many), a.node_id(), &key).is_err());
    let mut trailing = msg.clone();
    trailing.push(0);
    assert!(parse_records(&trailing, a.node_id(), &key).is_err());
}

#[test]
fn store_keeps_newest_seq_and_evicts_oldest() {
    let mut st = PeerStore::new(3, Backoff::default());
    assert_eq!(st.insert(record(1, 5)), Inserted::New);
    assert_eq!(st.insert(record(1, 5)), Inserted::Stale);
    assert_eq!(st.insert(record(1, 4)), Inserted::Stale);
    assert_eq!(st.insert(record(1, 6)), Inserted::Updated);
    assert_eq!(st.insert(record(2, 1)), Inserted::New);
    assert_eq!(st.insert(record(3, 1)), Inserted::New);
    // Node 1 was last updated before 2 and 3 were inserted: evicted first.
    assert_eq!(st.insert(record(4, 1)), Inserted::New);
    assert_eq!(st.len(), 3);
    assert!(st.get(&signer(1).node_id()).is_none());
    // Updating 2 makes 3 the oldest.
    assert_eq!(st.insert(record(2, 2)), Inserted::Updated);
    assert_eq!(st.insert(record(5, 1)), Inserted::New);
    assert!(st.get(&signer(3).node_id()).is_none());
    assert!(st.get(&signer(2).node_id()).is_some());
    assert_eq!(st.newest(1)[0].node_id(), signer(5).node_id());
}

#[test]
fn store_is_bounded_at_capacity() {
    let mut st = PeerStore::new(1024, Backoff::default());
    for seed in 0..=255u8 {
        st.insert(record(seed, 1));
    }
    assert_eq!(st.len(), 256);
    let mut small = PeerStore::new(16, Backoff::default());
    for seed in 0..40u8 {
        small.insert(record(seed, 1));
        assert!(small.len() <= 16);
    }
    assert_eq!(small.len(), 16);
}

#[test]
fn backoff_grows_and_caps() {
    let b = Backoff::default();
    assert_eq!(b.delay(0), Duration::ZERO);
    assert_eq!(b.delay(1), Duration::from_secs(1));
    assert_eq!(b.delay(2), Duration::from_secs(2));
    assert_eq!(b.delay(5), Duration::from_secs(16));
    assert_eq!(b.delay(10), Duration::from_secs(512));
    assert_eq!(b.delay(11), Duration::from_secs(600));
    assert_eq!(b.delay(u32::MAX), Duration::from_secs(600));
    let mut st = PeerStore::new(4, b);
    let id = signer(1).node_id();
    let now = Instant::now();
    assert!(st.can_dial(&id, now));
    assert_eq!(st.dial_failed(id, now), Duration::from_secs(1));
    assert!(!st.can_dial(&id, now));
    assert!(st.can_dial(&id, now + Duration::from_secs(1)));
    assert_eq!(st.dial_failed(id, now), Duration::from_secs(2));
    st.dial_succeeded(&id);
    assert!(st.can_dial(&id, now));
}

#[test]
fn address_filter_table() {
    let n = signer(1).node_id();
    let v4 = |a, b, c, d| direct(n, IpAddr::V4(Ipv4Addr::new(a, b, c, d)), 1);
    let v6 = |s: &str| direct(n, IpAddr::V6(s.parse().unwrap()), 1);
    let dns = |s: &str| Addr::Direct {
        node: n,
        host: Host::Dns(s.into()),
        port: 1,
    };
    // (address, dialable without allow_private, with allow_private)
    let table = [
        (v4(8, 8, 8, 8), true, true),
        (v4(127, 0, 0, 1), false, true),
        (v4(10, 1, 2, 3), false, true),
        (v4(172, 16, 0, 1), false, true),
        (v4(192, 168, 1, 1), false, true),
        (v4(169, 254, 0, 1), false, true),
        (v4(255, 255, 255, 255), false, true),
        (v4(0, 0, 0, 0), false, false),
        (v6("2001:db8::1"), true, true),
        (v6("::1"), false, true),
        (v6("::"), false, false),
        (v6("fd00::1"), false, true),
        (v6("fe80::1"), false, true),
        (dns("example.com"), true, true),
        (dns("localhost"), false, true),
    ];
    for (a, strict, loose) in &table {
        assert_eq!(is_dialable(a, false), *strict, "{a}");
        assert_eq!(is_dialable(a, true), *loose, "{a}");
    }
    let relayed_private = Addr::Relayed {
        target: n,
        relay: signer(2).node_id(),
        host: Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port: 1,
    };
    assert!(!is_dialable(&relayed_private, false));
    let list = [
        v4(8, 8, 8, 8),
        v4(127, 0, 0, 1),
        v4(8, 8, 8, 8),
        v4(1, 1, 1, 1),
    ];
    assert_eq!(
        filter_addrs(&list, false, 8),
        vec![v4(8, 8, 8, 8), v4(1, 1, 1, 1)]
    );
    assert_eq!(
        filter_addrs(&list, true, 2),
        vec![v4(8, 8, 8, 8), v4(127, 0, 0, 1)]
    );
}
