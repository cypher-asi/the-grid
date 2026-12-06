//! `WritePolicy::OwnerOnly`: a writer may only append to the sector derived
//! from its own DID, and a public record there must name it as owner.

use grid_programs_zid::{sector_id_for_owner, ZidDescriptor, ZidMessage};

use super::*;

fn zid_pid() -> ProgramId {
    ProgramId::from([0x44; 32])
}

fn private_pid() -> ProgramId {
    ProgramId::from([0x55; 32])
}

fn owner_handler(storage: &Arc<RocksStorage>) -> Handler {
    let zid_rules = ProgramRules {
        write_policy: WritePolicy::OwnerOnly,
        allowed_modes: AllowedModes::PUBLIC_ONLY,
        schemas: vec![ZidDescriptor::field_schema()],
        proof_system: None,
        layout: None,
    };
    let private_rules = ProgramRules {
        write_policy: WritePolicy::OwnerOnly,
        allowed_modes: AllowedModes::ENCRYPTED_ONLY,
        schemas: Vec::new(),
        proof_system: None,
        layout: None,
    };
    handler_with(
        storage,
        None,
        HashMap::from([(zid_pid(), zid_rules), (private_pid(), private_rules)]),
    )
}

fn record(owner: &IdentitySigningKey) -> Vec<u8> {
    ZidMessage {
        owner_did: owner.did(),
        display_name: Some("Alice".into()),
        owner_key: owner.verifying_key().to_bytes(),
        timestamp_ms: 1,
    }
    .encode_canonical()
    .expect("encode")
}

fn not_allowed(r: &GossipRejectReason) -> bool {
    matches!(r, GossipRejectReason::WriterNotAllowed)
}

#[test]
fn owner_writes_its_own_record() {
    let (storage, _dir) = open_storage();
    let h = owner_handler(&storage);
    let alice = key(1);
    let sector = sector_id_for_owner(&alice.did());
    let append = Append::signed(
        &alice,
        zid_pid(),
        sector,
        ChannelMode::Public,
        &record(&alice),
    );
    assert_stored_everywhere(&h, &append, "own record");
}

#[test]
fn record_in_another_sector_or_naming_another_owner_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = owner_handler(&storage);
    let (alice, bob) = (key(1), key(2));

    let elsewhere = Append::signed(
        &alice,
        zid_pid(),
        sid(9),
        ChannelMode::Public,
        &record(&alice),
    );
    assert_rejected_everywhere(
        &h,
        &elsewhere,
        ErrorCode::WriterUnauthorized,
        not_allowed,
        "other sector",
    );

    let bobs_sector = sector_id_for_owner(&bob.did());
    let into_bob = Append::signed(
        &alice,
        zid_pid(),
        bobs_sector,
        ChannelMode::Public,
        &record(&alice),
    );
    assert_rejected_everywhere(
        &h,
        &into_bob,
        ErrorCode::WriterUnauthorized,
        not_allowed,
        "bob's sector",
    );

    let own_sector = sector_id_for_owner(&alice.did());
    let claims_bob = Append::signed(
        &alice,
        zid_pid(),
        own_sector,
        ChannelMode::Public,
        &record(&bob),
    );
    assert_rejected_everywhere(
        &h,
        &claims_bob,
        ErrorCode::WriterUnauthorized,
        not_allowed,
        "names bob",
    );
}

#[test]
fn owner_only_encrypted_program_accepts_only_the_owner_sector() {
    let (storage, _dir) = open_storage();
    let h = owner_handler(&storage);
    let alice = key(1);
    let own = sector_id_for_owner(&alice.did());
    let good = Append::signed(&alice, private_pid(), own, ChannelMode::Encrypted, b"ct");
    assert_stored_everywhere(&h, &good, "own sector");
    let bad = Append::signed(&alice, private_pid(), sid(7), ChannelMode::Encrypted, b"ct");
    assert_rejected_everywhere(
        &h,
        &bad,
        ErrorCode::WriterUnauthorized,
        not_allowed,
        "other sector",
    );
}
