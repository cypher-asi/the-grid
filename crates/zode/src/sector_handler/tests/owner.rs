//! `WritePolicy::OwnerOnly`: a writer may only append to the sector derived
//! from its own DID, and a public record there must name it as owner.

use grid_programs_zid::{sector_id_for_owner, ZidDescriptor, ZidMessage};

use super::*;

/// A ZID-like program: owner only, public records under the ZID schema.
fn zid_pid() -> ProgramId {
    ProgramId::from([0x44; 32])
}

fn zid_rules() -> ProgramRules {
    ProgramRules {
        write_policy: WritePolicy::OwnerOnly,
        allowed_modes: AllowedModes::PUBLIC_ONLY,
        schemas: vec![ZidDescriptor::field_schema()],
        proof_system: None,
    }
}

/// An owner-only encrypted program.
fn private_pid() -> ProgramId {
    ProgramId::from([0x55; 32])
}

fn private_rules() -> ProgramRules {
    ProgramRules {
        write_policy: WritePolicy::OwnerOnly,
        allowed_modes: AllowedModes::ENCRYPTED_ONLY,
        schemas: Vec::new(),
        proof_system: None,
    }
}

fn owner_handler(storage: &Arc<RocksStorage>) -> Handler {
    handler_with(
        storage,
        None,
        HashMap::from([(zid_pid(), zid_rules()), (private_pid(), private_rules())]),
    )
}

fn record(owner_did: String, owner_key: Vec<u8>) -> Vec<u8> {
    ZidMessage {
        owner_did,
        owner_key,
        display_name: Some("Alice".into()),
        timestamp_ms: 1_700_000_000_000,
    }
    .encode_canonical()
    .expect("encode ZID record")
}

/// A correct record for `key`: its own DID and its own encoded key.
fn own_record(key: &IdentitySigningKey) -> Vec<u8> {
    record(key.did(), key.verifying_key().to_bytes())
}

fn home(key: &IdentitySigningKey) -> SectorId {
    sector_id_for_owner(&key.did())
}

fn public(key: &IdentitySigningKey, sector: SectorId, entry: &[u8]) -> Append {
    Append::signed(key, zid_pid(), sector, ChannelMode::Public, entry)
}

#[test]
fn owner_record_in_the_owner_sector_is_stored() {
    let (storage, _dir) = open_storage();
    let h = owner_handler(&storage);
    let alice = key(1);
    let append = public(&alice, home(&alice), &own_record(&alice));

    assert_stored_everywhere(&h, &append, "own record, own sector");
    let log = read_log(&h, zid_pid(), &home(&alice));
    assert_eq!(log.entries.len(), ALL_PATHS.len());
    assert!(log.writers.iter().all(|w| *w == append.writer));
}

#[test]
fn owner_only_public_rejections() {
    let (storage, _dir) = open_storage();
    let h = owner_handler(&storage);
    let (alice, bob) = (key(1), key(2));
    let alice_key = alice.verifying_key().to_bytes();
    let bob_key = bob.verifying_key().to_bytes();

    let cases = [
        (
            "own record in another owner's sector",
            public(&alice, home(&bob), &own_record(&alice)),
            WRITER_NOT_ALLOWED,
        ),
        (
            "own record in an arbitrary sector",
            public(&alice, sid(0xAA), &own_record(&alice)),
            WRITER_NOT_ALLOWED,
        ),
        (
            "record naming another owner",
            public(&alice, home(&alice), &own_record(&bob)),
            WRITER_NOT_ALLOWED,
        ),
        (
            "own DID with another owner's key",
            public(&alice, home(&alice), &record(alice.did(), bob_key)),
            WRITER_NOT_ALLOWED,
        ),
        (
            "another owner's DID with own key",
            public(&alice, home(&alice), &record(bob.did(), alice_key)),
            WRITER_NOT_ALLOWED,
        ),
        (
            "own DID with a garbage key",
            public(&alice, home(&alice), &record(alice.did(), vec![0xAB; 32])),
            WRITER_NOT_ALLOWED,
        ),
        (
            "someone else appending the owner's record",
            public(&bob, home(&alice), &own_record(&alice)),
            WRITER_NOT_ALLOWED,
        ),
        (
            "not a ZID record",
            public(&alice, home(&alice), &note("hi")),
            SCHEMA_VIOLATION,
        ),
        (
            "encrypted on a public-only program",
            Append::signed(
                &alice,
                zid_pid(),
                home(&alice),
                ChannelMode::Encrypted,
                &own_record(&alice),
            ),
            MODE_NOT_ALLOWED,
        ),
        (
            "unsigned",
            Append::unsigned(
                zid_pid(),
                home(&alice),
                ChannelMode::Public,
                &own_record(&alice),
            ),
            WRITER_MISSING,
        ),
    ];
    for (label, append, expected) in &cases {
        assert_rejected_everywhere(&h, append, *expected, label);
    }
}

#[test]
fn owner_only_encrypted_accepts_only_the_owner_sector() {
    let (storage, _dir) = open_storage();
    let h = owner_handler(&storage);
    let (alice, bob) = (key(1), key(2));
    let encrypted = |sector: SectorId| {
        Append::signed(
            &alice,
            private_pid(),
            sector,
            ChannelMode::Encrypted,
            b"sealed",
        )
    };

    assert_stored_everywhere(&h, &encrypted(home(&alice)), "own sector");
    assert_rejected_everywhere(
        &h,
        &encrypted(home(&bob)),
        WRITER_NOT_ALLOWED,
        "other owner",
    );
    assert_rejected_everywhere(&h, &encrypted(sid(0xAA)), WRITER_NOT_ALLOWED, "arbitrary");
    let public = Append::signed(
        &alice,
        private_pid(),
        home(&alice),
        ChannelMode::Public,
        &own_record(&alice),
    );
    assert_rejected_everywhere(&h, &public, MODE_NOT_ALLOWED, "public on encrypted-only");
}

#[test]
fn default_rules_make_zid_v1_owner_only() {
    let (storage, _dir) = open_storage();
    let v1 = ZidDescriptor::v1().program_id().expect("ZID v1 program id");
    let h = handler_with(&storage, None, crate::config::default_program_rules());
    let alice = key(1);
    let entry = own_record(&alice);
    let own = Append::signed(&alice, v1, home(&alice), ChannelMode::Public, &entry);
    let elsewhere = Append::signed(&alice, v1, sid(0xAA), ChannelMode::Public, &entry);

    assert_stored_everywhere(&h, &own, "ZID v1, own sector");
    assert_rejected_everywhere(&h, &elsewhere, WRITER_NOT_ALLOWED, "ZID v1, other sector");
}
