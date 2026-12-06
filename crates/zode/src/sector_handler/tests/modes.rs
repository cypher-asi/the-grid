//! Channel modes: the program decides which modes it accepts; public
//! entries are schema-checked and carry no proof, encrypted entries keep
//! the shape proof check.

use grid_core::ProofSystem;

use super::*;

#[test]
fn mode_not_allowed_by_the_program_is_rejected() {
    let cases = [
        (AllowedModes::ENCRYPTED_ONLY, ChannelMode::Public),
        (AllowedModes::PUBLIC_ONLY, ChannelMode::Encrypted),
    ];
    for (modes, refused) in cases {
        let (storage, _dir) = open_storage();
        let h = rules_handler(&storage, chat_pid(), chat_rules(modes));
        let refused_append = Append::signed(
            &key(1),
            chat_pid(),
            sid(0xAA),
            refused,
            &valid_entry(refused),
        );
        assert_rejected_everywhere(&h, &refused_append, MODE_NOT_ALLOWED, "refused mode");

        let allowed = other_mode(refused);
        let allowed_append = Append::signed(
            &key(1),
            chat_pid(),
            sid(0xBB),
            allowed,
            &valid_entry(allowed),
        );
        assert_stored_everywhere(&h, &allowed_append, "allowed mode");
    }
}

#[test]
fn mode_is_checked_before_the_writer() {
    let (storage, _dir) = open_storage();
    let h = rules_handler(
        &storage,
        chat_pid(),
        chat_rules(AllowedModes::ENCRYPTED_ONLY),
    );
    let append = Append::unsigned(chat_pid(), sid(0xAA), ChannelMode::Public, &note("hi"));
    assert_rejected_everywhere(&h, &append, MODE_NOT_ALLOWED, "unsigned public");
}

#[derive(Serialize)]
struct WrongType {
    body: u64,
}

#[derive(Serialize)]
struct UnknownField<'a> {
    body: &'a str,
    extra: &'a str,
}

#[derive(Serialize)]
struct MissingBody {
    n: u64,
}

fn cbor<T: Serialize>(value: &T) -> Vec<u8> {
    grid_core::encode_canonical(value).expect("encode")
}

fn schema_violations() -> Vec<(&'static str, Vec<u8>)> {
    let mut trailing = note("hi");
    trailing.push(0x00);
    vec![
        ("body has the wrong type", cbor(&WrongType { body: 5 })),
        (
            "undeclared field",
            cbor(&UnknownField {
                body: "hi",
                extra: "x",
            }),
        ),
        ("required field missing", cbor(&MissingBody { n: 1 })),
        ("not a map", cbor(&"just text")),
        ("trailing bytes", trailing),
        ("not CBOR", vec![0xFF, 0xFF, 0xFF]),
        ("empty", Vec::new()),
    ]
}

#[test]
fn public_entry_violating_the_schema_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = rules_handler(&storage, chat_pid(), chat_rules(AllowedModes::BOTH));
    for (label, entry) in schema_violations() {
        let append = Append::signed(&key(1), chat_pid(), sid(0xAA), ChannelMode::Public, &entry);
        assert_rejected_everywhere(&h, &append, SCHEMA_VIOLATION, label);
    }
}

#[test]
fn encrypted_entry_is_not_schema_checked() {
    let (storage, _dir) = open_storage();
    let h = rules_handler(&storage, chat_pid(), chat_rules(AllowedModes::BOTH));
    for (label, entry) in schema_violations() {
        let append = Append::signed(
            &key(1),
            chat_pid(),
            sid(0xAA),
            ChannelMode::Encrypted,
            &entry,
        );
        assert_stored_everywhere(&h, &append, label);
    }
}

#[test]
fn public_entry_with_a_shape_proof_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = rules_handler(&storage, chat_pid(), chat_rules(AllowedModes::BOTH));
    let mut append = Append::signed(
        &key(1),
        chat_pid(),
        sid(0xAA),
        ChannelMode::Public,
        &note("hi"),
    );
    append.shape_proof = Some(dummy_shape_proof());
    assert_rejected_everywhere(&h, &append, PROOF_NOT_ALLOWED, "public with proof");
}

#[test]
fn valid_public_entry_is_stored() {
    let (storage, _dir) = open_storage();
    let h = rules_handler(&storage, chat_pid(), chat_rules(AllowedModes::BOTH));
    let entry = note("hello world");
    let append = Append::signed(&key(1), chat_pid(), sid(0xAA), ChannelMode::Public, &entry);
    assert_stored_everywhere(&h, &append, "valid public");

    let log = read_log(&h, chat_pid(), &sid(0xAA));
    assert_eq!(log.entries.len(), ALL_PATHS.len());
    assert!(log.entries.iter().all(|e| e.as_slice() == entry.as_slice()));
    assert!(log.writers.iter().all(|w| *w == append.writer));
}

#[test]
fn public_entries_without_a_program_schema_are_stored() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, None);
    let append = Append::signed(&key(1), pid(), sid(0xAA), ChannelMode::Public, b"any bytes");
    assert_stored_everywhere(&h, &append, "default rules, public");
}

#[test]
fn encrypted_entry_without_a_required_proof_is_rejected() {
    let (storage, _dir) = open_storage();
    let rules = ProgramRules {
        proof_system: Some(ProofSystem::Groth16),
        ..chat_rules(AllowedModes::BOTH)
    };
    let h = rules_handler(&storage, chat_pid(), rules);
    let append = Append::signed(
        &key(1),
        chat_pid(),
        sid(0xAA),
        ChannelMode::Encrypted,
        b"ciphertext without proof",
    );
    assert_rejected_everywhere(&h, &append, PROOF_MISSING, "encrypted, no proof");

    // The proof requirement applies to encrypted entries only.
    let public = Append::signed(
        &key(1),
        chat_pid(),
        sid(0xAA),
        ChannelMode::Public,
        &note("hi"),
    );
    assert_stored_everywhere(&h, &public, "public on a proof program");
}
