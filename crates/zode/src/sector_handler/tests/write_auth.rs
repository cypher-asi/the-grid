//! Writer signatures: mandatory for remote and gossiped appends, verified
//! over the exact program, sector, mode and entry, and returned by ReadLog.

use super::*;

fn chat_handler(storage: &Arc<RocksStorage>) -> Handler {
    rules_handler(storage, chat_pid(), chat_rules(AllowedModes::BOTH))
}

#[test]
fn unsigned_remote_append_is_rejected_on_every_path() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage);
    for mode in MODES {
        let append = Append::unsigned(chat_pid(), sid(0xAA), mode, &valid_entry(mode));
        assert_rejected_everywhere(&h, &append, WRITER_MISSING, "unsigned");
    }
}

#[test]
fn local_append_without_writer_is_accepted_and_reads_back_without_writers() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage);
    for mode in MODES {
        let sector = sid(mode.as_u8());
        let append = Append::unsigned(chat_pid(), sector.clone(), mode, &valid_entry(mode));
        for path in DIRECT_PATHS {
            assert_eq!(
                submit(&h, &append, RequestOrigin::Local, path),
                Outcome::Stored,
                "{path:?}, {mode} mode"
            );
        }
        let log = read_log(&h, chat_pid(), &sector);
        assert_eq!(log.entries.len(), 2, "{mode} mode");
        assert!(log.writers.is_empty(), "{mode} mode: {:?}", log.writers);
    }
}

#[test]
fn local_append_with_invalid_writer_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage);
    for mode in MODES {
        let entry = valid_entry(mode);
        let mut append = Append::signed(&key(1), chat_pid(), sid(0xAA), mode, &entry);
        append.entry = b"tampered".to_vec();
        for path in DIRECT_PATHS {
            assert_eq!(
                submit(&h, &append, RequestOrigin::Local, path),
                WRITER_INVALID.on(path),
                "{path:?}, {mode} mode"
            );
        }
    }
    assert_eq!(log_length(&h, &chat_pid(), &sid(0xAA)), 0);
}

/// A writer signature that does not belong to the append it is attached
/// to, built from a valid signature by key 1 over `append`.
struct BadWriter {
    label: &'static str,
    build: fn(&Append) -> WriterSignature,
}

fn sign_variant(append: &Append, f: impl FnOnce(&mut Append)) -> WriterSignature {
    let mut signed = append.clone();
    f(&mut signed);
    sign(
        &key(1),
        &signed.program_id,
        &signed.sector_id,
        signed.mode,
        &signed.entry,
    )
}

const BAD_WRITERS: &[BadWriter] = &[
    BadWriter {
        label: "key A's signature with key B's public key",
        build: |a| WriterSignature {
            key: key(2).verifying_key().to_bytes(),
            ..sign_variant(a, |_| {})
        },
    },
    BadWriter {
        label: "signature over a different entry",
        build: |a| sign_variant(a, |s| s.entry.push(0)),
    },
    BadWriter {
        label: "signature over a different sector",
        build: |a| sign_variant(a, |s| s.sector_id = sid(0xEE)),
    },
    BadWriter {
        label: "signature over a different program",
        build: |a| sign_variant(a, |s| s.program_id = other_pid()),
    },
    BadWriter {
        label: "signature over a different mode",
        build: |a| sign_variant(a, |s| s.mode = other_mode(s.mode)),
    },
    BadWriter {
        label: "garbage key bytes",
        build: |a| WriterSignature {
            key: vec![0xAB; 64],
            ..sign_variant(a, |_| {})
        },
    },
    BadWriter {
        label: "truncated key",
        build: |a| {
            let mut writer = sign_variant(a, |_| {});
            writer.key.pop();
            writer
        },
    },
    BadWriter {
        label: "garbage signature bytes",
        build: |a| WriterSignature {
            signature: vec![0xCD; 64],
            ..sign_variant(a, |_| {})
        },
    },
    BadWriter {
        label: "flipped signature bit",
        build: |a| {
            let mut writer = sign_variant(a, |_| {});
            let last = writer.signature.len() - 1;
            writer.signature[last] ^= 1;
            writer
        },
    },
    BadWriter {
        label: "empty key and signature",
        build: |_| WriterSignature {
            key: Vec::new(),
            signature: Vec::new(),
        },
    },
];

#[test]
fn mismatched_or_malformed_writers_are_rejected_on_every_path() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage);
    for mode in MODES {
        let append = Append::unsigned(chat_pid(), sid(0xAA), mode, &valid_entry(mode));
        for case in BAD_WRITERS {
            let bad = Append {
                writer: Some((case.build)(&append)),
                ..append.clone()
            };
            assert_rejected_everywhere(&h, &bad, WRITER_INVALID, case.label);
        }
    }
}

#[test]
fn valid_append_is_stored_and_read_back_with_its_writer() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage);
    for mode in MODES {
        let sector = sid(mode.as_u8());
        for (seed, path) in (1u8..).zip(ALL_PATHS) {
            let entry = valid_entry(mode);
            let append = Append::signed(&key(seed), chat_pid(), sector.clone(), mode, &entry);
            assert_eq!(
                submit(&h, &append, RequestOrigin::Remote, path),
                Outcome::Stored,
                "{path:?}, {mode} mode"
            );
            let index = usize::from(seed - 1);
            let log = read_log(&h, chat_pid(), &sector);
            assert_eq!(log.entries[index].as_slice(), entry.as_slice());
            assert_eq!(log.writers.len(), log.entries.len());
            assert_eq!(log.writers[index], append.writer, "{path:?}, {mode} mode");
        }
    }
}

#[test]
fn read_log_reports_writers_parallel_to_entries() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage);
    let mode = ChannelMode::Encrypted;
    let local = Append::unsigned(chat_pid(), sid(0xAA), mode, b"service state");
    let signed = Append::signed(&key(1), chat_pid(), sid(0xAA), mode, b"peer entry");

    assert_eq!(
        submit(&h, &local, RequestOrigin::Local, Path::Single),
        Outcome::Stored
    );
    assert_eq!(
        submit(&h, &signed, RequestOrigin::Remote, Path::Single),
        Outcome::Stored
    );
    let log = read_log(&h, chat_pid(), &sid(0xAA));
    assert_eq!(log.entries.len(), 2);
    assert_eq!(log.writers, vec![None, signed.writer]);
}

#[test]
fn batch_checks_each_entry_writer_separately() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage);
    let mode = ChannelMode::Encrypted;
    let good = Append::signed(&key(1), chat_pid(), sid(1), mode, b"good");
    let unsigned = Append::unsigned(chat_pid(), sid(2), mode, b"unsigned");
    let mut tampered = Append::signed(&key(1), chat_pid(), sid(3), mode, b"tampered");
    tampered.entry = b"changed".to_vec();

    let codes = submit_batch_entries(
        &h,
        chat_pid(),
        vec![
            batch_entry(&good),
            batch_entry(&unsigned),
            batch_entry(&tampered),
        ],
        RequestOrigin::Remote,
    );
    assert_eq!(
        codes,
        vec![
            None,
            Some(ErrorCode::WriterUnauthorized),
            Some(ErrorCode::WriterUnauthorized)
        ]
    );
    assert_eq!(log_length(&h, &chat_pid(), &sid(1)), 1);
    assert_eq!(log_length(&h, &chat_pid(), &sid(2)), 0);
    assert_eq!(log_length(&h, &chat_pid(), &sid(3)), 0);
}

#[test]
fn duplicate_gossip_retry_reports_duplicate() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage);
    for mode in MODES {
        let sector = sid(mode.as_u8());
        let append = Append::signed(
            &key(1),
            chat_pid(),
            sector.clone(),
            mode,
            &valid_entry(mode),
        );
        let msg = gossip_msg(&append, 0);

        assert!(matches!(
            h.handle_gossip_append(&msg),
            GossipAppendResult::Stored
        ));
        let retry = h.handle_gossip_append(&msg);
        assert!(
            matches!(retry, GossipAppendResult::Duplicate),
            "{mode} mode: {retry:?}"
        );
        let log = read_log(&h, chat_pid(), &sector);
        assert_eq!(log.entries.len(), 1);
        assert_eq!(log.writers, vec![append.writer]);
    }
}

#[test]
fn gossip_retry_without_writer_is_still_rejected() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage);
    let mode = ChannelMode::Encrypted;
    let append = Append::signed(&key(1), chat_pid(), sid(0xAA), mode, b"entry");
    assert!(matches!(
        h.handle_gossip_append(&gossip_msg(&append, 0)),
        GossipAppendResult::Stored
    ));

    let stripped = Append {
        writer: None,
        ..append
    };
    let result = h.handle_gossip_append(&gossip_msg(&stripped, 0));
    assert!(
        matches!(
            result,
            GossipAppendResult::Rejected(GossipRejectReason::WriterMissing)
        ),
        "{result:?}"
    );
}
