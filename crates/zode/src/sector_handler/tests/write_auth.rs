//! Writer signatures: required on every remote and gossiped append, in both
//! modes, and returned on ReadLog.

use super::*;

#[test]
fn unsigned_remote_append_is_rejected_on_every_path() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage, AllowedModes::BOTH);
    for mode in MODES {
        let append = Append::unsigned(chat_pid(), sid(1), mode, &valid_entry(mode));
        assert_rejected_everywhere(
            &h,
            &append,
            ErrorCode::WriterUnauthorized,
            |r| matches!(r, GossipRejectReason::WriterMissing),
            &format!("unsigned {mode}"),
        );
    }
}

#[test]
fn rpc_dispatch_requires_a_writer() {
    let (storage, _dir) = open_storage();
    let rpc = RpcSectorDispatch(Arc::new(handler(&storage, None)));
    let append = Append::unsigned(pid(), sid(1), ChannelMode::Encrypted, b"x");
    match rpc.dispatch(&SectorRequest::Append(append.request())) {
        SectorResponse::Append(r) => assert_eq!(r.error_code, Some(ErrorCode::WriterUnauthorized)),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn local_append_without_writer_is_accepted_and_reads_back_without_writers() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage, AllowedModes::BOTH);
    for mode in MODES {
        let append = Append::unsigned(chat_pid(), sid(2), mode, &valid_entry(mode));
        assert_eq!(
            submit_single(&h, &append, RequestOrigin::Local),
            None,
            "{mode}"
        );
    }
    let log = read_log(&h, chat_pid(), &sid(2));
    assert_eq!(log.entries.len(), 2);
    assert!(log.writers.is_empty());
}

#[test]
fn mismatched_or_malformed_writers_are_rejected_on_every_path() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage, AllowedModes::BOTH);
    for mode in MODES {
        let entry = valid_entry(mode);
        let good = Append::signed(&key(1), chat_pid(), sid(3), mode, &entry);
        let other = |pid: ProgramId, sector: SectorId, m: ChannelMode, e: &[u8]| Append {
            writer: Some(sign(&key(1), &pid, &sector, m, e)),
            ..good.clone()
        };
        let mut swapped_key = good.clone();
        if let Some(w) = swapped_key.writer.as_mut() {
            w.key = key(2).verifying_key().to_bytes();
        }
        let mut garbage_key = good.clone();
        if let Some(w) = garbage_key.writer.as_mut() {
            w.key = vec![0xAB; 40];
        }
        let mut flipped = good.clone();
        if let Some(w) = flipped.writer.as_mut() {
            let last = w.signature.len() - 1;
            w.signature[last] ^= 1;
        }
        let other_mode = match mode {
            ChannelMode::Public => ChannelMode::Encrypted,
            ChannelMode::Encrypted => ChannelMode::Public,
        };
        let cases = [
            ("other key", swapped_key),
            ("other entry", other(chat_pid(), sid(3), mode, b"different")),
            ("other sector", other(chat_pid(), sid(4), mode, &entry)),
            ("other program", other(pid(), sid(3), mode, &entry)),
            ("other mode", other(chat_pid(), sid(3), other_mode, &entry)),
            ("garbage key", garbage_key),
            ("flipped bit", flipped),
        ];
        for (label, append) in cases {
            assert_rejected_everywhere(
                &h,
                &append,
                ErrorCode::WriterUnauthorized,
                |r| matches!(r, GossipRejectReason::WriterSignatureInvalid),
                &format!("{label} ({mode})"),
            );
        }
    }
}

#[test]
fn valid_append_is_stored_and_read_back_with_its_writer() {
    let (storage, _dir) = open_storage();
    let h = chat_handler(&storage, AllowedModes::BOTH);
    for (i, mode) in MODES.into_iter().enumerate() {
        let sector = sid(10 + i as u8);
        let append = Append::signed(
            &key(1),
            chat_pid(),
            sector.clone(),
            mode,
            &valid_entry(mode),
        );
        assert_stored_everywhere(&h, &append, &format!("{mode}"));
        let log = read_log(&h, chat_pid(), &sector);
        assert_eq!(log.writers.len(), 3);
        assert!(log
            .writers
            .iter()
            .all(|w| w.as_ref() == append.writer.as_ref()));
    }
}

#[test]
fn read_log_reports_writers_parallel_to_entries() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, None);
    let local = Append::unsigned(pid(), sid(5), ChannelMode::Encrypted, b"local");
    let signed = Append::signed(&key(1), pid(), sid(5), ChannelMode::Encrypted, b"remote");
    assert_eq!(submit_single(&h, &local, RequestOrigin::Local), None);
    assert_eq!(submit_single(&h, &signed, RequestOrigin::Remote), None);
    let log = read_log(&h, pid(), &sid(5));
    assert_eq!(log.writers, vec![None, signed.writer.clone()]);
}

#[test]
fn duplicate_gossip_retry_reports_duplicate_and_unsigned_retry_is_rejected() {
    let (storage, _dir) = open_storage();
    let h = handler(&storage, None);
    let append = Append::signed(&key(1), pid(), sid(6), ChannelMode::Encrypted, b"entry");
    assert!(matches!(
        h.handle_gossip_append(&append.gossip(0)),
        GossipAppendResult::Stored
    ));
    assert!(matches!(
        h.handle_gossip_append(&append.gossip(0)),
        GossipAppendResult::Duplicate
    ));
    let mut unsigned = append.gossip(0);
    unsigned.writer = None;
    assert!(matches!(
        h.handle_gossip_append(&unsigned),
        GossipAppendResult::Rejected(GossipRejectReason::WriterMissing)
    ));
}
