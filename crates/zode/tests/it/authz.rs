//! Authorization of every sector request type from a remote peer, over
//! the network (p6-gates).
//!
//! Zode A serves; zode B is the remote peer. Everything B sends reaches A's
//! sector handler as `RequestOrigin::Remote`:
//! - Append and BatchAppend: unsigned, forged, key-swapped, replayed (to
//!   another sector, program or mode) and garbage writer signatures are
//!   refused with `WriterUnauthorized` and nothing is stored; owner-only
//!   programs refuse other writers; modes a program does not allow are
//!   refused.
//! - Every KV request (Get, Put, Delete, Contains, PrefixScan) is refused
//!   with `PolicyReject`, leaks nothing and changes nothing.
//! - Every request type for a program A does not serve is refused with
//!   `PolicyReject`, and so is every per-sector request for a sector outside
//!   A's sector filter.

use std::collections::HashSet;

use grid_core::{
    ChannelMode, ErrorCode, KvContainsRequest, KvDeleteRequest, KvGetRequest, KvPrefixScanRequest,
    KvPutRequest, ProgramId, SectorAppendResult, SectorBatchAppendEntry, SectorBatchAppendRequest,
    SectorBatchLogLengthRequest, SectorId, SectorLogLengthRequest, SectorRequest, SectorResponse,
    WriterSignature,
};
use grid_programs_zid::{sector_id_for_owner, ZidDescriptor, ZidMessage};
use grid_storage::SectorStore;
use zid::IdentitySigningKey;
use zode::SectorFilter;

use crate::{direct_pair, interlink_pid, net, writer_key, Append, TestZode};

/// A program no test zode serves.
fn unserved_pid() -> ProgramId {
    ProgramId::from([0x77; 32])
}

fn zid_pid() -> ProgramId {
    ZidDescriptor::v1().program_id().unwrap()
}

/// A public Interlink append with its own sector (unique per `n`).
fn message(n: u64) -> Append {
    Append::interlink_public(&writer_key(1), &format!("authz message {n}"), 50_000 + n)
}

/// Writer-signature attacks on appends, each in a sector of its own.
fn bad_writers() -> Vec<(&'static str, Append)> {
    let mut out = Vec::new();

    let mut unsigned = message(1);
    unsigned.writer.signature.clear();
    unsigned.writer.key.clear();
    out.push(("empty writer", unsigned));

    let signed = message(2);
    let forged = Append {
        entry: message(3).entry,
        ..signed
    };
    out.push(("signature over another entry", forged));

    let mut swapped = message(4);
    swapped.writer.key = writer_key(2).verifying_key().to_bytes();
    out.push(("another writer's key", swapped));

    let mut other_sector = message(5);
    other_sector.sector_id = message(6).sector_id;
    out.push(("replayed to another sector", other_sector));

    let mut other_mode = message(7);
    other_mode.mode = ChannelMode::Encrypted;
    out.push(("replayed in another mode", other_mode));

    let mut other_program = message(8);
    other_program.program_id = crate::batch_pid();
    out.push(("replayed to another program", other_program));

    let mut garbage = message(9);
    garbage.writer.signature = vec![0x5a; garbage.writer.signature.len()];
    out.push(("garbage signature", garbage));

    let mut truncated = message(10);
    truncated.writer.signature.truncate(100);
    out.push(("truncated signature", truncated));

    for (label, a) in &out {
        assert!(
            grid_crypto::verify_append(&a.writer, &a.program_id, &a.sector_id, a.mode, &a.entry)
                .is_err(),
            "{label}: the attack verifies"
        );
    }
    out
}

/// The append request without any writer.
fn without_writer(append: &Append) -> SectorRequest {
    let mut request = append.request();
    if let SectorRequest::Append(r) = &mut request {
        r.writer = None;
    }
    request
}

fn batch(program_id: ProgramId, appends: &[&Append]) -> SectorRequest {
    SectorRequest::BatchAppend(SectorBatchAppendRequest {
        program_id,
        entries: appends
            .iter()
            .map(|a| SectorBatchAppendEntry {
                sector_id: a.sector_id.clone(),
                entry: a.entry.clone(),
                shape_proof: None,
                mode: a.mode,
                writer: Some(a.writer.clone()),
            })
            .collect(),
    })
}

async fn append_result(
    from: &TestZode,
    to: &TestZode,
    request: SectorRequest,
) -> SectorAppendResult {
    match from.request(&to.id(), request).await {
        SectorResponse::Append(r) => SectorAppendResult {
            ok: r.ok,
            index: r.index,
            error_code: r.error_code,
        },
        other => panic!("unexpected response {other:?}"),
    }
}

async fn batch_results(
    from: &TestZode,
    to: &TestZode,
    request: SectorRequest,
) -> Vec<SectorAppendResult> {
    match from.request(&to.id(), request).await {
        SectorResponse::BatchAppend(r) => r.results,
        other => panic!("unexpected response {other:?}"),
    }
}

fn assert_refused(result: &SectorAppendResult, code: ErrorCode, label: &str) {
    assert!(!result.ok, "{label}: accepted");
    assert_eq!(result.index, None, "{label}");
    assert_eq!(result.error_code, Some(code), "{label}");
}

fn assert_nothing_stored(
    zode: &TestZode,
    program_id: &ProgramId,
    sector_id: &SectorId,
    label: &str,
) {
    let storage = zode.zode.storage();
    assert_eq!(
        storage.log_length(program_id, sector_id).unwrap(),
        0,
        "{label}: stored"
    );
    assert_eq!(
        storage.get_entry(program_id, sector_id, 0).unwrap(),
        None,
        "{label}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn appends_without_a_valid_writer_are_refused_on_both_paths() {
    let (a, b) = direct_pair([101, 102]).await;
    let attacks = bad_writers();

    // Single appends.
    let unsigned = message(11);
    let r = append_result(&b, &a, without_writer(&unsigned)).await;
    assert_refused(&r, ErrorCode::WriterUnauthorized, "no writer");
    assert_nothing_stored(&a, &unsigned.program_id, &unsigned.sector_id, "no writer");
    for (label, attack) in &attacks {
        let r = append_result(&b, &a, attack.request()).await;
        assert_refused(&r, ErrorCode::WriterUnauthorized, label);
        assert_nothing_stored(&a, &attack.program_id, &attack.sector_id, label);
    }

    // One batch mixing valid entries with every attack on the same program
    // (the cross-program replay is the only attack that needs its own).
    let (good1, good2) = (message(12), message(13));
    let same_program: Vec<&(&str, Append)> = attacks
        .iter()
        .filter(|(_, a)| a.program_id == interlink_pid())
        .collect();
    let mut entries = vec![&good1];
    entries.extend(same_program.iter().map(|(_, a)| a));
    entries.push(&good2);
    let mut request = batch(interlink_pid(), &entries);
    if let SectorRequest::BatchAppend(r) = &mut request {
        // And one entry with no writer at all.
        let mut no_writer = r.entries[1].clone();
        no_writer.sector_id = message(14).sector_id;
        no_writer.writer = None;
        r.entries.push(no_writer);
    }
    let results = batch_results(&b, &a, request).await;
    assert_eq!(results.len(), entries.len() + 1);
    assert!(
        results[0].ok && results[entries.len() - 1].ok,
        "{results:?}"
    );
    for (i, (label, attack)) in same_program.iter().enumerate() {
        assert_refused(&results[i + 1], ErrorCode::WriterUnauthorized, label);
        assert_nothing_stored(&a, &attack.program_id, &attack.sector_id, label);
    }
    assert_refused(
        &results[entries.len()],
        ErrorCode::WriterUnauthorized,
        "batch, no writer",
    );
    for good in [&good1, &good2] {
        assert_eq!(
            a.stored(good),
            Some((good.entry.clone(), Some(good.writer.clone())))
        );
    }
    a.shutdown().await;
    b.shutdown().await;
}

fn zid_record(owner: &IdentitySigningKey) -> Vec<u8> {
    ZidMessage {
        owner_did: owner.did(),
        display_name: Some("authz".into()),
        owner_key: owner.verifying_key().to_bytes(),
        timestamp_ms: 1,
    }
    .encode_canonical()
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_only_programs_and_modes_are_enforced_remotely() {
    let (a, b) = direct_pair([103, 104]).await;
    let (alice, mallory) = (writer_key(11), writer_key(12));
    let alice_sector = sector_id_for_owner(&alice.did());

    let cases = [
        (
            "another writer in the owner's sector",
            Append::signed(
                &mallory,
                zid_pid(),
                alice_sector.clone(),
                ChannelMode::Public,
                zid_record(&alice),
            ),
            ErrorCode::WriterUnauthorized,
        ),
        (
            "own record in the owner's sector",
            Append::signed(
                &mallory,
                zid_pid(),
                alice_sector.clone(),
                ChannelMode::Public,
                zid_record(&mallory),
            ),
            ErrorCode::WriterUnauthorized,
        ),
        (
            "owner's record in the writer's own sector",
            Append::signed(
                &mallory,
                zid_pid(),
                sector_id_for_owner(&mallory.did()),
                ChannelMode::Public,
                zid_record(&alice),
            ),
            ErrorCode::WriterUnauthorized,
        ),
        (
            "a mode the program does not allow",
            Append::signed(
                &alice,
                zid_pid(),
                alice_sector.clone(),
                ChannelMode::Encrypted,
                vec![1; 64],
            ),
            ErrorCode::PolicyReject,
        ),
    ];
    for (label, append, code) in &cases {
        let r = append_result(&b, &a, append.request()).await;
        assert_refused(&r, *code, label);
        let results = batch_results(&b, &a, batch(zid_pid(), &[append])).await;
        assert_refused(&results[0], *code, &format!("batch: {label}"));
        assert_nothing_stored(&a, &append.program_id, &append.sector_id, label);
    }

    // Control: the owner writes its own record.
    let own = Append::signed(
        &alice,
        zid_pid(),
        alice_sector,
        ChannelMode::Public,
        zid_record(&alice),
    );
    let r = append_result(&b, &a, own.request()).await;
    assert!(r.ok, "owner refused: {r:?}");
    a.shutdown().await;
    b.shutdown().await;
}

/// Every KV request type, for `program_id`.
fn kv_requests(program_id: ProgramId) -> Vec<SectorRequest> {
    vec![
        SectorRequest::KvGet(KvGetRequest {
            program_id,
            key: b"secret".to_vec(),
        }),
        SectorRequest::KvContains(KvContainsRequest {
            program_id,
            key: b"secret".to_vec(),
        }),
        SectorRequest::KvPrefixScan(KvPrefixScanRequest {
            program_id,
            prefix: b"sec".to_vec(),
            max_entries: 64,
        }),
        SectorRequest::KvPut(KvPutRequest {
            program_id,
            key: b"secret".to_vec(),
            value: b"overwritten".to_vec(),
        }),
        SectorRequest::KvPut(KvPutRequest {
            program_id,
            key: b"planted".to_vec(),
            value: b"by a peer".to_vec(),
        }),
        SectorRequest::KvDelete(KvDeleteRequest {
            program_id,
            key: b"secret".to_vec(),
        }),
    ]
}

fn assert_kv_refused(response: &SectorResponse) {
    let refused = Some(ErrorCode::PolicyReject);
    match response {
        SectorResponse::KvGet(r) => {
            assert_eq!(r.error_code, refused);
            assert_eq!(r.value, None, "KvGet leaked the value");
        }
        SectorResponse::KvContains(r) => {
            assert_eq!(r.error_code, refused);
            assert!(!r.exists, "KvContains leaked existence");
        }
        SectorResponse::KvPrefixScan(r) => {
            assert_eq!(r.error_code, refused);
            assert!(r.entries.is_empty(), "KvPrefixScan leaked entries");
        }
        SectorResponse::KvPut(r) => {
            assert!(!r.ok);
            assert_eq!(r.error_code, refused);
        }
        SectorResponse::KvDelete(r) => {
            assert!(!r.ok);
            assert_eq!(r.error_code, refused);
        }
        other => panic!("unexpected response {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_kv_requests_are_refused_and_change_nothing() {
    let (a, b) = direct_pair([105, 106]).await;
    let storage = a.zode.storage();
    for program_id in [interlink_pid(), crate::batch_pid(), unserved_pid()] {
        storage.kv_put(&program_id, b"secret", b"value").unwrap();
        for request in kv_requests(program_id) {
            let response = b.request(&a.id(), request.clone()).await;
            assert_kv_refused(&response);
        }
        assert_eq!(
            storage.kv_get(&program_id, b"secret").unwrap(),
            Some(b"value".to_vec()),
            "a remote KV request changed the store"
        );
        assert_eq!(storage.kv_get(&program_id, b"planted").unwrap(), None);
    }
    a.shutdown().await;
    b.shutdown().await;
}

/// Every non-KV request type for `program_id` and `sector_id`, with a
/// validly signed entry.
fn sector_requests(append: &Append) -> Vec<SectorRequest> {
    let (program_id, sector_id) = (append.program_id, append.sector_id.clone());
    vec![
        append.request(),
        batch(program_id, &[append]),
        SectorRequest::ReadLog(grid_core::SectorReadLogRequest {
            program_id,
            sector_id: sector_id.clone(),
            from_index: 0,
            max_entries: 16,
        }),
        SectorRequest::LogLength(SectorLogLengthRequest {
            program_id,
            sector_id: sector_id.clone(),
        }),
        SectorRequest::BatchLogLength(SectorBatchLogLengthRequest {
            program_id,
            sector_ids: vec![sector_id],
        }),
    ]
}

/// The response refuses the whole request (or every entry) with
/// `PolicyReject`.
fn assert_policy_reject(response: &SectorResponse, label: &str) {
    let refused = Some(ErrorCode::PolicyReject);
    match response {
        SectorResponse::Append(r) => {
            assert!(!r.ok, "{label}");
            assert_eq!(r.error_code, refused, "{label}");
        }
        SectorResponse::BatchAppend(r) => {
            assert!(!r.results.is_empty(), "{label}");
            for e in &r.results {
                assert!(!e.ok, "{label}");
                assert_eq!(e.error_code, refused, "{label}");
            }
        }
        SectorResponse::ReadLog(r) => {
            assert_eq!(r.error_code, refused, "{label}");
            assert!(r.entries.is_empty() && r.writers.is_empty(), "{label}");
        }
        SectorResponse::LogLength(r) => {
            assert_eq!(r.error_code, refused, "{label}");
            assert_eq!(r.length, 0, "{label}");
        }
        SectorResponse::BatchLogLength(r) => {
            let all_refused = r.error_code == refused
                || (!r.results.is_empty() && r.results.iter().all(|e| e.error_code == refused));
            assert!(all_refused, "{label}: {r:?}");
        }
        other => panic!("{label}: unexpected response {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_request_for_an_unserved_program_is_refused() {
    let (a, b) = direct_pair([107, 108]).await;
    let append = Append::signed(
        &writer_key(1),
        unserved_pid(),
        SectorId::from_bytes(vec![7; 32]),
        ChannelMode::Public,
        b"for a program A does not serve".to_vec(),
    );
    for request in sector_requests(&append) {
        let response = b.request(&a.id(), request.clone()).await;
        assert_policy_reject(
            &response,
            &format!("{request:?}").chars().take(60).collect::<String>(),
        );
    }
    assert_nothing_stored(&a, &append.program_id, &append.sector_id, "unserved");

    // Control: the same request types for a served program are answered.
    let served = message(20);
    for request in sector_requests(&served) {
        let response = b.request(&a.id(), request).await;
        let error = match &response {
            SectorResponse::Append(r) => r.error_code,
            SectorResponse::BatchAppend(r) => r.results[0]
                .error_code
                .filter(|c| *c != ErrorCode::SlotOccupied),
            SectorResponse::ReadLog(r) => r.error_code,
            SectorResponse::LogLength(r) => r.error_code,
            SectorResponse::BatchLogLength(r) => r.error_code,
            other => panic!("unexpected response {other:?}"),
        };
        assert_eq!(error, None, "served program refused: {response:?}");
    }
    a.shutdown().await;
    b.shutdown().await;
}

/// A sector outside the serving zode's allow list: every per-sector request
/// is refused.
async fn filtered_pair() -> (TestZode, TestZode, Append, Append) {
    let allowed = message(30);
    let filtered = message(31);
    let allow = allowed.sector_id.clone();
    let a = TestZode::start_with(net(109, crate::loopback()), move |c| {
        c.sector_filter = SectorFilter::AllowList(HashSet::from([allow]));
    })
    .await;
    let b = TestZode::listening(110).await;
    b.connect(&a, a.direct_addr().await).await;
    (a, b, allowed, filtered)
}

#[tokio::test(flavor = "multi_thread")]
async fn sector_filter_applies_to_appends_reads_and_lengths() {
    let (a, b, allowed, filtered) = filtered_pair().await;
    for request in sector_requests(&filtered) {
        if matches!(request, SectorRequest::BatchLogLength(_)) {
            continue; // see batch_log_length_honours_the_sector_filter
        }
        let response = b.request(&a.id(), request.clone()).await;
        assert_policy_reject(
            &response,
            &format!("{request:?}").chars().take(60).collect::<String>(),
        );
    }
    assert_nothing_stored(&a, &filtered.program_id, &filtered.sector_id, "filtered");
    // Control: the allowed sector is served.
    assert!(append_result(&b, &a, allowed.request()).await.ok);
    allowed.assert_read_back(
        &b.read_log(&a.id(), allowed.program_id, &allowed.sector_id)
            .await,
    );
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "bug: SectorRequest::BatchLogLength checks only the program, not the sector filter \
            (crates/zode/src/sector_handler/mod.rs handle_batch_log_length), so it answers \
            lengths for sectors LogLength and ReadLog refuse"]
async fn batch_log_length_honours_the_sector_filter() {
    let (a, b, allowed, filtered) = filtered_pair().await;
    let request = SectorRequest::BatchLogLength(SectorBatchLogLengthRequest {
        program_id: filtered.program_id,
        sector_ids: vec![allowed.sector_id.clone(), filtered.sector_id.clone()],
    });
    match b.request(&a.id(), request).await {
        SectorResponse::BatchLogLength(r) => {
            assert_eq!(r.results.len(), 2, "{r:?}");
            assert_eq!(r.results[0].error_code, None);
            assert_eq!(
                r.results[1].error_code,
                Some(ErrorCode::PolicyReject),
                "{r:?}"
            );
        }
        other => panic!("unexpected response {other:?}"),
    }
    a.shutdown().await;
    b.shutdown().await;
}

/// `WriterSignature` is a plain pair of byte strings; an empty one is not
/// "no writer" but must fail verification all the same.
#[test]
fn empty_writer_signature_does_not_verify() {
    let a = message(40);
    let empty = WriterSignature {
        key: Vec::new(),
        signature: Vec::new(),
    };
    assert!(
        grid_crypto::verify_append(&empty, &a.program_id, &a.sector_id, a.mode, &a.entry).is_err()
    );
}
