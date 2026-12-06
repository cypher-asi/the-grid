//! A batch of ten signed 330 KiB encrypted entries (the size of a batch of
//! STARK-proved entries) goes through directly and via the relay.
//!
//! The default programs cannot take it: Interlink v2 encrypted entries need
//! a STARK shape proof, and ZID is owner-only. The batch goes to the
//! [`batch_pid`] test program (default rules: no proof), subscribed through
//! `ZodeConfig.topics`, with the entry limit raised above 330 KiB.

use grid_core::{
    ChannelMode, SectorBatchAppendEntry, SectorBatchAppendRequest, SectorId, SectorRequest,
    SectorResponse, MAX_BATCH_PAYLOAD_BYTES,
};

use crate::{batch_pid, direct_pair, relayed_pair, writer_key, Append, TestZode};

const ENTRIES: usize = 10;
const ENTRY_BYTES: usize = 330 * 1024;

fn appends(tag: u8) -> Vec<Append> {
    let key = writer_key(4);
    (0..ENTRIES)
        .map(|i| {
            Append::signed(
                &key,
                batch_pid(),
                SectorId::from_bytes([tag, i as u8].repeat(16)),
                ChannelMode::Encrypted,
                vec![i as u8 ^ tag; ENTRY_BYTES],
            )
        })
        .collect()
}

fn batch(appends: &[Append]) -> SectorRequest {
    SectorRequest::BatchAppend(SectorBatchAppendRequest {
        program_id: batch_pid(),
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

/// `from` sends the batch to `to`; every entry is stored on `to` and reads
/// back over the network with its writer.
async fn send_and_check(from: &TestZode, to: &TestZode, tag: u8) {
    let appends = appends(tag);
    let request = batch(&appends);
    if let SectorRequest::BatchAppend(b) = &request {
        let bytes: usize = b.entries.iter().map(|e| e.payload_bytes()).sum();
        assert!(bytes > ENTRIES * ENTRY_BYTES && bytes <= MAX_BATCH_PAYLOAD_BYTES);
    }
    let encoded = grid_core::encode_canonical(&request).unwrap().len();
    assert!(encoded <= grid_net::MAX_REQRES_BODY, "{encoded} bytes");

    match from.request(&to.id(), request).await {
        SectorResponse::BatchAppend(r) => {
            assert_eq!(r.results.len(), ENTRIES);
            for (i, result) in r.results.iter().enumerate() {
                assert!(result.ok, "entry {i} rejected: {:?}", result.error_code);
                assert_eq!(result.index, Some(0));
            }
        }
        other => panic!("unexpected response {other:?}"),
    }
    for append in &appends {
        assert_eq!(
            to.stored(append),
            Some((append.entry.clone(), Some(append.writer.clone())))
        );
    }
    // Read one back over the network (a 330 KiB response).
    let last = &appends[ENTRIES - 1];
    let read = from
        .read_log(&to.id(), last.program_id, &last.sector_id)
        .await;
    last.assert_read_back(&read);
}

#[tokio::test(flavor = "multi_thread")]
async fn batch_of_ten_330k_entries_directly() {
    let (a, b) = direct_pair([21, 22]).await;
    send_and_check(&b, &a, 0xb1).await;
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn batch_of_ten_330k_entries_via_relay() {
    let (c, d) = relayed_pair(91, [23, 24]).await;
    send_and_check(&c, &d, 0xb2).await;
    c.shutdown().await;
    d.shutdown().await;
}
