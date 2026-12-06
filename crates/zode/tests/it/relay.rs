//! Two zodes without listeners sync a sector through a z2z relay started
//! in the test.

use grid_core::{ChannelMode, SectorId};

use crate::{batch_pid, relayed_pair, writer_key, Append};

/// C sends a public Interlink append and an encrypted append to D through
/// the relay and reads both back.
#[tokio::test(flavor = "multi_thread")]
async fn sector_append_and_read_back_via_relay() {
    let (c, d) = relayed_pair(90, [11, 12]).await;
    let key = writer_key(3);

    let public = Append::interlink_public(&key, "hello through the relay", 3_000);
    let encrypted = Append::signed(
        &key,
        batch_pid(),
        SectorId::from_bytes(vec![0xe1; 32]),
        ChannelMode::Encrypted,
        vec![0x5a; 4096],
    );
    for append in [&public, &encrypted] {
        let response = c.append(&d.id(), append).await;
        assert!(response.ok, "append rejected: {:?}", response.error_code);
        let read = c
            .read_log(&d.id(), append.program_id, &append.sector_id)
            .await;
        append.assert_read_back(&read);
        assert_eq!(
            d.stored(append),
            Some((append.entry.clone(), Some(append.writer.clone())))
        );
    }

    c.shutdown().await;
    d.shutdown().await;
}
