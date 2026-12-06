//! Two zodes sync a public Interlink sector directly: by a sector append
//! over the network and by a published gossip append.

use crate::{direct_pair, eventually, writer_key, Append};

/// A writer-signed public Interlink message appended over the network is
/// read back, with its writer, over the network.
#[tokio::test(flavor = "multi_thread")]
async fn sector_append_and_read_back_directly() {
    let (a, b) = direct_pair([1, 2]).await;
    let key = writer_key(1);
    let append = Append::interlink_public(&key, "hello over z2z", 1_000);

    let response = b.append(&a.id(), &append).await;
    assert!(response.ok, "append rejected: {:?}", response.error_code);
    assert_eq!(response.index, Some(0));

    let read = b
        .read_log(&a.id(), append.program_id, &append.sector_id)
        .await;
    append.assert_read_back(&read);
    assert_eq!(
        a.stored(&append),
        Some((append.entry.clone(), Some(append.writer.clone())))
    );

    // An unsigned append over the network is refused.
    let mut unsigned = Append::interlink_public(&key, "no writer", 1_001).request();
    if let grid_core::SectorRequest::Append(r) = &mut unsigned {
        r.writer = None;
    }
    match b.request(&a.id(), unsigned).await {
        grid_core::SectorResponse::Append(r) => assert!(!r.ok),
        other => panic!("unexpected response {other:?}"),
    }

    a.shutdown().await;
    b.shutdown().await;
}

/// A gossip append published by A on the program topic is stored on B with
/// its writer.
#[tokio::test(flavor = "multi_thread")]
async fn published_gossip_append_is_stored() {
    let (a, b) = direct_pair([3, 4]).await;
    let append = Append::interlink_public(&writer_key(2), "gossiped", 2_000);

    // A drops a publish until it has seen B's subscription, so publish
    // again (bounded) until B has stored it; repeats are duplicates.
    let mut published = 0u32;
    eventually("the gossip append on B", || {
        published += 1;
        if published % 10 == 1 {
            a.zode.publish(append.topic(), append.gossip_bytes());
        }
        // The entry and its writer are two storage writes (entry first, see
        // `store_extras`), so wait for both; checking right after the entry
        // appears races the writer write under load.
        async { b.stored(&append).filter(|(_, writer)| writer.is_some()) }
    })
    .await;
    assert_eq!(
        b.stored(&append),
        Some((append.entry.clone(), Some(append.writer.clone())))
    );

    // And it reads back from B over the network, writer included.
    let read = a
        .read_log(&b.id(), append.program_id, &append.sector_id)
        .await;
    append.assert_read_back(&read);

    a.shutdown().await;
    b.shutdown().await;
}
