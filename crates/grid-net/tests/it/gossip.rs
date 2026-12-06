//! Gossip topics: delivery with the verified sender, no echo, and the
//! gossip policy.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use grid_net::{GossipPolicy, NetworkEvent, NetworkService, ZodeId};

use crate::{config, connect, service};

const TOPIC: &str = "prog/test";

/// The next gossip message on `svc` within `within`, if any.
async fn next_gossip(
    svc: &mut NetworkService,
    within: Duration,
) -> Option<(String, Vec<u8>, ZodeId)> {
    let fut = async {
        loop {
            if let Some(NetworkEvent::GossipMessage {
                topic,
                data,
                sender,
            }) = svc.next_event().await
            {
                return (topic, data, sender);
            }
        }
    };
    tokio::time::timeout(within, fut).await.ok()
}

/// Publish `data` from `a` until `b` receives a message (subscriptions
/// propagate asynchronously). Returns what `b` received.
async fn publish_until_received(
    a: &mut NetworkService,
    b: &mut NetworkService,
    data: &[u8],
) -> (String, Vec<u8>, ZodeId) {
    for _ in 0..50 {
        a.publish(TOPIC, data.to_vec()).unwrap();
        if let Some(got) = next_gossip(b, Duration::from_millis(200)).await {
            return got;
        }
    }
    panic!("gossip never arrived");
}

#[tokio::test]
async fn gossip_is_delivered_with_sender_and_not_echoed() {
    let mut a = service(20).await;
    let mut b = service(21).await;
    connect(&mut a, &mut b).await;
    a.subscribe(TOPIC).unwrap();
    b.subscribe(TOPIC).unwrap();
    a.subscribe(TOPIC).unwrap();

    let (topic, data, sender) = publish_until_received(&mut a, &mut b, b"hello").await;
    assert_eq!(topic, TOPIC);
    assert_eq!(data, b"hello");
    assert_eq!(sender, *a.local_zode_id());
    assert!(next_gossip(&mut a, Duration::from_millis(500))
        .await
        .is_none());

    b.unsubscribe(TOPIC).unwrap();
    assert!(b.unsubscribe(TOPIC).is_err());
}

#[tokio::test]
async fn gossip_policy_vetoes_a_message() {
    let seen: Arc<Mutex<Vec<(String, ZodeId)>>> = Arc::default();
    let log = Arc::clone(&seen);
    let policy: GossipPolicy = Arc::new(move |topic, sender, data| {
        log.lock().unwrap().push((topic.to_owned(), *sender));
        !data.starts_with(b"bad")
    });
    let mut a = service(22).await;
    let mut b = NetworkService::new(config(23).with_gossip_policy(policy))
        .await
        .unwrap();
    connect(&mut a, &mut b).await;
    a.subscribe(TOPIC).unwrap();
    b.subscribe(TOPIC).unwrap();

    let (_, first, _) = publish_until_received(&mut a, &mut b, b"good-0").await;
    assert_eq!(first, b"good-0");
    // Drain duplicates of the warm-up message.
    while next_gossip(&mut b, Duration::from_millis(300))
        .await
        .is_some()
    {}

    a.publish(TOPIC, b"bad-1".to_vec()).unwrap();
    a.publish(TOPIC, b"good-2".to_vec()).unwrap();
    let (_, data, sender) = next_gossip(&mut b, Duration::from_secs(10))
        .await
        .expect("good message");
    assert_eq!(data, b"good-2");
    assert_eq!(sender, *a.local_zode_id());
    assert!(next_gossip(&mut b, Duration::from_millis(300))
        .await
        .is_none());

    let seen = seen.lock().unwrap();
    assert!(seen.len() >= 3);
    assert!(seen
        .iter()
        .all(|(t, s)| t == TOPIC && s == a.local_zode_id()));
}
