//! Connected-peer bookkeeping, keyed by [`ZodeId`].

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use grid_net::{format_zode_id, ZodeId};

/// What the Zode tracks per connected peer.
#[derive(Debug, Clone, Default)]
pub(crate) struct PeerInfo {
    /// The remote IP (for a relayed connection, the relay's).
    pub ip: Option<String>,
    /// Milliseconds since the last traffic with the peer.
    pub last_activity_ms: Option<u64>,
}

/// Connected peers, shared between the event loop and status readers.
#[derive(Clone, Default)]
pub(crate) struct Peers(Arc<RwLock<BTreeMap<ZodeId, PeerInfo>>>);

/// Display views of [`Peers`] for [`crate::ZodeStatus`].
pub(crate) struct PeerViews {
    pub connected: Vec<String>,
    pub ips: HashMap<String, String>,
    pub last_activity: HashMap<String, u64>,
}

impl Peers {
    /// Record a connection; returns the connected count.
    pub(crate) fn connected(&self, peer: ZodeId, addr: SocketAddr) -> usize {
        let Ok(mut map) = self.0.write() else {
            return 0;
        };
        map.insert(
            peer,
            PeerInfo {
                ip: Some(addr.ip().to_string()),
                last_activity_ms: Some(0),
            },
        );
        map.len()
    }

    /// Forget a peer; returns the connected count.
    pub(crate) fn disconnected(&self, peer: &ZodeId) -> usize {
        let Ok(mut map) = self.0.write() else {
            return 0;
        };
        map.remove(peer);
        map.len()
    }

    /// Refresh addresses and activity of connected peers.
    pub(crate) fn refresh(&self, update: impl Fn(&ZodeId, &mut PeerInfo)) {
        if let Ok(mut map) = self.0.write() {
            for (peer, info) in map.iter_mut() {
                update(peer, info);
            }
        }
    }

    /// The display views.
    pub(crate) fn views(&self) -> PeerViews {
        let mut views = PeerViews {
            connected: Vec::new(),
            ips: HashMap::new(),
            last_activity: HashMap::new(),
        };
        let Ok(map) = self.0.read() else {
            return views;
        };
        for (peer, info) in map.iter() {
            let id = format_zode_id(peer);
            if let Some(ip) = &info.ip {
                views.ips.insert(id.clone(), ip.clone());
            }
            if let Some(ms) = info.last_activity_ms {
                views.last_activity.insert(id.clone(), ms);
            }
            views.connected.push(id);
        }
        views
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_connections_by_zode_id() {
        let peers = Peers::default();
        let a = ZodeId::from_bytes([1; 32]);
        let addr: SocketAddr = "10.0.0.1:3690".parse().expect("addr");
        assert_eq!(peers.connected(a, addr), 1);
        assert_eq!(peers.connected(a, addr), 1);
        let views = peers.views();
        assert_eq!(views.connected, vec![format_zode_id(&a)]);
        assert_eq!(
            views.ips.get(&format_zode_id(&a)).map(String::as_str),
            Some("10.0.0.1")
        );
        assert_eq!(peers.disconnected(&a), 0);
        assert!(peers.views().connected.is_empty());
    }
}
