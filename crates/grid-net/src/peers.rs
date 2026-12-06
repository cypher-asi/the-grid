//! What the service remembers about peers: live connections with their
//! last activity, and addresses that dialed successfully.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

use z2z::PeerRecord;

use crate::{Addr, ZodeId};

/// Addresses remembered per peer; the oldest is evicted first.
const MAX_ADDRS_PER_PEER: usize = 8;
/// Peers whose dialed addresses are remembered.
const MAX_DIALED_PEERS: usize = 1024;
/// Dials in progress whose address is remembered on connection.
const MAX_PENDING_DIALS: usize = 256;

struct Connected {
    remote: SocketAddr,
    last_activity: Instant,
}

/// Bounded peer bookkeeping. The connection table is bounded by the z2z
/// connection limits; the dialed-address table by [`MAX_DIALED_PEERS`].
#[derive(Default)]
pub(crate) struct PeerBook {
    connected: HashMap<ZodeId, Connected>,
    dialed: HashMap<ZodeId, Vec<Addr>>,
    pending: HashMap<ZodeId, Addr>,
}

impl PeerBook {
    /// A dial to `addr` started; its address is remembered once the peer
    /// connects.
    pub(crate) fn on_dial_started(&mut self, addr: Addr) {
        if self.pending.len() < MAX_PENDING_DIALS || self.pending.contains_key(&addr.node()) {
            self.pending.insert(addr.node(), addr);
        }
    }

    /// The dial to `peer` finished (either way).
    pub(crate) fn on_dial_finished(&mut self, peer: &ZodeId) {
        self.pending.remove(peer);
    }

    pub(crate) fn on_connected(&mut self, peer: ZodeId, remote: SocketAddr) {
        if let Some(addr) = self.pending.remove(&peer) {
            self.on_dialed(addr);
        }
        let entry = Connected {
            remote,
            last_activity: Instant::now(),
        };
        self.connected.insert(peer, entry);
    }

    pub(crate) fn on_disconnected(&mut self, peer: &ZodeId) {
        self.connected.remove(peer);
    }

    /// Record traffic with a connected peer.
    pub(crate) fn touch(&mut self, peer: &ZodeId) {
        if let Some(c) = self.connected.get_mut(peer) {
            c.last_activity = Instant::now();
        }
    }

    /// Remember an address that led to a connection.
    pub(crate) fn on_dialed(&mut self, addr: Addr) {
        let peer = addr.node();
        if !self.dialed.contains_key(&peer) && self.dialed.len() >= MAX_DIALED_PEERS {
            let evict = self.dialed.keys().next().copied();
            if let Some(evict) = evict {
                self.dialed.remove(&evict);
            }
        }
        let addrs = self.dialed.entry(peer).or_default();
        addrs.retain(|a| *a != addr);
        addrs.push(addr);
        if addrs.len() > MAX_ADDRS_PER_PEER {
            addrs.remove(0);
        }
    }

    /// The remote socket address of a connected peer.
    pub(crate) fn remote(&self, peer: &ZodeId) -> Option<SocketAddr> {
        self.connected.get(peer).map(|c| c.remote)
    }

    /// Milliseconds since the last traffic with each connected peer.
    pub(crate) fn last_activity_millis(&self) -> HashMap<ZodeId, u64> {
        self.connected
            .iter()
            .map(|(peer, c)| {
                let ms = u64::try_from(c.last_activity.elapsed().as_millis()).unwrap_or(u64::MAX);
                (*peer, ms)
            })
            .collect()
    }

    /// Every known address per peer: the addresses from signed peer
    /// records first, then addresses this node dialed successfully.
    pub(crate) fn known_addrs(&self, records: &[PeerRecord]) -> HashMap<ZodeId, Vec<Addr>> {
        let mut out: HashMap<ZodeId, Vec<Addr>> = HashMap::new();
        for record in records {
            out.entry(record.node_id())
                .or_default()
                .extend(record.addrs().iter().cloned());
        }
        for (peer, addrs) in &self.dialed {
            let list = out.entry(*peer).or_default();
            for addr in addrs {
                if !list.contains(addr) {
                    list.push(addr.clone());
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(node: u8, port: u16) -> Addr {
        Addr::Direct {
            node: ZodeId::from_bytes([node; 32]),
            host: z2z::Host::Ip([127, 0, 0, 1].into()),
            port,
        }
    }

    #[test]
    fn dialed_addresses_are_bounded_and_deduplicated() {
        let mut book = PeerBook::default();
        for port in 1..=20 {
            book.on_dialed(addr(1, port));
        }
        book.on_dialed(addr(1, 20));
        let known = book.known_addrs(&[]);
        let list = &known[&ZodeId::from_bytes([1; 32])];
        assert_eq!(list.len(), MAX_ADDRS_PER_PEER);
        assert_eq!(list.last(), Some(&addr(1, 20)));
    }

    #[test]
    fn activity_is_tracked_only_while_connected() {
        let mut book = PeerBook::default();
        let peer = ZodeId::from_bytes([2; 32]);
        let remote: SocketAddr = "127.0.0.1:9".parse().unwrap();
        book.on_connected(peer, remote);
        book.touch(&peer);
        assert_eq!(book.remote(&peer), Some(remote));
        assert!(book.last_activity_millis().contains_key(&peer));
        book.on_disconnected(&peer);
        assert!(book.last_activity_millis().is_empty());
    }
}
