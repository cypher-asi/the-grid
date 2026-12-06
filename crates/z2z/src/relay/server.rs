//! Relay server (cargo feature `relay-server`).
//!
//! Accepts reservations from connected peers (bounded count, TTL) and, on
//! `connect`, opens a circuit to a reserved, connected target. Circuits
//! forward opaque bytes under a byte cap (both directions summed) and a
//! time cap; reaching either closes the circuit on both legs.

use std::collections::HashMap;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::time::Instant;

use super::{send, Msg, CODE_BAD_REQUEST, CODE_LIMIT, CODE_NO_RESERVATION, RELAY_ID_BIT};
use crate::conn::{ConnHandle, Outbound};
use crate::error::Error;
use crate::identity::NodeId;
use crate::limits::lock;
use crate::node::Shared;
use crate::PROTO_RELAY;

/// Relay server limits. [`Default`] gives the spec values.
#[derive(Clone, Debug)]
pub struct RelayServerConfig {
    /// Live reservations.
    pub max_reservations: usize,
    /// How long a reservation lasts (the client reserves again to renew).
    pub reservation_ttl: Duration,
    /// Open circuits.
    pub max_circuits: usize,
    /// Open circuits per connection (either leg).
    pub max_circuits_per_peer: usize,
    /// Bytes forwarded per circuit, both directions summed (spec: 1 GiB).
    pub circuit_max_bytes: u64,
    /// Lifetime of a circuit (spec: 1 h).
    pub circuit_max_duration: Duration,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            max_reservations: 128,
            reservation_ttl: Duration::from_secs(3600),
            max_circuits: 256,
            max_circuits_per_peer: 16,
            circuit_max_bytes: 1 << 30,
            circuit_max_duration: Duration::from_secs(3600),
        }
    }
}

impl RelayServerConfig {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        let week = Duration::from_secs(7 * 24 * 3600);
        if self.max_reservations == 0
            || self.max_circuits == 0
            || self.max_circuits_per_peer == 0
            || self.circuit_max_bytes == 0
            || self.reservation_ttl.is_zero()
            || self.circuit_max_duration.is_zero()
            || self.reservation_ttl > week
            || self.circuit_max_duration > week
        {
            return Err(Error::Config("relay server limits"));
        }
        Ok(())
    }
}

struct Circuit {
    bytes: AtomicU64,
    deadline: Instant,
}

/// One leg: messages arriving on `(conn id, circuit id)` go to `other` as
/// `other_circuit`.
#[derive(Clone)]
struct Leg {
    conn: ConnHandle,
    other: ConnHandle,
    other_circuit: u64,
    circuit: Arc<Circuit>,
}

type Key = (u64, u64);

/// Server state.
pub(crate) struct ServerState {
    cfg: RelayServerConfig,
    reservations: Mutex<HashMap<NodeId, (u64, Instant)>>,
    legs: Mutex<HashMap<Key, Leg>>,
    next_id: AtomicU64,
    /// Test hook: corrupt forwarded data.
    #[cfg(test)]
    pub(crate) tamper: AtomicBool,
}

impl ServerState {
    pub(crate) fn new(cfg: RelayServerConfig) -> Self {
        Self {
            cfg,
            reservations: Mutex::new(HashMap::new()),
            legs: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0),
            #[cfg(test)]
            tamper: AtomicBool::new(false),
        }
    }

    pub(crate) async fn handle(
        self: &Arc<Self>,
        shared: &Shared,
        conn: &ConnHandle,
        msg: Msg<'_>,
    ) -> Result<(), Error> {
        match msg {
            Msg::Reserve => {
                let reply = match self.reserve(conn) {
                    true => Msg::ReserveOk {
                        ttl_secs: u32::try_from(self.cfg.reservation_ttl.as_secs())
                            .unwrap_or(u32::MAX),
                    },
                    false => Msg::ReserveErr { code: CODE_LIMIT },
                };
                send(conn, reply).await
            }
            Msg::Connect { circuit, target } => self.connect(shared, conn, circuit, target).await,
            Msg::DataToRelay { circuit, bytes } => self.forward(conn, circuit, bytes).await,
            Msg::CloseToRelay { circuit } => {
                self.close((conn.id, circuit));
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn reserve(&self, conn: &ConnHandle) -> bool {
        // A relayed connection cannot hold a reservation.
        if conn.relay.is_some() {
            return false;
        }
        let now = Instant::now();
        let mut r = lock(&self.reservations);
        r.retain(|_, (_, until)| *until > now);
        if !r.contains_key(&conn.peer) && r.len() >= self.cfg.max_reservations {
            return false;
        }
        r.insert(conn.peer, (conn.id, now + self.cfg.reservation_ttl));
        true
    }

    /// Number of live reservations.
    #[cfg(test)]
    pub(crate) fn reservation_count(&self) -> usize {
        let now = Instant::now();
        lock(&self.reservations)
            .values()
            .filter(|(_, u)| *u > now)
            .count()
    }

    async fn connect(
        self: &Arc<Self>,
        shared: &Shared,
        conn: &ConnHandle,
        circuit: u64,
        target: NodeId,
    ) -> Result<(), Error> {
        let code = match self.open(shared, conn, circuit, target) {
            Ok((other, other_circuit)) => {
                send(
                    &other,
                    Msg::Incoming {
                        circuit: other_circuit,
                        source: conn.peer,
                    },
                )
                .await
                .ok();
                return send(conn, Msg::ConnectOk { circuit }).await;
            }
            Err(code) => code,
        };
        send(conn, Msg::ConnectErr { circuit, code }).await
    }

    fn open(
        self: &Arc<Self>,
        shared: &Shared,
        conn: &ConnHandle,
        circuit: u64,
        target: NodeId,
    ) -> Result<(ConnHandle, u64), u8> {
        if circuit & RELAY_ID_BIT != 0 || target == conn.peer || conn.relay.is_some() {
            return Err(CODE_BAD_REQUEST);
        }
        let other = {
            let now = Instant::now();
            let r = lock(&self.reservations);
            match r.get(&target) {
                Some((id, until)) if *until > now => *id,
                _ => return Err(CODE_NO_RESERVATION),
            }
        };
        // The reservation must belong to the target's current connection.
        let other = shared
            .conn(&target)
            .filter(|c| c.id == other)
            .ok_or(CODE_NO_RESERVATION)?;
        let mut legs = lock(&self.legs);
        let per = |id: u64| legs.keys().filter(|k| k.0 == id).count();
        if legs.len() + 2 > self.cfg.max_circuits * 2
            || per(conn.id) >= self.cfg.max_circuits_per_peer
            || per(other.id) >= self.cfg.max_circuits_per_peer
        {
            return Err(CODE_LIMIT);
        }
        if legs.contains_key(&(conn.id, circuit)) {
            return Err(CODE_BAD_REQUEST);
        }
        let other_circuit = self.next_id.fetch_add(1, Ordering::Relaxed) | RELAY_ID_BIT;
        let c = Arc::new(Circuit {
            bytes: AtomicU64::new(0),
            deadline: Instant::now() + self.cfg.circuit_max_duration,
        });
        legs.insert(
            (conn.id, circuit),
            Leg {
                conn: Arc::clone(conn),
                other: Arc::clone(&other),
                other_circuit,
                circuit: Arc::clone(&c),
            },
        );
        legs.insert(
            (other.id, other_circuit),
            Leg {
                conn: Arc::clone(&other),
                other: Arc::clone(conn),
                other_circuit: circuit,
                circuit: c,
            },
        );
        drop(legs);
        let weak: Weak<Self> = Arc::downgrade(self);
        let key = (conn.id, circuit);
        let ttl = self.cfg.circuit_max_duration;
        tokio::spawn(async move {
            tokio::time::sleep(ttl).await;
            if let Some(s) = weak.upgrade() {
                s.close(key);
            }
        });
        Ok((other, other_circuit))
    }

    async fn forward(&self, conn: &ConnHandle, circuit: u64, bytes: &[u8]) -> Result<(), Error> {
        let key = (conn.id, circuit);
        let Some(leg) = lock(&self.legs).get(&key).cloned() else {
            return Ok(());
        };
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let total = leg
            .circuit
            .bytes
            .fetch_add(len, Ordering::SeqCst)
            .saturating_add(len);
        if total > self.cfg.circuit_max_bytes || Instant::now() >= leg.circuit.deadline {
            self.close(key);
            return Ok(());
        }
        #[allow(unused_mut)]
        let mut data = bytes.to_vec();
        #[cfg(test)]
        if self.tamper.load(Ordering::SeqCst) {
            if let Some(b) = data.last_mut() {
                *b ^= 0x01;
            }
        }
        let msg = Msg::DataFromRelay {
            circuit: leg.other_circuit,
            bytes: &data,
        };
        if send(&leg.other, msg).await.is_err() {
            self.close(key);
        }
        Ok(())
    }

    /// Close the circuit with leg `key` on both legs.
    fn close(&self, key: Key) {
        let mut legs = lock(&self.legs);
        let Some(leg) = legs.remove(&key) else {
            return;
        };
        let other_key = (leg.other.id, leg.other_circuit);
        legs.remove(&other_key);
        drop(legs);
        notify_close(&leg.conn, key.1);
        notify_close(&leg.other, leg.other_circuit);
    }

    /// Drop the reservation and circuits of a closed connection.
    pub(crate) fn conn_closed(&self, conn: &ConnHandle) {
        lock(&self.reservations).retain(|_, (id, _)| *id != conn.id);
        let keys: Vec<Key> = lock(&self.legs)
            .keys()
            .filter(|k| k.0 == conn.id)
            .copied()
            .collect();
        for k in keys {
            self.close(k);
        }
    }
}

fn notify_close(conn: &ConnHandle, circuit: u64) {
    let item = Outbound::Message {
        protocol: PROTO_RELAY,
        body: Msg::CloseFromRelay { circuit }.encode(),
    };
    if let Err(tokio::sync::mpsc::error::TrySendError::Full(item)) = conn.tx.try_send(item) {
        let tx = conn.tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(item).await;
        });
    }
}
