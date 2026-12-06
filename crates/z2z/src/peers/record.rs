//! Signed peer records.
//!
//! Encoding (all integers big-endian):
//!
//! ```text
//! version   u8 = 1
//! node_id   [32]      fingerprint of `key`
//! key       [2592]    ML-DSA-87 verifying key
//! seq       u64
//! n_addrs   u8        0..=MAX_RECORD_ADDRS
//! n_addrs × { len u16 (1..=MAX_ADDR_STR), canonical z2z:// address (UTF-8) }
//! signature [4627]    ML-DSA-87 over RECORD_DOMAIN || every byte above
//! ```
//!
//! Every address must lead to `node_id` (a direct address's node or a
//! relayed address's target) and appear in its canonical string form;
//! duplicates and trailing bytes are rejected.

use std::str::FromStr;

use crate::addr::Addr;
use crate::error::Error;
use crate::identity::{verify, NodeId, Signer, SIGNATURE_LEN, VERIFYING_KEY_LEN};

/// Record format version.
pub const RECORD_VERSION: u8 = 1;
/// Addresses per record.
pub const MAX_RECORD_ADDRS: usize = 8;
/// Longest address string in a record.
pub const MAX_ADDR_STR: usize = 512;
/// Signature domain separator.
pub const RECORD_DOMAIN: &[u8] = b"z2z/v1/peer-record";
/// Longest encoded record.
pub const MAX_RECORD_LEN: usize =
    1 + 32 + VERIFYING_KEY_LEN + 8 + 1 + MAX_RECORD_ADDRS * (2 + MAX_ADDR_STR) + SIGNATURE_LEN;

/// A verified, signed peer record.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerRecord {
    node_id: NodeId,
    key: Vec<u8>,
    addrs: Vec<Addr>,
    seq: u64,
    signature: Vec<u8>,
}

impl PeerRecord {
    /// Build and sign a record for the signer's node. Addresses that do
    /// not lead to the node, duplicates and those beyond
    /// [`MAX_RECORD_ADDRS`] are rejected.
    pub fn sign(signer: &dyn Signer, addrs: Vec<Addr>, seq: u64) -> Result<Self, Error> {
        let key = signer.verifying_key();
        let node_id = NodeId::from_verifying_key(&key);
        check_addrs(node_id, &addrs)?;
        let unsigned = encode_unsigned(node_id, &key, &addrs, seq);
        let mut msg = RECORD_DOMAIN.to_vec();
        msg.extend_from_slice(&unsigned);
        let signature = signer.sign(&msg)?;
        if signature.len() != SIGNATURE_LEN {
            return Err(Error::Signing(
                "signer returned a bad signature length".into(),
            ));
        }
        Ok(Self {
            node_id,
            key,
            addrs,
            seq,
            signature,
        })
    }

    /// The node the record describes.
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The node's ML-DSA-87 verifying key.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// The advertised addresses (unfiltered).
    pub fn addrs(&self) -> &[Addr] {
        &self.addrs
    }

    /// Sequence number; the highest wins.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The fixed binary encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_unsigned(self.node_id, &self.key, &self.addrs, self.seq);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parse strictly and verify the signature and the node id.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD_LEN {
            return Err(Error::TooLong {
                what: "peer record",
                max: MAX_RECORD_LEN,
                got: bytes.len(),
            });
        }
        let mut r = Reader(bytes);
        if r.take(1)? != [RECORD_VERSION] {
            return Err(Error::Protocol("unknown peer record version"));
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(r.take(32)?);
        let node_id = NodeId::from_bytes(id);
        let key = r.take(VERIFYING_KEY_LEN)?.to_vec();
        let mut seq = [0u8; 8];
        seq.copy_from_slice(r.take(8)?);
        let seq = u64::from_be_bytes(seq);
        let n = usize::from(r.take(1)?[0]);
        if n > MAX_RECORD_ADDRS {
            return Err(Error::Protocol("too many addresses in peer record"));
        }
        let mut addrs = Vec::with_capacity(n);
        for _ in 0..n {
            let len = r.take(2)?;
            let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
            if len == 0 || len > MAX_ADDR_STR {
                return Err(Error::Protocol("bad address length in peer record"));
            }
            let s = std::str::from_utf8(r.take(len)?)
                .map_err(|_| Error::Protocol("address in peer record is not UTF-8"))?;
            let addr = Addr::from_str(s)?;
            if addr.to_string() != s {
                return Err(Error::Protocol("non-canonical address in peer record"));
            }
            addrs.push(addr);
        }
        check_addrs(node_id, &addrs)?;
        let signed_len = bytes.len() - r.0.len();
        let signature = r.take(SIGNATURE_LEN)?.to_vec();
        if !r.0.is_empty() {
            return Err(Error::Protocol("trailing bytes after peer record"));
        }
        if NodeId::from_verifying_key(&key) != node_id {
            return Err(Error::Protocol(
                "peer record node id does not match its key",
            ));
        }
        let mut msg = RECORD_DOMAIN.to_vec();
        msg.extend_from_slice(&bytes[..signed_len]);
        verify(&key, &msg, &signature)?;
        Ok(Self {
            node_id,
            key,
            addrs,
            seq,
            signature,
        })
    }
}

impl std::fmt::Debug for PeerRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRecord")
            .field("node_id", &self.node_id)
            .field("addrs", &self.addrs)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

fn check_addrs(node: NodeId, addrs: &[Addr]) -> Result<(), Error> {
    if addrs.len() > MAX_RECORD_ADDRS {
        return Err(Error::Protocol("too many addresses in peer record"));
    }
    for (i, a) in addrs.iter().enumerate() {
        if a.node() != node {
            return Err(Error::Protocol("peer record address leads to another node"));
        }
        if a.to_string().len() > MAX_ADDR_STR {
            return Err(Error::Protocol("address in peer record too long"));
        }
        if addrs[..i].contains(a) {
            return Err(Error::Protocol("duplicate address in peer record"));
        }
    }
    Ok(())
}

fn encode_unsigned(node: NodeId, key: &[u8], addrs: &[Addr], seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAX_RECORD_LEN);
    out.push(RECORD_VERSION);
    out.extend_from_slice(node.as_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(&seq.to_be_bytes());
    // `check_addrs` bounds the count and lengths.
    out.push(u8::try_from(addrs.len()).unwrap_or(u8::MAX));
    for a in addrs {
        let s = a.to_string();
        out.extend_from_slice(&u16::try_from(s.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    out
}

/// A strict cursor.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Protocol("truncated message"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(b))
    }

    pub(crate) fn node(&mut self) -> Result<NodeId, Error> {
        let mut b = [0u8; 32];
        b.copy_from_slice(self.take(32)?);
        Ok(NodeId::from_bytes(b))
    }
}
