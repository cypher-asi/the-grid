//! The four-message z2z handshake (spec: `docs/spec/v0.3.0/z2z.md`).
//!
//! 1. I to R, Hello: `suite || nonce_i || ek_i`
//! 2. R to I, Accept: `ct || nonce_r`
//! 3. R to I, Auth_R: `seal(hs:r2i, vk_r || sig_r)`
//! 4. I to R, Auth_I: `seal(hs:i2r, vk_i || sig_i)`
//!
//! Any failure closes without a reply. Ephemeral keys, the shared secret and
//! the handshake keys are zeroized when they go out of scope.

mod parts;

use std::fmt;
use std::future::Future;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

use crate::crypto::Secret;
use crate::error::Error;
use crate::identity::{NodeId, Signer};
use crate::record::{RecordReader, RecordWriter, RekeyLimits};
use crate::HANDSHAKE_TIMEOUT;
use parts::*;

/// The result of a handshake: directional session keys, the transcript hash
/// and the authenticated peer. Keys are zeroized on drop.
pub struct Session {
    initiator: bool,
    keys: KeyPair,
    transcript: [u8; 32],
    peer: NodeId,
    peer_key: Vec<u8>,
}

impl Session {
    fn derive(
        initiator: bool,
        transcript: [u8; 32],
        ss: &Secret,
        peer: NodeId,
        peer_key: Vec<u8>,
    ) -> Result<Self, Error> {
        Ok(Self {
            initiator,
            keys: KeyPair::derive(&transcript, ss, (DATA_I2R, DATA_R2I))?,
            transcript,
            peer,
            peer_key,
        })
    }

    /// The peer's node id (fingerprint of its verified key).
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    /// The peer's encoded ML-DSA-87 verifying key.
    pub fn peer_key(&self) -> &[u8] {
        &self.peer_key
    }

    /// SHA3-256 over all four handshake messages.
    pub fn transcript_hash(&self) -> &[u8; 32] {
        &self.transcript
    }

    /// Whether this side dialed.
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    pub(crate) fn send_key(&self) -> &Secret {
        if self.initiator {
            &self.keys.i2r
        } else {
            &self.keys.r2i
        }
    }

    pub(crate) fn recv_key(&self) -> &Secret {
        if self.initiator {
            &self.keys.r2i
        } else {
            &self.keys.i2r
        }
    }

    /// Turn the session into a record reader and writer over the two halves
    /// of the stream the handshake ran on.
    pub fn into_records<R, W>(
        self,
        reader: R,
        writer: W,
        limits: RekeyLimits,
    ) -> (RecordReader<R>, RecordWriter<W>)
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let recv = self.recv_key().clone();
        let send = self.send_key().clone();
        (
            RecordReader::new(reader, recv, limits),
            RecordWriter::new(writer, send, limits),
        )
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("initiator", &self.initiator)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// Ephemeral inputs of the initiator, injectable for known-answer tests.
pub(crate) struct InitiatorRandom {
    pub(crate) kem_seed: Zeroizing<[u8; 64]>,
    pub(crate) nonce: [u8; NONCE_LEN],
}

impl InitiatorRandom {
    fn generate() -> Result<Self, Error> {
        let mut r = Self {
            kem_seed: Zeroizing::new([0u8; 64]),
            nonce: [0u8; NONCE_LEN],
        };
        fill(r.kem_seed.as_mut())?;
        fill(&mut r.nonce)?;
        Ok(r)
    }
}

/// Ephemeral inputs of the responder, injectable for known-answer tests.
pub(crate) struct ResponderRandom {
    pub(crate) encap: Secret,
    pub(crate) nonce: [u8; NONCE_LEN],
}

impl ResponderRandom {
    fn generate() -> Result<Self, Error> {
        let mut r = Self {
            encap: Zeroizing::new([0u8; 32]),
            nonce: [0u8; NONCE_LEN],
        };
        fill(r.encap.as_mut())?;
        fill(&mut r.nonce)?;
        Ok(r)
    }
}

fn fill(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|e| Error::Randomness(e.to_string()))
}

pub(crate) async fn with_deadline<T>(
    deadline: Duration,
    fut: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    tokio::time::timeout(deadline, fut)
        .await
        .map_err(|_| Error::Timeout("handshake"))?
}

/// Run the initiator side under [`HANDSHAKE_TIMEOUT`]. Fails with
/// [`Error::WrongPeer`] if the responder's key is not `expected`.
pub async fn initiate<S>(
    stream: &mut S,
    signer: &dyn Signer,
    expected: NodeId,
) -> Result<Session, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    with_deadline(
        HANDSHAKE_TIMEOUT,
        initiate_untimed(stream, signer, expected),
    )
    .await
}

/// Run the responder side under [`HANDSHAKE_TIMEOUT`]. Returns the session,
/// the initiator's node id and its verifying key.
pub async fn respond<S>(
    stream: &mut S,
    signer: &dyn Signer,
) -> Result<(Session, NodeId, Vec<u8>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let session = with_deadline(HANDSHAKE_TIMEOUT, respond_untimed(stream, signer)).await?;
    let (peer, key) = (session.peer(), session.peer_key().to_vec());
    Ok((session, peer, key))
}

pub(crate) async fn initiate_untimed<S>(
    stream: &mut S,
    signer: &dyn Signer,
    expected: NodeId,
) -> Result<Session, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let rnd = InitiatorRandom::generate()?;
    initiate_with(stream, signer, expected, rnd).await
}

pub(crate) async fn respond_untimed<S>(
    stream: &mut S,
    signer: &dyn Signer,
) -> Result<Session, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let rnd = ResponderRandom::generate()?;
    respond_with(stream, signer, rnd).await
}

pub(crate) async fn initiate_with<S>(
    stream: &mut S,
    signer: &dyn Signer,
    expected: NodeId,
    rnd: InitiatorRandom,
) -> Result<Session, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut th = Transcript::default();
    let ss = {
        let mut seed = ml_kem::Seed::from(*rnd.kem_seed);
        let dk = DecapKey::from_seed(seed);
        zeroize::Zeroize::zeroize(&mut seed);
        let hello = build_hello(&dk, &rnd.nonce);
        write_msg(stream, &hello, "sending hello").await?;
        let accept = read_exact_msg(stream, ACCEPT_LEN, "accept").await?;
        th.add(&hello);
        th.add(&accept);
        decapsulate(&dk, &accept[..KEM_LEN])?
    };
    let hs = KeyPair::derive(&th.hash(), &ss, (HS_I2R, HS_R2I))?;
    let auth_r = read_exact_msg(stream, AUTH_LEN, "auth_r").await?;
    let (vk_r, peer) = open_auth(&hs.r2i, &auth_r, AUTH_R, &th.hash(), Some(expected))?;
    th.add(&auth_r);
    let auth_i = seal_auth(signer, &hs.i2r, AUTH_I, &th.hash())?;
    write_msg(stream, &auth_i, "sending auth_i").await?;
    th.add(&auth_i);
    Session::derive(true, th.hash(), &ss, peer, vk_r)
}

pub(crate) async fn respond_with<S>(
    stream: &mut S,
    signer: &dyn Signer,
    rnd: ResponderRandom,
) -> Result<Session, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut th = Transcript::default();
    let hello = read_msg(stream, "hello").await?;
    let ek = parse_hello(&hello)?;
    let (ct, ss) = encapsulate(&ek, &rnd.encap);
    let accept = [ct.as_slice(), &rnd.nonce].concat();
    write_msg(stream, &accept, "sending accept").await?;
    th.add(&hello);
    th.add(&accept);
    let hs = KeyPair::derive(&th.hash(), &ss, (HS_I2R, HS_R2I))?;
    let auth_r = seal_auth(signer, &hs.r2i, AUTH_R, &th.hash())?;
    write_msg(stream, &auth_r, "sending auth_r").await?;
    th.add(&auth_r);
    let auth_i = read_exact_msg(stream, AUTH_LEN, "auth_i").await?;
    let (vk_i, peer) = open_auth(&hs.i2r, &auth_i, AUTH_I, &th.hash(), None)?;
    th.add(&auth_i);
    Session::derive(false, th.hash(), &ss, peer, vk_i)
}

#[cfg(test)]
mod kat;
#[cfg(test)]
mod tests;
