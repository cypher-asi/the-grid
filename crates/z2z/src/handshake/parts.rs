//! Handshake building blocks: message framing, the transcript, ML-KEM and
//! the sealed authentication messages.

use ml_kem::{Decapsulate, KeyExport, MlKem1024};
use sha3::{Digest, Sha3_256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{hkdf, open, seal, Secret, TAG_LEN};
use crate::error::Error;
use crate::identity::{verify, NodeId, Signer, SIGNATURE_LEN, VERIFYING_KEY_LEN};
use crate::{MAX_HANDSHAKE_MESSAGE, SUITE_V1};

pub(crate) type DecapKey = ml_kem::DecapsulationKey<MlKem1024>;
type EncapKey = ml_kem::EncapsulationKey<MlKem1024>;

/// ML-KEM-1024 encapsulation key and ciphertext length.
pub(crate) const KEM_LEN: usize = 1_568;
/// Handshake nonce length.
pub(crate) const NONCE_LEN: usize = 32;
/// `suite || nonce_i || ek_i`.
pub(crate) const HELLO_LEN: usize = 1 + NONCE_LEN + KEM_LEN;
/// `ct || nonce_r`.
pub(crate) const ACCEPT_LEN: usize = KEM_LEN + NONCE_LEN;
/// Sealed `vk || sig`.
pub(crate) const AUTH_LEN: usize = VERIFYING_KEY_LEN + SIGNATURE_LEN + TAG_LEN;

pub(crate) const HS_I2R: &[u8] = b"z2z:v1:hs:i2r";
pub(crate) const HS_R2I: &[u8] = b"z2z:v1:hs:r2i";
pub(crate) const DATA_I2R: &[u8] = b"z2z:v1:data:i2r";
pub(crate) const DATA_R2I: &[u8] = b"z2z:v1:data:r2i";
pub(crate) const AUTH_R: &[u8] = b"z2z:v1:auth:r";
pub(crate) const AUTH_I: &[u8] = b"z2z:v1:auth:i";

/// Write `len (u32 BE) || msg` and flush.
pub(crate) async fn write_msg<S: AsyncWrite + Unpin>(
    s: &mut S,
    msg: &[u8],
    what: &'static str,
) -> Result<(), Error> {
    let mut out = Vec::with_capacity(4 + msg.len());
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    s.write_all(&out).await.map_err(Error::io(what))?;
    s.flush().await.map_err(Error::io(what))
}

/// Read one length-prefixed message of at most [`MAX_HANDSHAKE_MESSAGE`].
pub(crate) async fn read_msg<S: AsyncRead + Unpin>(
    s: &mut S,
    what: &'static str,
) -> Result<Vec<u8>, Error> {
    let len = s.read_u32().await.map_err(Error::io(what))? as usize;
    if len > MAX_HANDSHAKE_MESSAGE {
        return Err(Error::TooLong {
            what,
            max: MAX_HANDSHAKE_MESSAGE,
            got: len,
        });
    }
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).await.map_err(Error::io(what))?;
    Ok(buf)
}

/// Read one message that must be exactly `expected` bytes.
pub(crate) async fn read_exact_msg<S: AsyncRead + Unpin>(
    s: &mut S,
    expected: usize,
    what: &'static str,
) -> Result<Vec<u8>, Error> {
    let msg = read_msg(s, what).await?;
    check_len(&msg, expected, what)?;
    Ok(msg)
}

fn check_len(msg: &[u8], expected: usize, what: &'static str) -> Result<(), Error> {
    if msg.len() != expected {
        return Err(Error::BadLength {
            what,
            expected,
            got: msg.len(),
        });
    }
    Ok(())
}

/// SHA3-256 over the handshake messages so far (without length prefixes).
#[derive(Clone, Default)]
pub(crate) struct Transcript(Sha3_256);

impl Transcript {
    pub(crate) fn add(&mut self, msg: &[u8]) {
        self.0.update(msg);
    }

    pub(crate) fn hash(&self) -> [u8; 32] {
        self.0.clone().finalize().into()
    }
}

/// A pair of directional keys.
pub(crate) struct KeyPair {
    pub(crate) i2r: Secret,
    pub(crate) r2i: Secret,
}

impl KeyPair {
    pub(crate) fn derive(
        salt: &[u8; 32],
        ss: &[u8; 32],
        labels: (&[u8], &[u8]),
    ) -> Result<Self, Error> {
        Ok(Self {
            i2r: hkdf(Some(salt), ss, labels.0)?,
            r2i: hkdf(Some(salt), ss, labels.1)?,
        })
    }
}

/// Build `suite || nonce_i || ek_i`.
pub(crate) fn build_hello(dk: &DecapKey, nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut hello = Vec::with_capacity(HELLO_LEN);
    hello.push(SUITE_V1);
    hello.extend_from_slice(nonce);
    hello.extend_from_slice(&dk.encapsulation_key().to_bytes());
    hello
}

/// Check the suite and length of a Hello and decode `ek_i` strictly.
pub(crate) fn parse_hello(hello: &[u8]) -> Result<EncapKey, Error> {
    let suite = *hello.first().ok_or(Error::BadLength {
        what: "hello",
        expected: HELLO_LEN,
        got: 0,
    })?;
    if suite != SUITE_V1 {
        return Err(Error::UnknownSuite(suite));
    }
    check_len(hello, HELLO_LEN, "hello")?;
    let bytes = &hello[1 + NONCE_LEN..];
    let arr = ml_kem::Key::<EncapKey>::try_from(bytes).map_err(|_| Error::BadLength {
        what: "ML-KEM-1024 encapsulation key",
        expected: KEM_LEN,
        got: bytes.len(),
    })?;
    let ek = EncapKey::new(&arr).map_err(|_| Error::InvalidKey("ML-KEM-1024 encapsulation key"))?;
    if ek.to_bytes().as_slice() != bytes {
        return Err(Error::InvalidKey("non-canonical ML-KEM-1024 key"));
    }
    Ok(ek)
}

/// Encapsulate to `ek` with the 32-byte randomness `m`: `(ct, ss)`.
pub(crate) fn encapsulate(ek: &EncapKey, m: &[u8; 32]) -> (Vec<u8>, Secret) {
    let mut m = ml_kem::B32::from(*m);
    let (ct, mut key) = ek.encapsulate_deterministic(&m);
    m.zeroize();
    (ct.to_vec(), take_secret(&mut key))
}

/// Decapsulate the ciphertext at the start of an Accept.
pub(crate) fn decapsulate(dk: &DecapKey, ct: &[u8]) -> Result<Secret, Error> {
    let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(ct).map_err(|_| Error::BadLength {
        what: "ML-KEM-1024 ciphertext",
        expected: KEM_LEN,
        got: ct.len(),
    })?;
    let mut key = dk.decapsulate(&ct);
    Ok(take_secret(&mut key))
}

fn take_secret(key: &mut ml_kem::SharedKey) -> Secret {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(key.as_slice());
    key.zeroize();
    out
}

/// Build the sealed `vk || sig` where `sig` covers `label || hash`.
pub(crate) fn seal_auth(
    signer: &dyn Signer,
    key: &[u8; 32],
    label: &[u8],
    hash: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let mut plaintext = signer.verifying_key();
    if plaintext.len() != VERIFYING_KEY_LEN {
        return Err(Error::InvalidKey(
            "signer returned a wrong-length verifying key",
        ));
    }
    let sig = signer.sign(&[label, hash].concat())?;
    if sig.len() != SIGNATURE_LEN {
        return Err(Error::Signing(
            "signer returned a wrong-length signature".into(),
        ));
    }
    plaintext.extend_from_slice(&sig);
    seal(key, 0, &plaintext)
}

/// Open a sealed auth message, check the fingerprint against `expected`
/// (if any) and verify the signature. Returns `(vk, node id)`.
pub(crate) fn open_auth(
    key: &[u8; 32],
    msg: &[u8],
    label: &[u8],
    hash: &[u8; 32],
    expected: Option<NodeId>,
) -> Result<(Vec<u8>, NodeId), Error> {
    let plaintext = open(key, 0, msg, "handshake auth")?;
    let (vk, sig) = plaintext
        .split_at_checked(VERIFYING_KEY_LEN)
        .ok_or(Error::Protocol("short auth message"))?;
    if let Some(expected) = expected {
        let got = NodeId::from_verifying_key(vk);
        if got != expected {
            return Err(Error::WrongPeer { expected, got });
        }
    }
    let node = verify(vk, &[label, hash].concat(), sig)?;
    Ok((vk.to_vec(), node))
}
