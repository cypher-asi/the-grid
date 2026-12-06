//! Encrypted records: `len (u32 BE) || ChaCha20-Poly1305(key, 0u32 || counter, plaintext)`.
//!
//! Plaintext is `protocol (u16 BE) || flags (u8) || body`, at most
//! [`MAX_FRAME`] bytes. Flag bit 0 means more fragments follow; flag bit 1
//! marks a rekey record (protocol 0, empty body), after which the direction
//! key becomes `HKDF-SHA-512(ikm = old key, info = "z2z:v1:rekey")` and the
//! counter restarts at 0.
//!
//! Any error closes the reader or writer for good: later calls return
//! [`Error::Closed`]. `send` and `recv` are not cancel-safe.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::{hkdf, open, seal, Secret, TAG_LEN};
use crate::error::Error;
use crate::{MAX_FRAME, MAX_MESSAGE, PROTO_CONTROL, REKEY_AFTER_BYTES, REKEY_AFTER_RECORDS};

/// Plaintext header: protocol (2) and flags (1).
pub(crate) const HEADER_LEN: usize = 3;
/// Largest body in one record.
pub(crate) const MAX_FRAGMENT: usize = MAX_FRAME - HEADER_LEN;
/// Flag bit 0: more fragments follow.
pub(crate) const FLAG_MORE: u8 = 0x01;
/// Flag bit 1: rekey record.
pub(crate) const FLAG_REKEY: u8 = 0x02;
const KNOWN_FLAGS: u8 = FLAG_MORE | FLAG_REKEY;
const REKEY_LABEL: &[u8] = b"z2z:v1:rekey";
const MIN_CIPHERTEXT: usize = HEADER_LEN + TAG_LEN;
const MAX_CIPHERTEXT: usize = MAX_FRAME + TAG_LEN;

/// When a direction key must be replaced (`REKEY_AFTER`).
///
/// A data record may be sent under a key only while fewer than
/// `records - 1` records and fewer than `bytes` ciphertext bytes have used
/// it; otherwise the sender rekeys first. A receiver closes the connection on
/// a data record that breaks this rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RekeyLimits {
    records: u64,
    bytes: u64,
}

impl RekeyLimits {
    /// Custom limits (tests). `records` must be at least 2 and `bytes` at
    /// least 1.
    pub fn new(records: u64, bytes: u64) -> Result<Self, Error> {
        if records < 2 || bytes == 0 {
            return Err(Error::Config("rekey limits too small"));
        }
        Ok(Self { records, bytes })
    }

    /// Records per key.
    pub fn records(&self) -> u64 {
        self.records
    }

    /// Ciphertext bytes per key.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Default for RekeyLimits {
    fn default() -> Self {
        Self {
            records: REKEY_AFTER_RECORDS,
            bytes: REKEY_AFTER_BYTES,
        }
    }
}

/// One direction's key state.
struct DirectionKey {
    key: Secret,
    counter: u64,
    bytes: u64,
}

impl DirectionKey {
    fn new(key: Secret) -> Self {
        Self {
            key,
            counter: 0,
            bytes: 0,
        }
    }

    fn data_allowed(&self, limits: &RekeyLimits) -> bool {
        self.counter.saturating_add(1) < limits.records && self.bytes < limits.bytes
    }

    fn advance(&mut self, ciphertext_len: usize) -> Result<(), Error> {
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(Error::Protocol("record counter exhausted"))?;
        self.bytes = self.bytes.saturating_add(ciphertext_len as u64);
        Ok(())
    }

    fn rekey(&mut self) -> Result<(), Error> {
        *self = Self::new(hkdf(None, self.key.as_ref(), REKEY_LABEL)?);
        Ok(())
    }
}

/// The sending half of a record stream.
pub struct RecordWriter<W> {
    io: W,
    key: DirectionKey,
    limits: RekeyLimits,
    closed: bool,
}

impl<W: AsyncWrite + Unpin> RecordWriter<W> {
    pub(crate) fn new(io: W, key: Secret, limits: RekeyLimits) -> Self {
        Self {
            io,
            key: DirectionKey::new(key),
            limits,
            closed: false,
        }
    }

    /// Send one message, split into records of at most [`MAX_FRAME`] bytes.
    ///
    /// A body over [`MAX_MESSAGE`] is rejected without writing anything.
    pub async fn send(&mut self, protocol: u16, body: &[u8]) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if body.len() > MAX_MESSAGE {
            return Err(Error::TooLong {
                what: "message",
                max: MAX_MESSAGE,
                got: body.len(),
            });
        }
        let res = self.send_fragments(protocol, body).await;
        self.closed |= res.is_err();
        res
    }

    /// Close the underlying stream for writing.
    pub async fn shutdown(&mut self) -> Result<(), Error> {
        self.closed = true;
        self.io.shutdown().await.map_err(Error::io("shutting down"))
    }

    async fn send_fragments(&mut self, protocol: u16, body: &[u8]) -> Result<(), Error> {
        let mut chunks = body.chunks(MAX_FRAGMENT).peekable();
        if chunks.peek().is_none() {
            self.write_data(protocol, 0, &[]).await?;
        }
        while let Some(chunk) = chunks.next() {
            let flags = if chunks.peek().is_some() {
                FLAG_MORE
            } else {
                0
            };
            self.write_data(protocol, flags, chunk).await?;
        }
        self.io.flush().await.map_err(Error::io("flushing records"))
    }

    /// Write one data record, rekeying first when the limits require it.
    pub(crate) async fn write_data(
        &mut self,
        protocol: u16,
        flags: u8,
        body: &[u8],
    ) -> Result<(), Error> {
        if !self.key.data_allowed(&self.limits) {
            self.write_record(PROTO_CONTROL, FLAG_REKEY, &[]).await?;
            self.key.rekey()?;
        }
        self.write_record(protocol, flags, body).await
    }

    /// Encrypt and write one record as is.
    pub(crate) async fn write_record(
        &mut self,
        protocol: u16,
        flags: u8,
        body: &[u8],
    ) -> Result<(), Error> {
        if body.len() > MAX_FRAGMENT {
            return Err(Error::TooLong {
                what: "record body",
                max: MAX_FRAGMENT,
                got: body.len(),
            });
        }
        let mut plaintext = Vec::with_capacity(HEADER_LEN + body.len());
        plaintext.extend_from_slice(&protocol.to_be_bytes());
        plaintext.push(flags);
        plaintext.extend_from_slice(body);
        let ct = seal(&self.key.key, self.key.counter, &plaintext)?;
        let mut out = Vec::with_capacity(4 + ct.len());
        out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        out.extend_from_slice(&ct);
        self.io
            .write_all(&out)
            .await
            .map_err(Error::io("writing record"))?;
        self.key.advance(ct.len())
    }

    #[cfg(test)]
    pub(crate) fn into_inner(self) -> W {
        self.io
    }
}

/// One decrypted record.
struct Record {
    protocol: u16,
    flags: u8,
    body: Vec<u8>,
    /// Whether the key limits still allowed a data record.
    data_allowed: bool,
}

/// The receiving half of a record stream.
pub struct RecordReader<R> {
    io: R,
    key: DirectionKey,
    limits: RekeyLimits,
    partial: Option<(u16, Vec<u8>)>,
    closed: bool,
}

impl<R: AsyncRead + Unpin> RecordReader<R> {
    pub(crate) fn new(io: R, key: Secret, limits: RekeyLimits) -> Self {
        Self {
            io,
            key: DirectionKey::new(key),
            limits,
            partial: None,
            closed: false,
        }
    }

    /// Receive the next whole message as `(protocol, body)`.
    ///
    /// A clean end of stream between records returns [`Error::Closed`].
    pub async fn recv(&mut self) -> Result<(u16, Vec<u8>), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let res = self.recv_message().await;
        if res.is_err() {
            self.closed = true;
            self.partial = None;
        }
        res
    }

    async fn recv_message(&mut self) -> Result<(u16, Vec<u8>), Error> {
        loop {
            let rec = self.read_record().await?;
            if rec.flags & FLAG_REKEY != 0 {
                self.apply_rekey(&rec)?;
                continue;
            }
            if !rec.data_allowed {
                return Err(Error::Protocol("peer exceeded the rekey limit"));
            }
            if let Some(msg) = self.absorb(rec)? {
                return Ok(msg);
            }
        }
    }

    async fn read_record(&mut self) -> Result<Record, Error> {
        let len = match self.io.read_u32().await {
            Ok(len) => len as usize,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(Error::Closed),
            Err(e) => return Err(Error::io("reading record length")(e)),
        };
        if !(MIN_CIPHERTEXT..=MAX_CIPHERTEXT).contains(&len) {
            return Err(Error::Protocol("record length out of range"));
        }
        let mut ct = vec![0u8; len];
        self.io
            .read_exact(&mut ct)
            .await
            .map_err(Error::io("reading record"))?;
        let mut pt = open(&self.key.key, self.key.counter, &ct, "record")?;
        let data_allowed = self.key.data_allowed(&self.limits);
        self.key.advance(len)?;
        let body = pt.split_off(HEADER_LEN);
        let flags = pt[2];
        if flags & !KNOWN_FLAGS != 0 {
            return Err(Error::Protocol("unknown record flags"));
        }
        Ok(Record {
            protocol: u16::from_be_bytes([pt[0], pt[1]]),
            flags,
            body,
            data_allowed,
        })
    }

    fn apply_rekey(&mut self, rec: &Record) -> Result<(), Error> {
        if rec.flags != FLAG_REKEY || rec.protocol != PROTO_CONTROL || !rec.body.is_empty() {
            return Err(Error::Protocol("malformed rekey record"));
        }
        self.key.rekey()
    }

    /// Add a data record to the message being reassembled.
    fn absorb(&mut self, rec: Record) -> Result<Option<(u16, Vec<u8>)>, Error> {
        let (protocol, buf) = match self.partial.take() {
            None => (rec.protocol, rec.body),
            Some((protocol, mut buf)) => {
                if protocol != rec.protocol {
                    return Err(Error::Protocol("fragment protocol changed"));
                }
                let total = buf.len().saturating_add(rec.body.len());
                if total > MAX_MESSAGE {
                    return Err(Error::TooLong {
                        what: "reassembled message",
                        max: MAX_MESSAGE,
                        got: total,
                    });
                }
                buf.extend_from_slice(&rec.body);
                (protocol, buf)
            }
        };
        if rec.flags & FLAG_MORE != 0 {
            self.partial = Some((protocol, buf));
            return Ok(None);
        }
        Ok(Some((protocol, buf)))
    }
}

#[cfg(test)]
mod tests;
