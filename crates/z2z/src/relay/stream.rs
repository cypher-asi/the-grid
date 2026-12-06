//! A relayed circuit as an `AsyncRead + AsyncWrite` byte stream, so the
//! handshake and record code run over it unchanged.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, error::SendError, OwnedPermit};

use super::{ClientState, Msg, MAX_DATA};
use crate::conn::{ConnHandle, Outbound};
use crate::PROTO_RELAY;

type Reserve = Pin<Box<dyn Future<Output = Result<OwnedPermit<Outbound>, SendError<()>>> + Send>>;

/// One end of a circuit. Reads come from the chunks the client task queues
/// for this circuit; writes become relay data messages on the connection to
/// the relay. Dropping it closes the circuit.
pub(crate) struct RelayStream {
    relay_conn: ConnHandle,
    circuit: u64,
    rx: mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
    reserve: Option<Reserve>,
    client: Arc<ClientState>,
    closed: bool,
}

impl RelayStream {
    pub(crate) fn new(
        relay_conn: ConnHandle,
        circuit: u64,
        rx: mpsc::Receiver<Vec<u8>>,
        client: Arc<ClientState>,
    ) -> Self {
        Self {
            relay_conn,
            circuit,
            rx,
            buf: Vec::new(),
            pos: 0,
            reserve: None,
            client,
            closed: false,
        }
    }

    fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.client.remove_circuit(self.relay_conn.id, self.circuit);
        let item = Outbound::Message {
            protocol: PROTO_RELAY,
            body: Msg::CloseToRelay {
                circuit: self.circuit,
            }
            .encode(),
        };
        if let Err(mpsc::error::TrySendError::Full(item)) = self.relay_conn.tx.try_send(item) {
            let tx = self.relay_conn.tx.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = tx.send(item).await;
                });
            }
        }
    }
}

impl AsyncRead for RelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos >= this.buf.len() {
            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                // End of stream: the circuit closed.
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(chunk)) => {
                    this.buf = chunk;
                    this.pos = 0;
                }
            }
        }
        let n = out.remaining().min(this.buf.len() - this.pos);
        out.put_slice(&this.buf[this.pos..this.pos + n]);
        this.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let fut = this
            .reserve
            .get_or_insert_with(|| Box::pin(this.relay_conn.tx.clone().reserve_owned()));
        let permit = match fut.as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(r) => {
                this.reserve = None;
                r.map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?
            }
        };
        let n = data.len().min(MAX_DATA);
        permit.send(Outbound::Message {
            protocol: PROTO_RELAY,
            body: Msg::DataToRelay {
                circuit: this.circuit,
                bytes: &data[..n],
            }
            .encode(),
        });
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}

impl Drop for RelayStream {
    fn drop(&mut self) {
        self.close();
    }
}
