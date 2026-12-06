use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, ready};

use concord_common::sync::lock;
use concord_common::{BoxRead, BoxWrite, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::PollSender;

use super::{
    Core, End, Entry, FLAG_FIN, Half, MAX_MESSAGE, Outbound, STREAM_TIMEOUT, TYPE_DATA,
    TYPE_WINDOW_UPDATE, close_expired, header, return_credit,
};

enum Slot<'a> {
    Reserved(mpsc::Permit<'a, Outbound>),
    Polled(&'a mut PollSender<Outbound>),
}

impl Core {
    fn emit_fin(&self, entry: &Arc<Entry>, slot: Slot<'_>) -> io::Result<()> {
        let mut flow = lock(&entry.flow);
        let end = match flow.end {
            End::Live { local, remote_open } if local != Half::Closed => {
                entry.after_fin(Half::Closed, remote_open)
            }
            // Both halves dropped with the FIN still to queue; only a reset withdraws it.
            End::Dropped => flow.end,
            End::Gone(kind) if kind != io::ErrorKind::ConnectionReset => flow.end,
            _ => return Ok(()),
        };
        let frame = header(TYPE_WINDOW_UPDATE, FLAG_FIN, entry.sid, 0);
        match slot {
            Slot::Reserved(permit) => permit.send(frame.into()),
            Slot::Polled(sender) => sender
                .send_item(frame.into())
                .map_err(|_| io::ErrorKind::BrokenPipe)?,
        }
        flow.end = end;
        drop(flow);
        if matches!(end, End::Gone(_)) {
            self.remove(entry);
        }
        Ok(())
    }
}

struct Shared {
    core: Arc<Core>,
    entry: Arc<Entry>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        let mut flow = lock(&self.entry.flow);
        match flow.end {
            End::Live {
                local: Half::Closing | Half::Closed,
                remote_open: true,
            } => {
                flow.end = End::Dropped;
                flow.release_syn_slot();
                drop(flow);
                let never = std::future::pending::<()>();
                self.core.after_stream_timeout(
                    &self.entry,
                    Instant::now() + STREAM_TIMEOUT,
                    never,
                    close_expired,
                );
            }
            End::Live { .. } => {
                flow.end = End::Gone(io::ErrorKind::BrokenPipe);
                drop(flow);
                self.core.remove(&self.entry);
            }
            _ => {}
        }
    }
}

struct YamuxRead {
    shared: Arc<Shared>,
}

struct YamuxWrite {
    shared: Arc<Shared>,
    sender: PollSender<Outbound>,
    /// `Some` while an accepted frame is not known to have reached the connection, holding
    /// the writer's answer once one is asked for.
    unflushed: Option<Option<oneshot::Receiver<()>>>,
}

pub(super) struct YamuxStream {
    write: YamuxWrite,
    read: YamuxRead,
}

impl YamuxStream {
    pub(super) fn new(core: Arc<Core>, entry: Arc<Entry>) -> Self {
        let sender = PollSender::new(core.tx.clone());
        let shared = Arc::new(Shared { core, entry });
        YamuxStream {
            write: YamuxWrite {
                shared: shared.clone(),
                sender,
                unflushed: None,
            },
            read: YamuxRead { shared },
        }
    }
}

impl AsyncRead for YamuxRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let n = ready!(this.shared.entry.inbox.poll_read(cx, buf))?;
        if n > 0 {
            let Shared { core, entry } = &*this.shared;
            return_credit(core, entry, n);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for YamuxRead {
    fn drop(&mut self) {
        let Shared { core, entry } = &*self.shared;
        let dropped = entry.inbox.close_read();
        if dropped > 0 {
            return_credit(core, entry, dropped);
        }
    }
}

impl AsyncWrite for YamuxWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let entry = &this.shared.entry;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let refused = lock(&entry.flow).write_error();
            if let Some(kind) = refused {
                this.sender.abort_send();
                return Poll::Ready(Err(kind.into()));
            }
            let window = entry.send_window.load(Ordering::Relaxed);
            if window > 0 {
                let want = u32::try_from(data.len()).unwrap_or(u32::MAX);
                let take = window.min(MAX_MESSAGE).min(want);
                let n = usize::try_from(take).unwrap_or(0);
                ready!(this.sender.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
                let mut frame = header(TYPE_DATA, 0, entry.sid, take);
                frame.extend_from_slice(data.get(..n).unwrap_or_default());
                this.sender
                    .send_item(frame.into())
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                this.unflushed = Some(None);
                entry.send_window.fetch_sub(take, Ordering::Relaxed);
                return Poll::Ready(Ok(n));
            }
            entry.send_waker.register(cx.waker());
            if entry.send_window.load(Ordering::Relaxed) == 0
                && lock(&entry.flow).write_error().is_none()
            {
                return Poll::Pending;
            }
        }
    }

    /// Waits, as hashicorp/yamux's `Write` does (`stream.go:211`, `session.go:391-452`),
    /// until the accepted frames are written to the connection.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.unflushed {
                None => return Poll::Ready(Ok(())),
                Some(None) => {
                    ready!(this.sender.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
                    let (done, answer) = oneshot::channel();
                    this.sender
                        .send_item(Outbound::Flushed(done))
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    this.unflushed = Some(Some(answer));
                }
                Some(Some(answer)) => {
                    let written = match Pin::new(answer).poll(cx) {
                        Poll::Ready(answered) => answered.is_ok(),
                        // A place taken before the writer ended still queues after it, where
                        // nothing answers.
                        Poll::Pending if this.shared.core.tx.is_closed() => false,
                        Poll::Pending => return Poll::Pending,
                    };
                    if !written {
                        this.unflushed = Some(None);
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                    this.unflushed = None;
                }
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if lock(&this.shared.entry.flow).write_error().is_none() {
            ready!(this.sender.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
            let Shared { core, entry } = &*this.shared;
            core.emit_fin(entry, Slot::Polled(&mut this.sender))?;
            this.sender.abort_send();
            this.unflushed = Some(None);
        } else if this.unflushed.is_none() {
            this.sender.abort_send();
        }
        Pin::new(this).poll_flush(cx)
    }
}

impl Drop for YamuxWrite {
    fn drop(&mut self) {
        let Shared { core, entry } = &*self.shared;
        {
            let mut flow = lock(&entry.flow);
            match &mut flow.end {
                End::Live { local, .. } if *local == Half::Open => *local = Half::Closing,
                _ => return,
            }
        }
        match core.tx.try_reserve() {
            Ok(permit) => {
                let _ = core.emit_fin(entry, Slot::Reserved(permit));
                return;
            }
            Err(mpsc::error::TrySendError::Closed(())) => return core.close(),
            Err(mpsc::error::TrySendError::Full(())) => {}
        }
        let (core, entry) = (core.clone(), entry.clone());
        self.shared.core.tasks.spawn_detached(async move {
            match core.tx.reserve().await {
                Ok(permit) => {
                    let _ = core.emit_fin(&entry, Slot::Reserved(permit));
                }
                Err(_) => core.close(),
            }
        });
    }
}

impl AsyncRead for YamuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for YamuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl Stream for YamuxStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let YamuxStream { write, read } = *self;
        (Box::new(read), Box::new(write))
    }
}
