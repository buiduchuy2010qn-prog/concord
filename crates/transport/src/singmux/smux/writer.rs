use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};

use concord_common::BoxWrite;
use concord_common::sync::lock;
use tokio::io::AsyncWrite;

use super::{CMD_FIN, VERSION};

pub(super) fn put_frame(out: &mut Vec<u8>, cmd: u8, sid: u32, payload: &[u8]) {
    let len = u16::try_from(payload.len())
        .unwrap_or(u16::MAX)
        .to_le_bytes();
    let [s0, s1, s2, s3] = sid.to_le_bytes();
    out.extend_from_slice(&[VERSION, cmd, len[0], len[1], s0, s1, s2, s3]);
    out.extend_from_slice(payload);
}

/// The session's write half. A stream writes its frame itself, in its own task, as
/// metacubex/smux's writeFrameInternal hands its frame to the connection writer
/// (session.go:671-695), and streams waiting for their turn queue in the order they
/// register here.
/// Waiting is the only time a write is pending, so a cancelled write has handed over
/// nothing. A taken frame belongs to the session: the next writer finishes it before its
/// own, and if no one comes the session's driver does. A writer waiting for its turn
/// drives the frame ahead of it itself. Only the head of the line takes a frame, so one
/// that stops polling while it waits holds every frame not yet taken, and maybe the rest
/// of the one in progress, until it polls again or is dropped. No writer comes back for a
/// FIN, so one is not done until flushed, and wakes the driver too.
pub(super) struct FrameWriter(Mutex<WriterState>);

struct WriterState {
    io: Option<BoxWrite>,
    frame: Vec<u8>,
    off: usize,
    unflushed: bool,
    waiting: VecDeque<(u64, Waker)>,
    next_ticket: u64,
    driver: Option<Waker>,
    /// Write halves whose own flush is waiting, woken by whoever completes one.
    flushing: VecDeque<(u64, Waker)>,
}

/// A write half's places: in line to write and among those waiting for a flush.
pub(super) struct Turn {
    writer: Arc<FrameWriter>,
    ticket: Option<u64>,
    flush: Option<u64>,
}

impl Turn {
    pub(super) fn new(writer: Arc<FrameWriter>) -> Self {
        Turn {
            writer,
            ticket: None,
            flush: None,
        }
    }

    pub(super) fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        make: impl FnOnce(&mut Vec<u8>),
    ) -> Poll<io::Result<()>> {
        let writer = self.writer.clone();
        writer.poll_send(cx, &mut self.ticket, make)
    }

    pub(super) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer.poll_flush(cx, &mut self.flush)
    }

    pub(super) fn leave(&mut self) {
        for ticket in [self.ticket.take(), self.flush.take()]
            .into_iter()
            .flatten()
        {
            self.writer.leave(ticket);
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.leave();
    }
}

struct WakeAll([Option<Waker>; 3]);

impl Wake for WakeAll {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.iter().flatten().for_each(Waker::wake_by_ref);
    }
}

impl WriterState {
    fn broken() -> io::Error {
        io::ErrorKind::BrokenPipe.into()
    }

    fn fin(&self) -> bool {
        self.frame.get(1) == Some(&CMD_FIN)
    }

    fn busy(&self) -> bool {
        self.off < self.frame.len() || self.unflushed && self.fin()
    }

    /// The connection wakes only its last poller, who may be a writer dropped since; the
    /// head of the queue is woken with it, so a frame left half written still finishes.
    fn poll_progress(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.busy() {
            return Poll::Ready(Ok(()));
        }
        let other = |waker: &&Waker| !waker.will_wake(cx.waker());
        let head = self.waiting.front().map(|(_, waker)| waker);
        let head = head.filter(other).cloned();
        let driver = self.driver.as_ref().filter(|_| self.fin());
        let driver = driver.filter(other).cloned();
        if head.is_none() && driver.is_none() {
            return self.write_rest(cx);
        }
        let wakers = [Some(cx.waker().clone()), head, driver];
        let all = Waker::from(Arc::new(WakeAll(wakers)));
        self.write_rest(&mut Context::from_waker(&all))
    }

    fn write_rest(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(io) = self.io.as_mut() else {
            return Poll::Ready(Err(Self::broken()));
        };
        while let Some(rest) = self.frame.get(self.off..).filter(|rest| !rest.is_empty()) {
            match ready!(Pin::new(&mut *io).poll_write(cx, rest)) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(n) => self.off += n,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        self.unflushed = true;
        if self.fin() {
            return self.flush_io(cx);
        }
        Poll::Ready(Ok(()))
    }

    fn write_taken(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.write_rest(cx) {
            Poll::Ready(Ok(())) if self.unflushed && self.waiting.is_empty() => self.poll_flush(cx),
            other => other,
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_progress(cx))?;
        self.flush_io(cx)
    }

    fn flush_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(io) = self.io.as_mut() else {
            return Poll::Ready(Err(Self::broken()));
        };
        ready!(Pin::new(io).poll_flush(cx))?;
        self.unflushed = false;
        self.flushing.drain(..).for_each(|(_, waker)| waker.wake());
        Poll::Ready(Ok(()))
    }

    fn head(&self) -> Option<u64> {
        self.waiting.front().map(|(ticket, _)| *ticket)
    }

    fn wait(&mut self, cx: &mut Context<'_>, ticket: &mut Option<u64>) {
        enqueue(&mut self.waiting, &mut self.next_ticket, cx, ticket);
    }

    fn fail(&mut self) -> Vec<Waker> {
        self.io = None;
        self.frame.clear();
        self.off = 0;
        self.waiting
            .drain(..)
            .map(|(_, waker)| waker)
            .chain(self.driver.take())
            .chain(self.flushing.drain(..).map(|(_, waker)| waker))
            .collect()
    }
}

/// Keeps one waker per `ticket` in `queue`, the one that polled last.
fn enqueue(
    queue: &mut VecDeque<(u64, Waker)>,
    next_ticket: &mut u64,
    cx: &mut Context<'_>,
    ticket: &mut Option<u64>,
) {
    let queued = ticket.and_then(|ticket| queue.iter_mut().find(|(t, _)| *t == ticket));
    match queued {
        Some((_, waker)) => waker.clone_from(cx.waker()),
        None => {
            let next = *next_ticket;
            *next_ticket += 1;
            *ticket = Some(next);
            queue.push_back((next, cx.waker().clone()));
        }
    }
}

impl FrameWriter {
    pub(super) fn new(io: BoxWrite) -> Arc<Self> {
        Arc::new(FrameWriter(Mutex::new(WriterState {
            io: Some(io),
            frame: Vec::new(),
            off: 0,
            unflushed: false,
            waiting: VecDeque::new(),
            next_ticket: 0,
            driver: None,
            flushing: VecDeque::new(),
        })))
    }

    /// Waits for `ticket`'s turn behind the frame in progress and the tickets registered
    /// before it, then takes the frame `make` builds and writes what the connection
    /// accepts now; the last writer in line also flushes. Waiting holds no lock. A head
    /// that stopped polling holds every later frame, which smux's sendLoop never does.
    pub(super) fn poll_send(
        &self,
        cx: &mut Context<'_>,
        ticket: &mut Option<u64>,
        make: impl FnOnce(&mut Vec<u8>),
    ) -> Poll<io::Result<()>> {
        let mut wake = Vec::new();
        let result = {
            let mut state = lock(&self.0);
            Self::poll_send_locked(&mut state, cx, ticket, make, &mut wake)
        };
        for waker in wake {
            waker.wake();
        }
        result
    }

    fn poll_send_locked(
        state: &mut WriterState,
        cx: &mut Context<'_>,
        ticket: &mut Option<u64>,
        make: impl FnOnce(&mut Vec<u8>),
        wake: &mut Vec<Waker>,
    ) -> Poll<io::Result<()>> {
        match state.poll_progress(cx) {
            Poll::Pending => {
                state.wait(cx, ticket);
                return Poll::Pending;
            }
            Poll::Ready(Err(err)) => {
                *ticket = None;
                wake.extend(state.fail());
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {}
        }
        let head = state.head();
        if head.is_some() && head != *ticket {
            state.wait(cx, ticket);
            wake.extend(state.waiting.front().map(|(_, waker)| waker.clone()));
            return Poll::Pending;
        }
        if head.is_some() {
            state.waiting.pop_front();
        }
        *ticket = None;
        state.frame.clear();
        make(&mut state.frame);
        state.off = 0;
        // The writer returns once its frame is taken, so the connection wakes the driver,
        // not the writer; a writer that comes back first registers itself instead.
        let written = match state.driver.clone() {
            Some(driver) => state.write_taken(&mut Context::from_waker(&driver)),
            None => state.write_taken(cx),
        };
        if let Poll::Ready(Err(err)) = written {
            wake.extend(state.fail());
            return Poll::Ready(Err(err));
        }
        wake.extend(state.waiting.front().map(|(_, waker)| waker.clone()));
        Poll::Ready(Ok(()))
    }

    pub(super) fn leave(&self, ticket: u64) {
        let waker = {
            let mut state = lock(&self.0);
            let was_head = state.head() == Some(ticket);
            state.waiting.retain(|(t, _)| *t != ticket);
            state.flushing.retain(|(t, _)| *t != ticket);
            match state.waiting.front() {
                Some((_, head)) if was_head => Some(head.clone()),
                None if state.busy() || state.unflushed => state.driver.clone(),
                _ => None,
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// The session's driver: finishes a frame its writer left half written and flushes
    /// what the last writer could not, and otherwise sleeps.
    pub(super) fn poll_drive(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = lock(&self.0);
        if state.io.is_none() {
            return Poll::Ready(());
        }
        match state.driver.as_mut() {
            Some(driver) => driver.clone_from(cx.waker()),
            None => state.driver = Some(cx.waker().clone()),
        }
        // Judged after the frame in progress is written, which may leave it unflushed.
        let done = match state.poll_progress(cx) {
            Poll::Ready(Ok(()))
                if !state.flushing.is_empty() || state.unflushed && state.waiting.is_empty() =>
            {
                state.poll_flush(cx)
            }
            progress => progress,
        };
        let wake = match done {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_)) => state.fail(),
            Poll::Ready(Ok(())) => state
                .waiting
                .front()
                .map(|(_, waker)| waker.clone())
                .into_iter()
                .collect(),
        };
        drop(state);
        for waker in wake {
            waker.wake();
        }
        Poll::Pending
    }

    /// A stream's flush. The connection keeps only its last poller's waker, so it is polled
    /// with the driver's: a flush given up here is still finished.
    fn poll_flush(&self, cx: &mut Context<'_>, ticket: &mut Option<u64>) -> Poll<io::Result<()>> {
        let mut state = lock(&self.0);
        let driver = state.driver.clone();
        let waker = driver.as_ref().unwrap_or_else(|| cx.waker());
        let flushed = state.poll_flush(&mut Context::from_waker(waker));
        if flushed.is_pending() {
            let state = &mut *state;
            enqueue(&mut state.flushing, &mut state.next_ticket, cx, ticket);
        }
        flushed
    }

    pub(super) fn poll_shutdown(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = lock(&self.0);
        ready!(state.poll_flush(cx))?;
        match state.io.as_mut() {
            Some(io) => Pin::new(io).poll_shutdown(cx),
            None => Poll::Ready(Err(WriterState::broken())),
        }
    }

    pub(super) fn close(&self) {
        let wakers = lock(&self.0).fail();
        for waker in wakers {
            waker.wake();
        }
    }
}
