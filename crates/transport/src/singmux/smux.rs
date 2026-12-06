use std::collections::{HashMap, hash_map};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::Bytes;
use concord_common::quota::{OwnedQuotaGuard, Quota};
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxStream, BoxWrite, Stream, Tasks};
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

mod writer;

use self::writer::{FrameWriter, Turn, put_frame};
use super::MuxSession;
use super::inbox::Inbox;
use crate::http1::invalid;

const VERSION: u8 = 1;
const FIRST_STREAM_ID: u32 = 3;
/// sagernet/smux numbers a server's own streams from 2; a sing-mux server never opens one.
const FIRST_SERVER_STREAM_ID: u32 = 2;
/// sagernet/smux's `defaultAcceptBacklog`: how many streams a served session holds before
/// their request is read; a SYN past it is refused.
const ACCEPT_BACKLOG: usize = 1024;
/// How many FINs may wait in tasks at once; one more ends the session.
const MAX_FIN_TASKS: usize = 3072;
const CMD_SYN: u8 = 0;
const CMD_FIN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_NOP: u8 = 3;
const CMD_UPD: u8 = 4;
const MAX_FRAME: usize = 32768;
const MAX_RECEIVE_BUFFER: i64 = 4 * 1024 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Sends `sid`'s FIN, waiting in line for the writer.
async fn send_fin_frame(writer: &Arc<FrameWriter>, sid: u32) -> io::Result<()> {
    let mut turn = Turn::new(writer.clone());
    poll_fn(|cx| turn.poll_send(cx, |out| put_frame(out, CMD_FIN, sid, &[]))).await
}

enum Mode {
    /// Each stream sends its own FIN, and a dropped session closes the connection at once.
    Shared,
    /// A dropped session finishes the frame in progress and ends the one stream with a FIN
    /// unless it already sent one.
    Single { fin_sent: AtomicBool },
}

/// Where a served session puts the streams its peer opens.
struct Accept {
    queue: mpsc::Sender<SmuxStream>,
    /// A permit for each stream held whose request is not read.
    unclaimed: Arc<Quota>,
}

struct Live {
    streams: HashMap<u32, Arc<Inbox>>,
    accept: Option<Accept>,
}

struct Core {
    /// None once the session is closed.
    live: Mutex<Option<Live>>,
    /// The id of the stream opened last, as sagernet/smux keeps it (`session.go:169-185`).
    last_id: AtomicU32,
    writer: Arc<FrameWriter>,
    bucket: AtomicI64,
    bucket_notify: Notify,
    mode: Mode,
    fin_tasks: Arc<Quota>,
    tasks: Tasks,
}

impl Core {
    /// Fails every stream and takes no more; false if that was already done.
    fn end(&self) -> bool {
        self.end_locked(lock(&self.live))
    }

    fn end_locked(&self, mut guard: MutexGuard<'_, Option<Live>>) -> bool {
        let Some(live) = guard.take() else {
            return false;
        };
        drop(guard);
        for inbox in live.streams.values() {
            inbox.fail(io::ErrorKind::BrokenPipe, "smux session closed");
        }
        self.bucket_notify.notify_one();
        true
    }

    fn close(&self) {
        let live = lock(&self.live);
        // Retired before the close can be seen, so that no write succeeds after it.
        if live.is_some() {
            self.writer.close();
        }
        self.end_locked(live);
    }

    /// Closes the session before returning a failed write's error.
    fn close_on_err<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if result.is_err() {
            self.close();
        }
        result
    }

    /// Sends `sid`'s FIN without waiting: at once if the connection takes it, else from a
    /// task, of which there are at most [`MAX_FIN_TASKS`]. `done` runs once the writer has
    /// taken the FIN, or the session ends for want of a task; a task its owner stops only
    /// drops what `done` captured.
    fn send_fin(self: &Arc<Self>, sid: u32, done: impl FnOnce() + Send + 'static) {
        let sent = Turn::new(self.writer.clone()).poll_send(
            &mut Context::from_waker(Waker::noop()),
            |out| {
                put_frame(out, CMD_FIN, sid, &[]);
            },
        );
        match sent {
            Poll::Ready(sent) => {
                let _ = self.close_on_err(sent);
                done();
            }
            Poll::Pending => {
                let Some(task) = self.fin_tasks.try_acquire_owned(1) else {
                    self.close();
                    done();
                    return;
                };
                let core = self.clone();
                self.tasks.spawn_detached(async move {
                    let _task = task;
                    let sent = send_fin_frame(&core.writer, sid).await;
                    let _ = core.close_on_err(sent);
                    done();
                });
            }
        }
    }

    fn is_closed(&self) -> bool {
        lock(&self.live).is_none()
    }

    fn return_tokens(&self, n: usize) {
        let n = i64::try_from(n).unwrap_or(i64::MAX);
        if self.bucket.fetch_add(n, Ordering::Relaxed) <= 0 {
            self.bucket_notify.notify_one();
        }
    }
}

struct CloseOnDrop(Arc<Core>);
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

pub(super) struct SmuxSession {
    core: Arc<Core>,
    tasks: [JoinHandle<()>; 2],
}

impl SmuxSession {
    pub fn new(io: BoxStream, tasks: &Tasks) -> Self {
        Self::start(io, Mode::Shared, FIRST_STREAM_ID, None, tasks)
    }

    /// A session that takes the streams its peer opens, as `smux.Server`, holding at most
    /// [`ACCEPT_BACKLOG`] of them [unclaimed](SmuxStream::claim).
    pub(super) fn server(io: BoxStream, tasks: &Tasks) -> (Self, mpsc::Receiver<SmuxStream>) {
        let (queue, accepted) = mpsc::channel(ACCEPT_BACKLOG);
        let accept = Accept {
            queue,
            unclaimed: Arc::new(Quota::new(ACCEPT_BACKLOG as u64)),
        };
        let first_id = FIRST_SERVER_STREAM_ID;
        let session = Self::start(io, Mode::Shared, first_id, Some(accept), tasks);
        (session, accepted)
    }

    /// A session for one stream, which it ends itself when dropped.
    pub(super) fn single(io: BoxStream, tasks: &Tasks) -> Self {
        let mode = Mode::Single {
            fin_sent: AtomicBool::new(false),
        };
        Self::start(io, mode, FIRST_STREAM_ID, None, tasks)
    }

    fn start(
        io: BoxStream,
        mode: Mode,
        first_id: u32,
        accept: Option<Accept>,
        tasks: &Tasks,
    ) -> Self {
        let (read, write) = Box::new(io).into_split();
        let core = Arc::new(Core {
            live: Mutex::new(Some(Live {
                streams: HashMap::new(),
                accept,
            })),
            last_id: AtomicU32::new(first_id - 2),
            writer: FrameWriter::new(write),
            bucket: AtomicI64::new(MAX_RECEIVE_BUFFER),
            bucket_notify: Notify::new(),
            mode,
            fin_tasks: Arc::new(Quota::new(MAX_FIN_TASKS as u64)),
            tasks: tasks.clone(),
        });
        let reader = {
            let guard = CloseOnDrop(core.clone());
            tasks.spawn(async move {
                let _ = read_loop(&guard.0, read).await;
            })
        };
        let driver = {
            let guard = CloseOnDrop(core.clone());
            tasks.spawn(async move {
                poll_fn(|cx| guard.0.writer.poll_drive(cx)).await;
            })
        };
        SmuxSession {
            core,
            tasks: [reader, driver],
        }
    }
}

async fn read_loop(core: &Arc<Core>, mut io: BoxRead) -> io::Result<()> {
    loop {
        while core.bucket.load(Ordering::Relaxed) <= 0 {
            if core.is_closed() {
                return Ok(());
            }
            core.bucket_notify.notified().await;
        }
        let mut first = [0u8; 1];
        if io.read(&mut first).await? == 0 {
            return Ok(());
        }
        let mut rest = [0u8; 7];
        io.read_exact(&mut rest).await?;
        let [version] = first;
        let [cmd, l0, l1, s0, s1, s2, s3] = rest;
        if version != VERSION {
            return Err(invalid("smux: invalid protocol version"));
        }
        let len = usize::from(u16::from_le_bytes([l0, l1]));
        let sid = u32::from_le_bytes([s0, s1, s2, s3]);
        match cmd {
            CMD_NOP => {}
            CMD_SYN => accept(core, sid),
            CMD_FIN => {
                if let Some(inbox) = lock(&core.live).as_ref().and_then(|l| l.streams.get(&sid)) {
                    inbox.fin();
                }
            }
            CMD_PSH => {
                if len == 0 {
                    continue;
                }
                let mut payload = vec![0u8; len];
                io.read_exact(&mut payload).await?;
                // Held through the push: a close takes this lock before it fails the inboxes,
                // so a frame whose stream was found is queued ahead of the close's error.
                let live = lock(&core.live);
                if let Some(inbox) = live.as_ref().and_then(|l| l.streams.get(&sid)) {
                    core.bucket
                        .fetch_sub(i64::try_from(len).unwrap_or(i64::MAX), Ordering::Relaxed);
                    if !inbox.push(Bytes::from(payload)) {
                        core.return_tokens(len);
                    }
                }
            }
            CMD_UPD => {
                let mut update = [0u8; 8];
                io.read_exact(&mut update).await?;
            }
            _ => return Err(invalid("smux: invalid command")),
        }
    }
}

/// A SYN for a stream id already open is ignored, as sagernet/smux does (`session.go:429`).
/// One past the unclaimed bound is refused with a FIN, sent by [`Core::send_fin`] so that the
/// read loop never waits for the connection to take it.
fn accept(core: &Arc<Core>, sid: u32) {
    let mut live = lock(&core.live);
    let Some(Live {
        streams,
        accept: Some(accept),
    }) = live.as_mut()
    else {
        return;
    };
    let hash_map::Entry::Vacant(slot) = streams.entry(sid) else {
        return;
    };
    if let Some(permit) = accept.unclaimed.try_acquire_owned(1) {
        let inbox = slot.insert(Arc::default()).clone();
        // Every queued stream holds a permit, so the queue has room.
        let sent = accept
            .queue
            .try_send(SmuxStream::new(sid, core.clone(), inbox, Some(permit)));
        // A refused send drops the stream, which takes this lock.
        drop(live);
        drop(sent);
        return;
    }
    drop(live);
    core.send_fin(sid, || {});
}

impl Drop for SmuxSession {
    fn drop(&mut self) {
        if matches!(self.core.mode, Mode::Shared) {
            self.core.close();
        }
        let ended = self.core.end();
        for task in &self.tasks {
            task.abort();
        }
        let Mode::Single { fin_sent } = &self.core.mode else {
            return;
        };
        if !ended {
            return;
        }
        let fin = !fin_sent.load(Ordering::Relaxed);
        let id = FIRST_STREAM_ID;
        let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
        let writer = scopeguard::guard(self.core.writer.clone(), |writer| writer.close());
        self.core.tasks.spawn_detached(async move {
            let _ = tokio::time::timeout_at(deadline, async {
                if fin {
                    send_fin_frame(&writer, id).await?;
                }
                poll_fn(|cx| writer.poll_shutdown(cx)).await
            })
            .await;
        });
    }
}

impl MuxSession for SmuxSession {
    fn open(&self) -> BoxFuture<'_, io::Result<BoxStream>> {
        Box::pin(async move {
            if self.core.is_closed() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let id = self
                .core
                .last_id
                .try_update(Ordering::Relaxed, Ordering::Relaxed, next_id)
                .ok()
                .and_then(next_id)
                .ok_or_else(|| io::Error::other("smux: streams exhausted"))?;
            let inbox = Arc::<Inbox>::default();
            let mut turn = Turn::new(self.core.writer.clone());
            // Listed in the step that takes the SYN, before the read loop can look for an
            // answer; an open given up earlier has nothing to close.
            let sent = poll_fn(|cx| {
                let mut live = lock(&self.core.live);
                let Some(live) = live.as_mut() else {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                };
                let sent = turn.poll_send(cx, |out| put_frame(out, CMD_SYN, id, &[]));
                if matches!(sent, Poll::Ready(Ok(()))) {
                    live.streams.insert(id, inbox.clone());
                }
                sent
            })
            .await;
            self.core.close_on_err(sent)?;
            let stream = SmuxStream::new(id, self.core.clone(), inbox, None);
            Ok(Box::new(stream) as BoxStream)
        })
    }

    fn streams(&self) -> usize {
        lock(&self.core.live)
            .as_ref()
            .map_or(0, |live| live.streams.len())
    }

    fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    fn close(&self) {
        self.core.close();
        for task in &self.tasks {
            task.abort();
        }
    }

    fn can_take_new_request(&self) -> bool {
        next_id(self.core.last_id.load(Ordering::Relaxed)).is_some()
    }
}

/// The id after `last`, none past the last one.
fn next_id(last: u32) -> Option<u32> {
    last.checked_add(2)
}

struct Shared {
    id: u32,
    core: Arc<Core>,
    inbox: Arc<Inbox>,
    closed: AtomicBool,
}

impl Shared {
    fn close_inbox(&self) {
        let dropped = self.inbox.close_read();
        if dropped > 0 {
            self.core.return_tokens(dropped);
        }
    }

    fn release(&self) {
        if let Some(live) = lock(&self.core.live).as_mut() {
            live.streams.remove(&self.id);
        }
        self.close_inbox();
    }
}

struct SmuxRead {
    shared: Arc<Shared>,
}

struct SmuxWrite {
    shared: Arc<Shared>,
    turn: Turn,
    /// A served stream's place in the unclaimed bound, until [`SmuxStream::claim`].
    unclaimed: Option<OwnedQuotaGuard>,
}

pub(super) struct SmuxStream {
    write: SmuxWrite,
    read: SmuxRead,
}

impl SmuxStream {
    fn new(
        id: u32,
        core: Arc<Core>,
        inbox: Arc<Inbox>,
        unclaimed: Option<OwnedQuotaGuard>,
    ) -> Self {
        let turn = Turn::new(core.writer.clone());
        let shared = Arc::new(Shared {
            id,
            core,
            inbox,
            closed: AtomicBool::new(false),
        });
        SmuxStream {
            write: SmuxWrite {
                shared: shared.clone(),
                turn,
                unclaimed,
            },
            read: SmuxRead { shared },
        }
    }

    /// Frees the stream's place in the unclaimed bound once its request has been read;
    /// None if the session closed first.
    pub(super) fn claim(mut self) -> Option<BoxStream> {
        if self.write.shared.core.is_closed() {
            return None;
        }
        self.write.unclaimed = None;
        Some(Box::new(self))
    }
}

impl AsyncRead for SmuxRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let shared = &*self.get_mut().shared;
        if shared.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let n = ready!(shared.inbox.poll_read(cx, buf))?;
        if n > 0 {
            shared.core.return_tokens(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for SmuxRead {
    fn drop(&mut self) {
        self.shared.close_inbox();
    }
}

impl AsyncWrite for SmuxWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let shared = &*this.shared;
        if shared.closed.load(Ordering::Relaxed) || shared.inbox.finned() {
            this.turn.leave();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let take = data.len().min(MAX_FRAME);
        let Some(chunk) = data.get(..take).filter(|chunk| !chunk.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        let id = shared.id;
        let sent = ready!(
            this.turn
                .poll_send(cx, |out| put_frame(out, CMD_PSH, id, chunk))
        );
        shared.core.close_on_err(sent)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = ready!(this.turn.poll_flush(cx));
        Poll::Ready(this.shared.core.close_on_err(flushed))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shared.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let id = this.shared.id;
        let sent = ready!(
            this.turn
                .poll_send(cx, |out| put_frame(out, CMD_FIN, id, &[]))
        );
        let shared = &*this.shared;
        shared.core.close_on_err(sent)?;
        shared.closed.store(true, Ordering::Relaxed);
        if let Mode::Single { fin_sent } = &shared.core.mode {
            fin_sent.store(true, Ordering::Relaxed);
        }
        shared.release();
        Poll::Ready(Ok(()))
    }
}

/// Smux has no half-close, so like `poll_shutdown` this ends the whole stream. A stream of
/// a closed or single-stream session sends no FIN of its own.
impl Drop for SmuxWrite {
    fn drop(&mut self) {
        self.turn.leave();
        let shared = &self.shared;
        if shared.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        if !matches!(shared.core.mode, Mode::Shared) || shared.core.is_closed() {
            shared.release();
            return;
        }
        shared.close_inbox();
        // A FIN still waiting keeps the stream's unclaimed place.
        let (owned, place) = (shared.clone(), self.unclaimed.take());
        shared.core.send_fin(shared.id, move || {
            owned.release();
            drop(place);
        });
    }
}

impl AsyncRead for SmuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for SmuxStream {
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

impl Stream for SmuxStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let SmuxStream { write, read } = *self;
        (Box::new(read), Box::new(write))
    }
}

#[cfg(test)]
mod tests {
    use std::task::Wake;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use futures_util::FutureExt;

    use super::*;

    fn frame(cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_frame(&mut out, cmd, sid, payload);
        out
    }

    async fn read_frame(far: &mut (impl AsyncRead + Unpin)) -> (u8, u32, Vec<u8>) {
        let mut header = [0u8; 8];
        far.read_exact(&mut header).await.unwrap();
        let [_, cmd, l0, l1, s0, s1, s2, s3] = header;
        let mut payload = vec![0; usize::from(u16::from_le_bytes([l0, l1]))];
        far.read_exact(&mut payload).await.unwrap();
        (cmd, u32::from_le_bytes([s0, s1, s2, s3]), payload)
    }

    async fn next_frame(far: &mut (impl AsyncRead + Unpin)) -> (u8, u32) {
        let mut header = [0u8; 8];
        far.read_exact(&mut header).await.unwrap();
        let [_, cmd, l0, l1, s0, s1, s2, s3] = header;
        let mut payload = vec![0; usize::from(u16::from_le_bytes([l0, l1]))];
        far.read_exact(&mut payload).await.unwrap();
        (cmd, u32::from_le_bytes([s0, s1, s2, s3]))
    }

    #[tokio::test]
    async fn first_smux_syn_matches_mihomo_and_sing_box_client_bytes() {
        let (near, mut far) = duplex(128);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let _first = session.open().await.unwrap();
        let mut header = [0; 8];
        far.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 0, 0, 0, 3, 0, 0, 0]);
        let _second = session.open().await.unwrap();
        far.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 0, 0, 0, 5, 0, 0, 0]);
    }

    #[tokio::test]
    async fn opening_past_the_last_id_fails_without_reusing_one() {
        let (near, mut far) = duplex(128);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        session.core.last_id.store(u32::MAX - 2, Ordering::Relaxed);
        assert!(session.can_take_new_request());
        let _last = session.open().await.unwrap();
        assert_eq!(next_frame(&mut far).await, (CMD_SYN, u32::MAX));
        for _ in 0..2 {
            assert!(session.open().await.is_err());
        }
        assert_eq!(session.streams(), 1);
        assert!(!session.can_take_new_request());
    }

    #[tokio::test]
    async fn a_stream_the_peer_has_ended_takes_no_more_writes() {
        let (near, mut far) = duplex(128);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        assert_eq!(next_frame(&mut far).await, (CMD_SYN, 3));
        far.write_all(&frame(CMD_FIN, 3, &[])).await.unwrap();
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        let err = stream.write(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    async fn psh_frames(far: &mut (impl AsyncRead + Unpin), count: usize) -> Vec<u32> {
        let mut ids = Vec::new();
        while ids.len() < count {
            let (cmd, sid) = next_frame(far).await;
            if cmd == CMD_PSH {
                ids.push(sid);
            }
        }
        ids
    }

    #[tokio::test]
    async fn streams_waiting_on_a_full_session_take_turns_in_arrival_order() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut streams = Vec::new();
        for _ in 0..4 {
            streams.push(session.open().await.unwrap());
            next_frame(&mut far).await;
        }
        let mut writers = Vec::new();
        for (n, mut stream) in streams.into_iter().enumerate() {
            writers.push(tokio::spawn(async move {
                stream.write_all(&[2; 1000]).await.unwrap();
                if n == 0 {
                    stream.write_all(&[2; 1000]).await.unwrap();
                }
                stream
            }));
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        }
        let ids = tokio::time::timeout(Duration::from_secs(5), psh_frames(&mut far, 5))
            .await
            .expect("a waiting stream never got the session");
        let first_id = FIRST_STREAM_ID;
        assert_eq!(
            ids,
            [first_id, first_id, first_id + 2, first_id + 4, first_id + 6]
        );
        for writer in writers {
            writer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_writer_gone_mid_frame_leaves_the_whole_frame_before_the_next() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut first = session.open().await.unwrap();
        let mut second = session.open().await.unwrap();
        next_frame(&mut far).await;
        next_frame(&mut far).await;
        tokio::time::timeout(Duration::from_secs(1), first.write_all(&[1; 1000]))
            .await
            .expect("a taken frame kept its write pending")
            .unwrap();
        drop(first);
        let other = tokio::spawn(async move {
            second.write_all(&[2; 500]).await.unwrap();
            second
        });
        let frames = tokio::time::timeout(Duration::from_secs(5), async {
            let mut frames = Vec::new();
            while frames.len() < 2 {
                let (cmd, sid, payload) = read_frame(&mut far).await;
                if cmd == CMD_PSH {
                    frames.push((sid, payload));
                }
            }
            frames
        })
        .await
        .expect("the frame left half written held up the session");
        assert_eq!(frames[0], (FIRST_STREAM_ID, vec![1; 1000]));
        assert_eq!(frames[1], (FIRST_STREAM_ID + 2, vec![2; 500]));
        other.await.unwrap();
    }

    #[tokio::test]
    async fn a_frame_nobody_follows_is_finished_by_the_session() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        next_frame(&mut far).await;
        stream.write_all(&[4; 5000]).await.unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut far))
            .await
            .expect("a half-written frame waited for another writer");
        assert_eq!(frame, (CMD_PSH, FIRST_STREAM_ID, vec![4; 5000]));
        drop(stream);
    }

    #[derive(Default)]
    struct Wakes(std::sync::atomic::AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn a_writer_that_keeps_writing_never_wakes_the_session() {
        let (near, mut far) = duplex(64);
        let writer = FrameWriter::new(Box::new(near));
        let wakes = Arc::new(Wakes::default());
        let driver = std::task::Waker::from(wakes.clone());
        assert!(
            writer
                .poll_drive(&mut Context::from_waker(&driver))
                .is_pending()
        );
        let reader = tokio::spawn(async move {
            let mut sink = Vec::new();
            far.read_to_end(&mut sink).await.unwrap();
            sink.len()
        });
        let mut turn = Turn::new(writer.clone());
        for _ in 0..50 {
            poll_fn(|cx| turn.poll_send(cx, |out| put_frame(out, CMD_PSH, 3, &[7; 1000])))
                .await
                .unwrap();
        }
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        // A flush that has to wait is the driver's to finish.
        let drive = tokio::spawn({
            let writer = writer.clone();
            async move { poll_fn(|cx| writer.poll_drive(cx)).await }
        });
        tokio::task::yield_now().await;
        poll_fn(|cx| turn.poll_flush(cx)).await.unwrap();
        writer.close();
        drive.await.unwrap();
        assert_eq!(reader.await.unwrap(), 50 * 1008);
    }

    #[tokio::test]
    async fn a_writer_dropped_while_waiting_leaves_its_place_to_the_next() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut streams = Vec::new();
        for _ in 0..3 {
            streams.push(session.open().await.unwrap());
            next_frame(&mut far).await;
        }
        let mut third = streams.pop().unwrap();
        let mut second = streams.pop().unwrap();
        let mut first = streams.pop().unwrap();
        let busy = tokio::spawn(async move {
            first.write_all(&[1; 1000]).await.unwrap();
            first
        });
        tokio::task::yield_now().await;
        {
            let write = second.write_all(&[2; 1000]);
            tokio::pin!(write);
            assert!(futures_util::poll!(write.as_mut()).is_pending());
        }
        drop(second);
        let last = tokio::spawn(async move {
            third.write_all(&[3; 1000]).await.unwrap();
            third
        });
        let frames = tokio::time::timeout(Duration::from_secs(5), async {
            let mut frames = Vec::new();
            while frames.len() < 2 {
                let (cmd, sid, payload) = read_frame(&mut far).await;
                if cmd == CMD_PSH {
                    frames.push((sid, payload));
                }
            }
            frames
        })
        .await
        .expect("a dropped waiter held its place");
        assert_eq!(frames[0], (FIRST_STREAM_ID, vec![1; 1000]));
        assert_eq!(frames[1], (FIRST_STREAM_ID + 4, vec![3; 1000]));
        busy.await.unwrap();
        last.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn writes_cancelled_at_random_never_tear_a_frame_or_stall_the_session() {
        const STREAMS: u32 = 8;
        const WRITES: u32 = 300;
        let (near, far) = duplex(256);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let reader = tokio::spawn(async move {
            let mut far = far;
            let mut frames = 0usize;
            loop {
                let mut header = [0u8; 8];
                if far.read_exact(&mut header).await.is_err() {
                    return frames;
                }
                let [_, cmd, l0, l1, s0, s1, s2, s3] = header;
                let sid = u32::from_le_bytes([s0, s1, s2, s3]);
                let mut payload = vec![0; usize::from(u16::from_le_bytes([l0, l1]))];
                far.read_exact(&mut payload).await.unwrap();
                if cmd == CMD_PSH {
                    let marker = u8::try_from(sid % 251).unwrap();
                    assert!(
                        payload.iter().all(|&b| b == marker),
                        "stream {sid} sent a torn frame"
                    );
                    frames += 1;
                }
            }
        });
        let mut writers = Vec::new();
        for n in 0..STREAMS {
            let mut stream = session.open().await.unwrap();
            writers.push(tokio::spawn(async move {
                let sid = FIRST_STREAM_ID + 2 * n;
                let marker = u8::try_from(sid % 251).unwrap();
                let mut seed = sid.wrapping_mul(2_654_435_761);
                for _ in 0..WRITES {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    let len = 1 + usize::try_from(seed >> 20).unwrap() % 3000;
                    let wait = Duration::from_micros(u64::from(seed >> 24) % 200);
                    let _ = tokio::time::timeout(wait, stream.write_all(&vec![marker; len])).await;
                }
                stream.write_all(&[marker; 10]).await.unwrap();
                stream
            }));
        }
        let mut streams = Vec::new();
        for writer in writers {
            streams.push(
                tokio::time::timeout(Duration::from_secs(20), writer)
                    .await
                    .expect("a cancelled write stalled the session")
                    .unwrap(),
            );
        }
        drop(streams);
        drop(session);
        let frames = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("the session never closed")
            .unwrap();
        assert!(frames >= usize::try_from(STREAMS).unwrap());
    }

    #[tokio::test]
    async fn streams_contending_for_the_session_alternate() {
        const FRAMES: usize = 200;
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut writers = Vec::new();
        for _ in 0..2 {
            let mut stream = session.open().await.unwrap();
            writers.push(tokio::spawn(async move {
                for _ in 0..FRAMES {
                    stream.write_all(&[3; 1000]).await.unwrap();
                }
                stream
            }));
        }
        let ids = tokio::time::timeout(Duration::from_secs(10), psh_frames(&mut far, 2 * FRAMES))
            .await
            .expect("a stream starved");
        for id in [FIRST_STREAM_ID, FIRST_STREAM_ID + 2] {
            assert_eq!(ids.iter().filter(|&&sid| sid == id).count(), FRAMES);
        }
        let longest_run = ids.chunk_by(|a, b| a == b).map(<[u32]>::len).max().unwrap();
        assert!(
            longest_run <= 2,
            "one stream held the session for {longest_run} frames"
        );
        for writer in writers {
            writer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn dropping_either_half_first_leaves_the_session_to_other_streams() {
        for read_first in [true, false] {
            let (near, far) = duplex(64 * 1024);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = SmuxSession::new(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            let first = session.open().await.unwrap();
            let mut second = session.open().await.unwrap();
            assert_eq!(next_frame(&mut far_read).await, (CMD_SYN, FIRST_STREAM_ID));
            assert_eq!(
                next_frame(&mut far_read).await,
                (CMD_SYN, FIRST_STREAM_ID + 2)
            );
            let (read, write) = first.into_split();
            let rest: Box<dyn Send> = if read_first {
                drop(read);
                Box::new(write)
            } else {
                drop(write);
                Box::new(read)
            };
            let flood = usize::try_from(MAX_RECEIVE_BUFFER).unwrap() / MAX_FRAME + 8;
            tokio::time::timeout(Duration::from_secs(10), async {
                if !read_first {
                    assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, FIRST_STREAM_ID));
                }
                let chunk = vec![7u8; MAX_FRAME];
                for _ in 0..flood {
                    far_write
                        .write_all(&frame(CMD_PSH, FIRST_STREAM_ID, &chunk))
                        .await
                        .unwrap();
                }
                far_write
                    .write_all(&frame(CMD_PSH, FIRST_STREAM_ID + 2, b"ok"))
                    .await
                    .unwrap();
                let mut got = [0u8; 2];
                second.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"ok");
                drop(rest);
                if read_first {
                    assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, FIRST_STREAM_ID));
                }
            })
            .await
            .expect("a dropped half held the session up");
        }
    }

    #[tokio::test]
    async fn accepted_smux_dropped_before_poll_releases_quota_and_sends_fin() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);

        let mut syns = Vec::with_capacity(ACCEPT_BACKLOG * 8);
        for i in 0..ACCEPT_BACKLOG {
            let sid = 3 + 2 * u32::try_from(i).unwrap();
            syns.extend_from_slice(&frame(CMD_SYN, sid, &[]));
        }
        far_write.write_all(&syns).await.unwrap();

        let first = accepted.recv().await.unwrap();
        drop(first);
        assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, 3));

        let replacement_sid = 3 + 2 * u32::try_from(ACCEPT_BACKLOG).unwrap();
        let excess_sid = replacement_sid + 2;
        far_write
            .write_all(&frame(CMD_SYN, replacement_sid, &[]))
            .await
            .unwrap();
        far_write
            .write_all(&frame(CMD_SYN, excess_sid, &[]))
            .await
            .unwrap();
        assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, excess_sid));

        drop((session, accepted));
        tracker.close();
        tracker.wait().await;
    }

    #[tokio::test]
    async fn data_after_peer_fin_is_dropped_and_its_tokens_returned() {
        let (near, mut far) = duplex(1 << 10);
        let (session, mut accepted) = SmuxSession::server(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        far.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        let mut stream = accepted.recv().await.unwrap().claim().unwrap();
        for wire in [
            frame(CMD_PSH, 3, b"a"),
            frame(CMD_FIN, 3, &[]),
            frame(CMD_PSH, 3, b"late"),
            frame(CMD_SYN, 5, &[]),
        ] {
            far.write_all(&wire).await.unwrap();
        }
        accepted.recv().await.unwrap();

        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"a");
        assert_eq!(stream.read(&mut [0; 4]).await.unwrap(), 0);
        assert_eq!(
            session.core.bucket.load(Ordering::Relaxed),
            MAX_RECEIVE_BUFFER
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_close_cannot_overtake_a_frame_whose_stream_was_found() {
        /// A chunk whose drop, which the inbox runs under its own lock, waits for `release`.
        struct Held {
            entered: std::sync::mpsc::Sender<()>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl AsRef<[u8]> for Held {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }
        impl Drop for Held {
            fn drop(&mut self) {
                let _ = self.entered.send(());
                let _ = self.release.recv();
            }
        }

        let (near, mut far) = duplex(1 << 10);
        let (session, mut accepted) = SmuxSession::server(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        far.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        let mut stream = accepted.recv().await.unwrap().claim().unwrap();
        let inbox = lock(&session.core.live).as_ref().unwrap().streams[&3].clone();

        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        assert!(inbox.push(Bytes::from_owner(Held {
            entered: entered_tx,
            release: release_rx,
        })));
        let holder = std::thread::spawn({
            let inbox = inbox.clone();
            move || {
                let mut byte = [0u8; 1];
                let mut cx = Context::from_waker(Waker::noop());
                let _ = inbox.poll_read(&mut cx, &mut ReadBuf::new(&mut byte));
            }
        });
        entered.recv_timeout(Duration::from_secs(5)).unwrap();

        far.write_all(&frame(CMD_PSH, 3, b"data")).await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while session.core.bucket.load(Ordering::Relaxed) == MAX_RECEIVE_BUFFER {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(session.core.live.try_lock().is_err());
        let closer = std::thread::spawn({
            let core = session.core.clone();
            move || core.close_on_err::<()>(Err(io::ErrorKind::BrokenPipe.into()))
        });
        release.send(()).unwrap();
        holder.join().unwrap();
        assert!(closer.join().unwrap().is_err());

        let mut got = [0u8; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"data");
        let end = stream.read(&mut got).await.unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn closed_session_drops_send_no_fin() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);
        far_write.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        far_write.write_all(&frame(CMD_SYN, 5, &[])).await.unwrap();
        let unclaimed = accepted.recv().await.unwrap();
        let claimed = accepted.recv().await.unwrap().claim().unwrap();
        far_write.shutdown().await.unwrap();
        assert!(accepted.recv().await.is_none());
        assert!(unclaimed.claim().is_none());
        drop((claimed, session));
        tracker.close();
        tracker.wait().await;
        let mut stray = Vec::new();
        far_read.read_to_end(&mut stray).await.unwrap();
        assert!(stray.is_empty(), "stray FIN bytes: {stray:?}");
    }

    #[tokio::test]
    async fn paused_receiver_non_empty_fined_streams_deliver_and_enforce_cap() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);

        // Receiver stays paused while 1024 short streams each send SYN + PSH("ok") + FIN,
        // followed by excess SYN(2051). Non-empty FINed streams must stay queued (bounded at 1024),
        // rejecting the 1025th SYN with FIN while preserving every stream's buffered payload.
        let mut wire = Vec::with_capacity(ACCEPT_BACKLOG * 26 + 8);
        for i in 0..ACCEPT_BACKLOG {
            let sid = 3 + 2 * u32::try_from(i).unwrap();
            wire.extend_from_slice(&frame(CMD_SYN, sid, &[]));
            wire.extend_from_slice(&frame(CMD_PSH, sid, b"ok"));
            wire.extend_from_slice(&frame(CMD_FIN, sid, &[]));
        }
        let excess_sid = 3 + 2 * u32::try_from(ACCEPT_BACKLOG).unwrap();
        wire.extend_from_slice(&frame(CMD_SYN, excess_sid, &[]));
        far_write.write_all(&wire).await.unwrap();

        let (cmd, sid) = tokio::time::timeout(Duration::from_secs(2), next_frame(&mut far_read))
            .await
            .expect("excess SYN past 1024 buffered FINed streams did not receive rejection FIN");
        assert_eq!(
            (cmd, sid),
            (CMD_FIN, excess_sid),
            "non-empty FINed stream was prematurely dropped or excess SYN was not rejected"
        );

        for i in 0..ACCEPT_BACKLOG {
            let expected_sid = 3 + 2 * u32::try_from(i).unwrap();
            let mut s = tokio::time::timeout(Duration::from_secs(2), accepted.recv())
                .await
                .expect("accept timed out draining buffered FINed streams")
                .expect("session ended before delivering all 1024 buffered streams");
            assert_eq!(s.write.shared.id, expected_sid);
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            assert_eq!(
                buf, b"ok",
                "buffered PSH payload on sid={expected_sid} was lost on peer FIN before accept"
            );
            drop(s);
        }

        drop((session, accepted));
        tracker.close();
        tracker.wait().await;
    }

    #[tokio::test]
    async fn claimed_stream_drop_write_error_closes_the_session() {
        use std::sync::atomic::AtomicBool;

        struct FailDropWrite {
            read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
            allow_writes: Arc<std::sync::atomic::AtomicUsize>,
            block: Arc<AtomicBool>,
            waker: Arc<Mutex<Option<Waker>>>,
        }
        impl AsyncRead for FailDropWrite {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.read).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for FailDropWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.block.load(Ordering::Acquire) {
                    *lock(&self.waker) = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                if self.allow_writes.load(Ordering::Acquire) > 0 {
                    self.allow_writes.fetch_sub(1, Ordering::AcqRel);
                    return Poll::Ready(Ok(buf.len()));
                }
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "write failed on drop",
                )))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Stream for FailDropWrite {
            concord_common::stream_policy!(default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, into_split);
        }

        // Case 1: synchronous SmuxWrite::drop hits ConnectionReset directly in poll_send.
        // Case 2: blocked first frame finishes (1 allowed write), then async fallback FIN hits
        //         ConnectionReset, so the task alone sees the error.
        for async_fallback in [false, true] {
            let (near, far) = duplex(1 << 16);
            let (near_read, _near_write) = tokio::io::split(near);
            let (_far_read, mut far_write) = tokio::io::split(far);
            let allow_writes = Arc::new(std::sync::atomic::AtomicUsize::new(usize::from(
                async_fallback,
            )));
            let block = Arc::new(AtomicBool::new(async_fallback));
            let waker: Arc<Mutex<Option<Waker>>> = Arc::default();
            let tracker = tokio_util::task::TaskTracker::new();
            let stop = tokio_util::sync::CancellationToken::new();
            let tasks = Tasks::current(tracker.clone(), stop.clone());
            let (session, mut accepted) = SmuxSession::server(
                Box::new(FailDropWrite {
                    read: near_read,
                    allow_writes,
                    block: block.clone(),
                    waker: waker.clone(),
                }),
                &tasks,
            );
            far_write.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
            let mut claimed = accepted.recv().await.unwrap().claim().unwrap();
            if async_fallback {
                // Park a half-written frame in FrameWriter so Drop takes the async fallback path.
                let mut write_fut = std::pin::pin!(claimed.write_all(b"x"));
                let _ = poll_fn(|cx| {
                    let _ = write_fut.as_mut().poll(cx);
                    Poll::Ready(())
                })
                .await;
            }
            drop(claimed);
            if async_fallback {
                // Let the async fallback task queue behind the parked frame before unblocking.
                tokio::task::yield_now().await;
                block.store(false, Ordering::Release);
                if let Some(w) = lock(&waker).take() {
                    w.wake();
                }
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while !session.is_closed() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("write error on claimed Drop did not close session");
            drop((session, accepted));
            tracker.close();
            tracker.wait().await;
        }
    }

    #[tokio::test]
    async fn an_owner_stop_during_the_drain_closes_the_connection() {
        let (near, mut far) = duplex(8);
        let stop = tokio_util::sync::CancellationToken::new();
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let session = SmuxSession::single(Box::new(near), &tasks);
        let stream = session.open().await.unwrap();
        // The far side reads nothing, so the drain cannot send its FIN.
        drop(session);
        tokio::task::yield_now().await;
        stop.cancel();
        tracker.close();
        tracker.wait().await;
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), far.read_to_end(&mut rest))
            .await
            .expect("the write half outlived its owner")
            .unwrap();
        drop(stream);
    }

    /// A connection that takes `budget` bytes, flushes once `flushes` is set, and keeps the
    /// waker of whoever polled it last.
    #[derive(Default)]
    struct Gate {
        budget: usize,
        flushes: bool,
        flushed: bool,
        waker: Option<Waker>,
    }

    struct Gated(Arc<Mutex<Gate>>);

    impl AsyncWrite for Gated {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut gate = lock(&self.0);
            let n = data.len().min(gate.budget);
            if n == 0 {
                gate.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            gate.budget -= n;
            gate.flushed = false;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut gate = lock(&self.0);
            if !gate.flushes {
                gate.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            gate.flushed = true;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct Task {
        wakes: Arc<Wakes>,
        waker: Waker,
    }

    impl Task {
        fn new() -> Self {
            let wakes = Arc::new(Wakes::default());
            Task {
                waker: Waker::from(wakes.clone()),
                wakes,
            }
        }

        fn cx(&self) -> Context<'_> {
            Context::from_waker(&self.waker)
        }

        fn woken(&self) -> usize {
            self.wakes.0.load(Ordering::Relaxed)
        }
    }

    /// A writer whose one frame is half written, its driver having polled first.
    fn stalled() -> (Arc<FrameWriter>, Arc<Mutex<Gate>>, Task) {
        let gate = Arc::new(Mutex::new(Gate {
            budget: 4,
            flushes: true,
            ..Gate::default()
        }));
        let writer = FrameWriter::new(Box::new(Gated(gate.clone())));
        let driver = Task::new();
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        let sent = Turn::new(writer.clone())
            .poll_send(&mut Context::from_waker(Waker::noop()), |out| {
                put_frame(out, CMD_PSH, 3, b"last")
            });
        assert!(matches!(sent, Poll::Ready(Ok(()))));
        (writer, gate, driver)
    }

    #[test]
    fn a_frame_the_driver_finishes_is_flushed_in_the_same_drive() {
        let (writer, gate, driver) = stalled();
        lock(&gate).budget = usize::MAX;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(lock(&gate).flushed);
    }

    #[test]
    fn a_flush_given_up_leaves_the_driver_to_be_woken() {
        let (writer, gate, driver) = stalled();
        let mut half = Turn::new(writer.clone());
        let stream = Task::new();
        assert!(half.poll_flush(&mut stream.cx()).is_pending());
        let before = driver.woken();
        lock(&gate).waker.take().unwrap().wake();
        assert!(driver.woken() > before);
    }

    #[test]
    fn a_waiting_flush_is_woken_when_the_driver_completes_it() {
        let (writer, gate, driver) = stalled();
        lock(&gate).budget = usize::MAX;
        lock(&gate).flushes = false;
        let mut half = Turn::new(writer.clone());
        let stream = Task::new();
        assert!(half.poll_flush(&mut stream.cx()).is_pending());
        lock(&gate).flushes = true;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(stream.woken() > 0);
    }

    #[test]
    fn closing_the_writer_wakes_a_waiting_flush() {
        let (writer, _gate, _driver) = stalled();
        let mut half = Turn::new(writer.clone());
        let stream = Task::new();
        assert!(half.poll_flush(&mut stream.cx()).is_pending());
        writer.close();
        assert!(stream.woken() > 0);
    }

    #[test]
    fn the_head_is_woken_though_the_connections_last_poller_is_gone() {
        let (writer, gate, _driver) = stalled();
        let (head, last) = (Task::new(), Task::new());
        let mut first = Turn::new(writer.clone());
        assert!(first.poll_send(&mut head.cx(), |_| {}).is_pending());
        let mut second = Turn::new(writer);
        assert!(second.poll_send(&mut last.cx(), |_| {}).is_pending());
        drop(second);
        let before = head.woken();
        lock(&gate).waker.take().unwrap().wake();
        assert!(head.woken() > before);
    }

    #[tokio::test]
    async fn fin_tasks_are_bounded_and_one_more_ends_the_session() {
        let (near, far) = duplex(8);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);
        // The far side reads nothing: one FIN fills it, the writer holds a second, and every
        // later one waits in a task.
        for i in 0..MAX_FIN_TASKS + 3 {
            assert!(!session.is_closed(), "ended at stream {i}");
            let sid = 3 + 2 * u32::try_from(i).unwrap();
            far_write
                .write_all(&frame(CMD_SYN, sid, &[]))
                .await
                .unwrap();
            drop(accepted.recv().await.unwrap().claim().unwrap());
            assert!(tracker.len() <= 2 + MAX_FIN_TASKS, "at stream {i}");
        }
        assert!(session.is_closed());
        drop((session, accepted));
        tracker.close();
        tracker.wait().await;
    }

    #[test]
    fn a_fin_is_flushed_though_a_cancelled_writer_waits_behind_it() {
        for flushes_at_once in [true, false] {
            let (writer, gate, driver) = stalled();
            let fin = |out: &mut Vec<u8>| put_frame(out, CMD_FIN, 3, &[]);
            let task = Task::new();
            let mut closing = Turn::new(writer.clone());
            let mut cancelled = Turn::new(writer.clone());
            assert!(closing.poll_send(&mut task.cx(), fin).is_pending());
            assert!(cancelled.poll_send(&mut task.cx(), |_| {}).is_pending());
            lock(&gate).budget = usize::MAX;
            lock(&gate).flushes = flushes_at_once;
            let sent = closing.poll_send(&mut task.cx(), fin);
            assert!(matches!(sent, Poll::Ready(Ok(()))));
            if !flushes_at_once {
                assert!(cancelled.poll_send(&mut task.cx(), |_| {}).is_pending());
                lock(&gate).flushes = true;
                let before = driver.woken();
                lock(&gate).waker.take().unwrap().wake();
                assert!(driver.woken() > before);
                assert!(writer.poll_drive(&mut driver.cx()).is_pending());
            }
            assert!(lock(&gate).flushed);
        }
    }

    #[tokio::test]
    async fn a_writer_that_gave_up_holds_fins_up_to_the_task_bound() {
        let (near, far) = duplex(8);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);
        let mut streams = Vec::new();
        for sid in [3, 5] {
            far_write
                .write_all(&frame(CMD_SYN, sid, &[]))
                .await
                .unwrap();
            streams.push(accepted.recv().await.unwrap().claim().unwrap());
        }
        // The second write is given up while it waits and keeps the head of the line.
        streams[0].write_all(&[1; 100]).await.unwrap();
        let queued = Pin::new(&mut streams[1]).poll_write(&mut Task::new().cx(), b"never");
        assert!(queued.is_pending());
        let waiting = tracker.len();
        // Streams dropped unclaimed until they fill the unclaimed bound, then refused ones.
        for i in 0..MAX_FIN_TASKS {
            let sid = 7 + 2 * u32::try_from(i).unwrap();
            far_write
                .write_all(&frame(CMD_SYN, sid, &[]))
                .await
                .unwrap();
            if i < ACCEPT_BACKLOG {
                drop(accepted.recv().await.unwrap());
            }
            while tracker.len() < waiting + i + 1 {
                tokio::task::yield_now().await;
            }
        }
        // The connection takes the frame in progress and then nothing.
        assert_eq!(read_frame(&mut far_read).await, (CMD_PSH, 3, vec![1; 100]));
        let next = tokio::time::timeout(Duration::from_millis(50), far_read.read_u8());
        assert!(next.await.is_err(), "a FIN passed the writer at the head");
        assert!(!session.is_closed());
        let past = 7 + 2 * u32::try_from(MAX_FIN_TASKS).unwrap();
        far_write
            .write_all(&frame(CMD_SYN, past, &[]))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !session.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("one FIN past the bound did not end the session");
        drop((streams, session, accepted));
        tracker.close();
        tracker.wait().await;
    }

    /// Writes on its stream the moment the stream's reader is woken.
    struct WriteOnWake {
        stream: Mutex<SmuxWrite>,
        wrote: Mutex<Option<bool>>,
    }

    impl Wake for WriteOnWake {
        fn wake(self: Arc<Self>) {
            let mut cx = Context::from_waker(Waker::noop());
            let wrote = Pin::new(&mut *lock(&self.stream)).poll_write(&mut cx, b"late");
            *lock(&self.wrote) = Some(matches!(wrote, Poll::Ready(Ok(_))));
        }
    }

    #[tokio::test]
    async fn no_write_succeeds_once_a_reader_has_seen_the_session_close() {
        for dropped in [false, true] {
            let (near, mut far) = duplex(1 << 16);
            let tasks = Tasks::current(Default::default(), Default::default());
            let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);
            far.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
            let SmuxStream { mut read, write } = accepted.recv().await.unwrap();
            let woken = Arc::new(WriteOnWake {
                stream: Mutex::new(write),
                wrote: Mutex::new(None),
            });
            let waker = Waker::from(woken.clone());
            let mut buf = [0; 1];
            let pending = Pin::new(&mut read).poll_read(
                &mut Context::from_waker(&waker),
                &mut ReadBuf::new(&mut buf),
            );
            assert!(pending.is_pending());
            if dropped {
                drop(session);
            } else {
                session.close();
            }
            assert_eq!(*lock(&woken.wrote), Some(false), "dropped: {dropped}");
        }
    }

    #[tokio::test]
    async fn an_open_given_up_before_its_syn_is_taken_sends_nothing() {
        let (near, mut far) = duplex(8);
        let tasks = Tasks::current(Default::default(), Default::default());
        let session = SmuxSession::new(Box::new(near), &tasks);
        let mut first = session.open().await.unwrap();
        // The far side reads nothing yet, so this frame stays half written.
        first.write_all(&[1; 100]).await.unwrap();
        let waker = Task::new();
        assert!(session.open().poll_unpin(&mut waker.cx()).is_pending());
        assert_eq!(session.streams(), 1);
        for want in [(CMD_SYN, 3, vec![]), (CMD_PSH, 3, vec![1; 100])] {
            assert_eq!(read_frame(&mut far).await, want);
        }
        let _third = session.open().await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut far));
        assert_eq!(next.await.unwrap(), (CMD_SYN, 7, vec![]));
    }

    #[test]
    fn a_write_half_waits_for_its_flush_with_only_its_last_task() {
        let (writer, _gate, _driver) = stalled();
        let mut half = Turn::new(writer.clone());
        let tasks = [Task::new(), Task::new(), Task::new()];
        for task in &tasks {
            assert!(half.poll_flush(&mut task.cx()).is_pending());
        }
        let mut gone = Turn::new(writer.clone());
        let left = Task::new();
        assert!(gone.poll_flush(&mut left.cx()).is_pending());
        drop(gone);
        writer.close();
        let woken = tasks.each_ref().map(Task::woken);
        assert_eq!((woken, left.woken()), ([0, 0, 1], 0));
    }
}
