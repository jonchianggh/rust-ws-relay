//! Server side of Mux.Cool, the v2ray multiplexing protocol that
//! `v2ray-plugin` (and mihomo's built-in v2ray-plugin, where `mux` defaults
//! to on) puts between the WebSocket and the Shadowsocks stream.
//!
//! Every frame is
//!
//! ```text
//! meta_len(2 BE) | id(2) | status(1) | option(1) | [New: network(1) port(2) addr...] | [option&1: data_len(2 BE) | data]
//! ```
//!
//! with status New=1, Keep=2, End=3, KeepAlive=4 and option bits Data=1,
//! Error=2. Each sub-session carries one ordinary Shadowsocks stream; the
//! destination in a New frame is only a placeholder (mihomo sends TCP to
//! 127.0.0.1:0, v2ray-plugin its local forward target), because the real
//! target lives inside the encrypted Shadowsocks header. So the relay ignores
//! it and hands each session's bytes to the normal Shadowsocks handler.
//!
//! Replies go out as `Keep` frames with a 4-byte metadata block (mihomo's
//! minimal client does not skip extra metadata), and `End` when the session's
//! handler finishes.

use crate::relay::Activity;
use bytes::{BufMut, Bytes, BytesMut};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, WriteHalf,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::debug;

pub const STATUS_NEW: u8 = 0x01;
pub const STATUS_KEEP: u8 = 0x02;
pub const STATUS_END: u8 = 0x03;
pub const STATUS_KEEPALIVE: u8 = 0x04;
pub const OPT_DATA: u8 = 0x01;
pub const OPT_ERROR: u8 = 0x02;
pub const NET_TCP: u8 = 0x01;
pub const NET_UDP: u8 = 0x02;

/// Largest metadata block accepted (mihomo and v2ray use the same bound).
pub const MAX_META: usize = 512;
/// Smallest metadata block of a New frame: id, status, option, network,
/// port, address type, and at least one address byte.
const MIN_NEW_META: usize = 8;
/// Concurrent sub-sessions allowed on one WebSocket connection.
pub const MAX_SESSIONS: usize = 64;
/// In-memory buffer between the demuxer and each session's handler.
const SESSION_BUF: usize = 64 * 1024;
/// Largest payload put in one outgoing frame.
const MAX_OUT_CHUNK: usize = 16 * 1024;

/// Bytes read before deciding between Mux.Cool and a bare Shadowsocks stream.
/// Every Shadowsocks stream starts with a salt of at least 16 bytes, so
/// reading this many never blocks a plain client.
pub const SNIFF_LEN: usize = 7;

/// Does this connection start with a Mux.Cool `New` frame?
///
/// A Shadowsocks stream starts with a random salt; matching all of these
/// fields by chance has odds of roughly one in a billion.
pub fn looks_like_mux(head: &[u8; SNIFF_LEN]) -> bool {
    let meta_len = u16::from_be_bytes([head[0], head[1]]) as usize;
    (MIN_NEW_META..=MAX_META).contains(&meta_len)
        && head[4] == STATUS_NEW
        && head[5] & !(OPT_DATA | OPT_ERROR) == 0
        && (head[6] == NET_TCP || head[6] == NET_UDP)
}

/// One parsed frame.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub id: u16,
    pub status: u8,
    pub option: u8,
    /// Network byte of a New frame (TCP or UDP); 0 for other statuses.
    pub network: u8,
    pub data: Option<Vec<u8>>,
}

/// Read one frame; `Ok(None)` on a clean EOF between frames.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Frame>> {
    let mut len = [0u8; 2];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let meta_len = u16::from_be_bytes(len) as usize;
    if !(4..=MAX_META).contains(&meta_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mux: bad metadata length",
        ));
    }
    let mut meta = [0u8; MAX_META];
    let meta = &mut meta[..meta_len];
    r.read_exact(meta).await?;
    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    if !(STATUS_NEW..=STATUS_KEEPALIVE).contains(&status) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mux: bad status",
        ));
    }
    let network = if status == STATUS_NEW {
        if meta_len < 5 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mux: short New frame",
            ));
        }
        meta[4]
    } else {
        0
    };
    let data = if option & OPT_DATA != 0 {
        let n = r.read_u16().await? as usize;
        let mut buf = vec![0u8; n];
        r.read_exact(&mut buf).await?;
        Some(buf)
    } else {
        None
    };
    Ok(Some(Frame {
        id,
        status,
        option,
        network,
        data,
    }))
}

/// A `Keep` frame carrying `data` for session `id`.
pub fn keep_frame(id: u16, data: &[u8]) -> Bytes {
    debug_assert!(data.len() <= u16::MAX as usize);
    let mut b = BytesMut::with_capacity(8 + data.len());
    b.put_u16(4);
    b.put_u16(id);
    b.put_u8(STATUS_KEEP);
    b.put_u8(OPT_DATA);
    b.put_u16(data.len() as u16);
    b.put_slice(data);
    b.freeze()
}

/// An `End` frame for session `id`, optionally flagged as an error.
pub fn end_frame(id: u16, error: bool) -> Bytes {
    let opt = if error { OPT_ERROR } else { 0 };
    let mut b = BytesMut::with_capacity(6);
    b.put_u16(4);
    b.put_u16(id);
    b.put_u8(STATUS_END);
    b.put_u8(opt);
    b.freeze()
}

struct Session {
    to_handler: WriteHalf<DuplexStream>,
    done: Arc<AtomicBool>,
}

/// Demultiplex a Mux.Cool connection, running `handler` on each TCP
/// sub-session's byte stream. Returns when the client closes the connection,
/// sends a malformed frame, or the connection idles for `idle_secs`.
pub async fn serve<S, H, F>(stream: S, idle_secs: u64, handler: H) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    H: Fn(DuplexStream) -> F,
    F: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    let act = Activity::new();
    // Session tasks are aborted when this function returns.
    let mut tasks = JoinSet::new();

    let reader = async {
        let mut sessions: HashMap<u16, Session> = HashMap::new();
        while let Some(frame) = read_frame(&mut rd).await? {
            act.touch();
            let id = frame.id;
            match frame.status {
                STATUS_NEW => {
                    if let Some(mut old) = sessions.remove(&id) {
                        old.to_handler.shutdown().await.ok();
                    }
                    if frame.network != NET_TCP {
                        debug!(id, network = frame.network, "mux: non-TCP session refused");
                        let _ = tx.send(end_frame(id, true)).await;
                        continue;
                    }
                    if sessions.len() >= MAX_SESSIONS {
                        sessions.retain(|_, s| !s.done.load(Ordering::Relaxed));
                    }
                    if sessions.len() >= MAX_SESSIONS {
                        debug!(id, "mux: too many sessions");
                        let _ = tx.send(end_frame(id, true)).await;
                        continue;
                    }
                    let (near, far) = tokio::io::duplex(SESSION_BUF);
                    let (near_r, near_w) = tokio::io::split(near);
                    let done = Arc::new(AtomicBool::new(false));
                    let work = handler(far);
                    let (tx2, done2) = (tx.clone(), done.clone());
                    tasks.spawn(async move {
                        let (r, _) = tokio::join!(work, pump(near_r, id, tx2));
                        done2.store(true, Ordering::Relaxed);
                        if let Err(e) = r {
                            debug!(id, error = %e, "mux session ended");
                        }
                    });
                    let mut s = Session {
                        to_handler: near_w,
                        done,
                    };
                    if let Some(d) = frame.data.filter(|d| !d.is_empty()) {
                        if s.to_handler.write_all(&d).await.is_err() {
                            continue;
                        }
                    }
                    sessions.insert(id, s);
                }
                STATUS_KEEP => {
                    let Some(d) = frame.data.filter(|d| !d.is_empty()) else {
                        continue;
                    };
                    match sessions.get_mut(&id) {
                        Some(s) => {
                            if s.to_handler.write_all(&d).await.is_err() {
                                // Handler already gone; its pump sends End.
                                sessions.remove(&id);
                            }
                        }
                        None => {
                            let _ = tx.send(end_frame(id, false)).await;
                        }
                    }
                }
                STATUS_END => {
                    if let Some(mut s) = sessions.remove(&id) {
                        if let Some(d) = frame.data.filter(|d| !d.is_empty()) {
                            let _ = s.to_handler.write_all(&d).await;
                        }
                        // Half-close: the handler sees EOF from the client but
                        // may still send its remaining reply.
                        s.to_handler.shutdown().await.ok();
                    }
                }
                _ => {} // KeepAlive: activity only; any data is discarded.
            }
        }
        Ok::<(), anyhow::Error>(())
    };

    let writer = async {
        while let Some(f) = rx.recv().await {
            wr.write_all(&f).await?;
            // The WebSocket sink buffers until flushed.
            wr.flush().await?;
            act.touch();
        }
        Ok::<(), anyhow::Error>(())
    };

    let r = tokio::select! {
        r = reader => r,
        r = writer => r,
        _ = act.watchdog(idle_secs) => Err(anyhow::anyhow!("mux idle timeout")),
    };
    // Best effort: push out anything already queued (e.g. final End frames).
    while let Ok(f) = rx.try_recv() {
        if wr.write_all(&f).await.is_err() {
            break;
        }
    }
    wr.flush().await.ok();
    wr.shutdown().await.ok();
    tasks.shutdown().await;
    r
}

/// Forward a session handler's output to the client as Keep frames, then End.
async fn pump<R: AsyncRead + Unpin>(mut from_handler: R, id: u16, tx: mpsc::Sender<Bytes>) {
    let mut buf = vec![0u8; MAX_OUT_CHUNK];
    loop {
        match from_handler.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx.send(keep_frame(id, &buf[..n])).await.is_err() {
                    return;
                }
            }
        }
    }
    let _ = tx.send(end_frame(id, false)).await;
}

/// A stream that replays bytes already read (for protocol sniffing) before
/// reading from the inner stream. Writes pass straight through.
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The exact New frame mihomo's v2ray-plugin writes (TCP to 127.0.0.1:0),
    /// followed by its first Keep+Data frame.
    fn mihomo_new(id: u16) -> Vec<u8> {
        let mut v = vec![0x00, 0x0c];
        v.extend_from_slice(&id.to_be_bytes());
        v.extend_from_slice(&[STATUS_NEW, 0x00, NET_TCP, 0x00, 0x00, 0x01, 127, 0, 0, 1]);
        v
    }

    fn client_keep(id: u16, data: &[u8]) -> Vec<u8> {
        keep_frame(id, data).to_vec()
    }

    fn client_end(id: u16) -> Vec<u8> {
        end_frame(id, false).to_vec()
    }

    #[test]
    fn sniff_detects_mihomo() {
        let f = mihomo_new(0);
        let head: [u8; SNIFF_LEN] = f[..SNIFF_LEN].try_into().unwrap();
        assert!(looks_like_mux(&head));
    }

    #[test]
    fn sniff_rejects_random_salts() {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut hits = 0;
        for _ in 0..200_000 {
            let mut head = [0u8; SNIFF_LEN];
            rng.fill_bytes(&mut head);
            if looks_like_mux(&head) {
                hits += 1;
            }
        }
        assert_eq!(hits, 0);
    }

    #[test]
    fn sniff_rejects_non_new_first_frame() {
        let f = client_keep(0, b"hello");
        let head: [u8; SNIFF_LEN] = f[..SNIFF_LEN].try_into().unwrap();
        assert!(!looks_like_mux(&head));
    }

    #[tokio::test]
    async fn parses_frames() {
        let mut bytes = mihomo_new(7);
        bytes.extend(client_keep(7, b"abc"));
        bytes.extend(client_end(7));
        let mut r = &bytes[..];
        let f = read_frame(&mut r).await.unwrap().unwrap();
        assert_eq!(
            (f.id, f.status, f.network, f.data),
            (7, STATUS_NEW, NET_TCP, None)
        );
        let f = read_frame(&mut r).await.unwrap().unwrap();
        assert_eq!(
            (f.status, f.data.as_deref()),
            (STATUS_KEEP, Some(&b"abc"[..]))
        );
        let f = read_frame(&mut r).await.unwrap().unwrap();
        assert_eq!(f.status, STATUS_END);
        assert!(read_frame(&mut r).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rejects_oversized_metadata() {
        let bytes = [0x02u8, 0x01, 0, 0, 1, 0, 1];
        let mut r = &bytes[..];
        assert!(read_frame(&mut r).await.is_err());
        let bytes = [0x00u8, 0x02, 0, 0];
        let mut r = &bytes[..];
        assert!(read_frame(&mut r).await.is_err());
    }

    #[tokio::test]
    async fn prefixed_replays_head() {
        let mut p = Prefixed::new(b"ab".to_vec(), &b"cd"[..]);
        let mut out = String::new();
        p.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "abcd");
    }

    /// Echo handler: whatever a session sends comes back, uppercased.
    async fn echo(mut s: DuplexStream) -> anyhow::Result<()> {
        let mut buf = vec![0u8; 1024];
        loop {
            let n = s.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            buf[..n].make_ascii_uppercase();
            s.write_all(&buf[..n]).await?;
        }
        s.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn demuxes_concurrent_sessions() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(serve(server, 30, echo));
        let (mut cr, mut cw) = tokio::io::split(client);

        // Two sessions, interleaved, with a KeepAlive in between; the New
        // frame of session 2 carries data itself (as v2ray does).
        let mut out = mihomo_new(1);
        out.extend(client_keep(1, b"one"));
        let mut new2 = mihomo_new(2);
        new2[5] = OPT_DATA;
        new2.extend_from_slice(&3u16.to_be_bytes());
        new2.extend_from_slice(b"two");
        out.extend(new2);
        out.extend_from_slice(&[0, 4, 0, 0, STATUS_KEEPALIVE, 0]);
        out.extend(client_keep(1, b"-more"));
        out.extend(client_end(2));
        cw.write_all(&out).await.unwrap();

        let mut got: HashMap<u16, Vec<u8>> = HashMap::new();
        let mut ended = Vec::new();
        while ended.is_empty() || got.get(&1).map(|v| v.len()) != Some(8) {
            let f = read_frame(&mut cr).await.unwrap().unwrap();
            match f.status {
                STATUS_KEEP => got.entry(f.id).or_default().extend(f.data.unwrap()),
                STATUS_END => ended.push(f.id),
                s => panic!("unexpected status {s}"),
            }
        }
        assert_eq!(got[&1], b"ONE-MORE");
        assert_eq!(got[&2], b"TWO");
        assert_eq!(ended, vec![2]);

        // Closing session 1 ends it; closing the connection ends serve().
        cw.write_all(&client_end(1)).await.unwrap();
        let f = read_frame(&mut cr).await.unwrap().unwrap();
        assert_eq!((f.id, f.status), (1, STATUS_END));
        cw.shutdown().await.unwrap();
        drop(cw);
        srv.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn refuses_udp_and_unknown_sessions() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(serve(server, 30, echo));
        let (mut cr, mut cw) = tokio::io::split(client);
        let mut udp = mihomo_new(5);
        udp[6] = NET_UDP;
        cw.write_all(&udp).await.unwrap();
        let f = read_frame(&mut cr).await.unwrap().unwrap();
        assert_eq!((f.id, f.status, f.option), (5, STATUS_END, OPT_ERROR));
        cw.write_all(&client_keep(9, b"x")).await.unwrap();
        let f = read_frame(&mut cr).await.unwrap().unwrap();
        assert_eq!((f.id, f.status), (9, STATUS_END));
        cw.shutdown().await.unwrap();
        srv.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn malformed_frame_ends_connection() {
        let (client, server) = tokio::io::duplex(1024);
        let srv = tokio::spawn(serve(server, 30, echo));
        let (_cr, mut cw) = tokio::io::split(client);
        cw.write_all(&[0xff, 0xff, 0, 0]).await.unwrap();
        assert!(srv.await.unwrap().is_err());
    }
}
