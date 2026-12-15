use std::fmt::Debug;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::{Sink, SinkExt, StreamExt};
use http_body_util::combinators::BoxBody;
use hyper::body::Bytes;
use hyper::header::{CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, UPGRADE};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedSemaphorePermit;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::{tungstenite, WebSocketStream};
use tracing::{debug, error, instrument};

use crate::metrics::MetricsService;
use crate::ohttp_relay::address::AddressPolicy;
use crate::ohttp_relay::bootstrap::{run_tunnel_within, TunnelGuard, TunnelLimits};
use crate::ohttp_relay::empty;
use crate::ohttp_relay::error::Error;
use crate::ohttp_relay::gateway_uri::GatewayUri;

/// Largest TLS record on the wire: a 5 byte header and a TLS 1.2 ciphertext
/// fragment of at most 2^14 + 2048 bytes (RFC 5246, section 6.2.3). TLS 1.3
/// records are smaller, at most 2^14 + 256 bytes of ciphertext (RFC 8446,
/// section 5.2).
const MAX_TLS_RECORD_SIZE: usize = 5 + (1 << 14) + 2048;

/// Largest WebSocket message, and frame, a bootstrap tunnel accepts from a
/// client.
///
/// The tunnel carries a TLS handshake and one small key fetch, written as one
/// binary message per TLS record by a client that frames each write. Room for
/// three records of the largest size lets a client that coalesces a few records
/// into one message through, while a message or frame announcing more is
/// refused before its payload is read or assembled, and ends the tunnel.
const MAX_MESSAGE_SIZE: usize = 64 * 1024;
const _: () = assert!(MAX_MESSAGE_SIZE >= 3 * MAX_TLS_RECORD_SIZE);

/// How much tungstenite reads from the client at once, and the read buffer it
/// allocates up front for every tunnel: the size of a TLS plaintext fragment.
const READ_BUFFER_SIZE: usize = 16 * 1024;

/// The WebSocket configuration of a bootstrap tunnel's server side.
///
/// Together with [`WsIo`], which holds at most one message and reads the next
/// only once the gateway has taken all of it, this limits the payload one
/// tunnel holds while its gateway does not read. From the client, that is
/// either one message waiting for the gateway, or one message being
/// assembled and the frame being read into it, each of at most
/// [`MAX_MESSAGE_SIZE`], and what tungstenite read past them. Toward the
/// client, it is one written chunk, sent as soon as it is queued. These are
/// limits on payload, not on allocated memory: tungstenite's frame buffer and
/// message collector can reserve more capacity than they hold.
fn websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(READ_BUFFER_SIZE)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_MESSAGE_SIZE)
        .max_message_size(Some(MAX_MESSAGE_SIZE))
        .max_frame_size(Some(MAX_MESSAGE_SIZE))
}

/// Take over an upgraded connection as the server side of a bootstrap
/// tunnel's WebSocket.
async fn accept_websocket<S>(io: S) -> WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    WebSocketStream::from_raw_socket(
        io,
        tungstenite::protocol::Role::Server,
        Some(websocket_config()),
    )
    .await
}

/// Check if the request is a WebSocket upgrade request.
///
/// This is done manually to support generic body types.
/// When bootstrapping moves to axum, this can be replaced with
/// `axum::extract::ws::WebSocketUpgrade`.
pub(crate) fn is_websocket_request<B>(req: &Request<B>) -> bool {
    let dominated_by_upgrade = req
        .headers()
        .get(CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("upgrade"))
        .unwrap_or(false);

    let upgrade_to_websocket = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    dominated_by_upgrade && upgrade_to_websocket && req.headers().contains_key(SEC_WEBSOCKET_KEY)
}

/// Upgrade the request to a WebSocket connection and proxy to the gateway.
///
/// This performs the WebSocket handshake to support generic body types.
/// When bootstrapping moves to axum, this can be replaced with
/// `axum::extract::ws::WebSocketUpgrade`.
#[instrument(skip(limits, metrics))]
pub(crate) async fn try_upgrade<B>(
    req: Request<B>,
    gateway_origin: GatewayUri,
    address_policy: AddressPolicy,
    limits: &TunnelLimits,
    metrics: &MetricsService,
) -> Result<Response<BoxBody<Bytes, hyper::Error>>, Error>
where
    B: Send + Debug + 'static,
{
    // Reject before doing any work when the tunnel budget is exhausted, so a
    // flood of bootstrap requests cannot pin an unbounded number of file
    // descriptors.
    let permit = match limits.semaphore.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            metrics.record_tunnel_shed();
            return Err(Error::Unavailable(limits.timeout));
        }
    };

    let key = req
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .ok_or_else(|| Error::BadRequest("Missing Sec-WebSocket-Key header".to_string()))?
        .to_str()
        .map_err(|_| Error::BadRequest("Invalid Sec-WebSocket-Key header".to_string()))?
        .to_string();

    let accept_key = derive_accept_key(key.as_bytes());

    let timeout = limits.timeout;
    let guard = TunnelGuard::open(metrics.clone());
    tokio::spawn(async move {
        let _guard = guard;
        match run_tunnel_within(
            timeout,
            serve_after_upgrade(req, gateway_origin, address_policy, permit),
        )
        .await
        {
            Some(Ok(())) => {}
            Some(Err(e)) => error!("Error in websocket connection: {e}"),
            None => debug!("websocket tunnel exceeded {timeout:?}, closing"),
        }
    });

    let res = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, "websocket")
        .header(CONNECTION, "Upgrade")
        .header(SEC_WEBSOCKET_ACCEPT, accept_key)
        .body(empty())
        .map_err(|e| Error::InternalServerError(Box::new(e)))?;

    Ok(res)
}

async fn serve_after_upgrade<B>(
    req: Request<B>,
    gateway_origin: GatewayUri,
    address_policy: AddressPolicy,
    permit: OwnedSemaphorePermit,
) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>>
where
    B: Send + Debug + 'static,
{
    // Hold the permit for the entire tunnel lifecycle: DNS, HTTP upgrade,
    // outbound connect, and byte proxying.
    let _permit = permit;
    let gateway_addr = gateway_origin.resolve(address_policy).await?;
    let upgraded = hyper::upgrade::on(req).await?;
    let ws_stream = accept_websocket(TokioIo::new(upgraded)).await;
    serve_websocket(ws_stream, gateway_addr).await
}

/// Stream WebSocket frames from the client to the gateway server's TCP socket and vice versa.
#[instrument(skip(ws_stream))]
async fn serve_websocket<S>(
    ws_stream: WebSocketStream<S>,
    gateway_addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tcp_stream = tokio::net::TcpStream::connect(gateway_addr).await?;
    let mut ws_io = WsIo::new(ws_stream);
    tokio::io::copy_bidirectional(&mut ws_io, &mut tcp_stream).await?;
    Ok(())
}

/// A WebSocket carrying a byte stream, one binary message per write.
///
/// Reading holds at most one received message: the next message is read from
/// the WebSocket only once every byte of the last has been read out, so a
/// reader that stops reading stops the WebSocket being read too.
pub struct WsIo<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    ws_stream: WebSocketStream<S>,
    /// The unread rest of the last binary message received.
    read_buffer: Bytes,
}

impl<S> WsIo<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(ws_stream: WebSocketStream<S>) -> Self {
        WsIo { ws_stream, read_buffer: Bytes::new() }
    }
}

impl<S> AsyncRead for WsIo<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let self_mut = self.get_mut();

        // If the read buffer has data, use it first, and read no further
        // message until it is empty.
        if !self_mut.read_buffer.is_empty() {
            read_out(&mut self_mut.read_buffer, buf);
            return Poll::Ready(Ok(()));
        }
        // Otherwise, try to read a new frame.
        match self_mut.ws_stream.poll_next_unpin(cx) {
            Poll::Ready(Some(Ok(message))) => match message {
                Message::Binary(data) => {
                    // Keep the message itself rather than a copy of it.
                    self_mut.read_buffer = data;
                    read_out(&mut self_mut.read_buffer, buf);
                    Poll::Ready(Ok(()))
                }
                Message::Ping(data) => start_send(&mut self_mut.ws_stream, Message::Pong(data)),
                Message::Pong(_) => {
                    // Usually, no action is needed on pong messages
                    Poll::Pending
                }
                Message::Close(_) => start_send(&mut self_mut.ws_stream, Message::Close(None)),
                _ => Poll::Pending,
            },
            Poll::Ready(None) => {
                // No more messages will be received because the WebSocket stream is closed.
                // If there's no data left in the read buffer, we signify EOF by returning Ok.
                if self_mut.read_buffer.is_empty() {
                    Poll::Ready(Ok(())) // Signify EOF
                } else {
                    // If there's still data left in the buffer, we need to return that first.
                    // This ensures that the caller can consume all remaining data before receiving EOF.
                    read_out(&mut self_mut.read_buffer, buf);
                    Poll::Ready(Ok(()))
                }
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(map_ws_error(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S> AsyncWrite for WsIo<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        let self_mut = self.get_mut();
        match Pin::new(&mut self_mut.ws_stream).poll_ready(cx) {
            Poll::Ready(Ok(())) =>
                start_send(&mut self_mut.ws_stream, Message::Binary(data.to_vec().into()))
                    .map(|r| r.map(|_| data.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(map_ws_error(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.get_mut().ws_stream).poll_flush(cx).map_err(map_ws_error)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.get_mut().ws_stream).poll_close(cx).map_err(map_ws_error)
    }
}

/// Move as much of `data` into `buf` as fits.
fn read_out(data: &mut Bytes, buf: &mut ReadBuf<'_>) {
    let len = std::cmp::min(buf.remaining(), data.len());
    buf.put_slice(&data.split_to(len));
}

fn start_send(
    ws_stream: &mut WebSocketStream<impl AsyncRead + AsyncWrite + Unpin>,
    data: Message,
) -> Poll<Result<(), io::Error>> {
    Poll::Ready(ws_stream.start_send_unpin(data).map_err(map_ws_error))
}

fn map_ws_error(e: tungstenite::Error) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, format!("Tungstenite error: {}", e))
}

#[cfg(test)]
mod tests {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use futures::SinkExt;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
    use tokio_tungstenite::tungstenite::protocol::frame::Frame;
    use tokio_tungstenite::tungstenite::protocol::{Message, Role};
    use tokio_tungstenite::WebSocketStream;

    use super::{accept_websocket, serve_websocket, WsIo, MAX_MESSAGE_SIZE, READ_BUFFER_SIZE};

    /// Heap allocated, and not yet freed, while this thread polls a
    /// [`Tracked`] future, and the most it reached.
    #[derive(Clone, Copy, Default)]
    struct Heap {
        tracking: bool,
        live: isize,
        peak: isize,
    }

    thread_local! {
        static HEAP: Cell<Heap> = const {
            Cell::new(Heap { tracking: false, live: 0, peak: 0 })
        };
    }

    fn record(delta: isize) {
        let _ = HEAP.try_with(|heap| {
            let mut h = heap.get();
            if h.tracking {
                h.live += delta;
                h.peak = h.peak.max(h.live);
                heap.set(h);
            }
        });
    }

    /// The system allocator, counting into [`HEAP`].
    struct TrackingAllocator;

    #[global_allocator]
    static ALLOCATOR: TrackingAllocator = TrackingAllocator;

    unsafe impl GlobalAlloc for TrackingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                record(layout.size() as isize);
            }
            ptr
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc_zeroed(layout) };
            if !ptr.is_null() {
                record(layout.size() as isize);
            }
            ptr
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) };
            record(-(layout.size() as isize));
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let new = unsafe { System.realloc(ptr, layout, new_size) };
            if !new.is_null() {
                record(new_size as isize - layout.size() as isize);
            }
            new
        }
    }

    /// A future whose polls count into [`HEAP`]: what it holds of the heap is
    /// what it allocated and did not free. Run it on a current thread runtime,
    /// so every poll happens on the thread that reads [`HEAP`].
    struct Tracked<F>(Pin<Box<F>>);

    impl<F: Future> Future for Tracked<F> {
        type Output = F::Output;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
            HEAP.with(|heap| heap.set(Heap { tracking: true, ..heap.get() }));
            let res = self.0.as_mut().poll(cx);
            HEAP.with(|heap| heap.set(Heap { tracking: false, ..heap.get() }));
            res
        }
    }

    /// Counts the bytes read through it.
    struct CountingReader<S> {
        inner: S,
        read: Arc<AtomicUsize>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for CountingReader<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let res = Pin::new(&mut self.inner).poll_read(cx, buf);
            self.read.fetch_add(buf.filled().len() - before, Ordering::SeqCst);
            res
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for CountingReader<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, data)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// A gateway that takes `capacity` bytes, then refuses every further
    /// write and notes that it did, and never sends anything.
    struct StalledGateway {
        capacity: usize,
        accepted: Arc<AtomicUsize>,
        refused: Arc<AtomicBool>,
    }

    impl AsyncRead for StalledGateway {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for StalledGateway {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let room = self.capacity - self.accepted.load(Ordering::SeqCst);
            if room == 0 {
                self.refused.store(true, Ordering::SeqCst);
                return Poll::Pending;
            }
            let n = room.min(data.len());
            self.accepted.fetch_add(n, Ordering::SeqCst);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Run a bootstrap tunnel to a local gateway with `client` on its client
    /// side, and return how the tunnel ended and what the gateway got.
    async fn tunnel_with<C, F>(client: C) -> (io::Result<()>, Vec<u8>)
    where
        C: FnOnce(DuplexStream) -> F,
        F: Future<Output = ()> + Send + 'static,
    {
        let gateway = TcpListener::bind("127.0.0.1:0").await.expect("bind gateway");
        let gateway_addr = gateway.local_addr().expect("gateway address");
        let (client_io, relay_io) = tokio::io::duplex(4 * MAX_MESSAGE_SIZE);

        let relay = tokio::spawn(async move {
            serve_websocket(accept_websocket(relay_io).await, gateway_addr)
                .await
                .map_err(|e| io::Error::other(e.to_string()))
        });
        let client = tokio::spawn(client(client_io));

        let (mut stream, _) = gateway.accept().await.expect("relay connects to the gateway");
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut received))
            .await
            .expect("the relay must close the gateway connection")
            .expect("read gateway connection");
        drop(stream);
        let ended = tokio::time::timeout(Duration::from_secs(10), relay)
            .await
            .expect("the tunnel must end")
            .expect("tunnel task");
        client.abort();
        let _ = client.await;
        (ended, received)
    }

    /// Run a bootstrap tunnel to a local gateway, have the client send
    /// `frames`, and return how the tunnel ended and what the gateway got.
    async fn tunnel_frames(frames: Vec<Frame>) -> (io::Result<()>, Vec<u8>) {
        tunnel_with(|client_io| async move {
            let mut ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
            for frame in frames {
                if ws.send(Message::Frame(frame)).await.is_err() {
                    return;
                }
            }
            // Close, and wait until the relay ends the tunnel.
            let _ = ws.close(None).await;
            while let Some(Ok(_)) = futures::StreamExt::next(&mut ws).await {}
        })
        .await
    }

    fn assert_too_long(ended: io::Result<()>) {
        let err = ended.expect_err("the tunnel must end with an error");
        assert!(err.to_string().contains("Message too long"), "unexpected error: {err}");
    }

    fn binary(data: Vec<u8>, is_final: bool) -> Frame {
        Frame::message(data, OpCode::Data(Data::Binary), is_final)
    }

    fn continuation(data: Vec<u8>, is_final: bool) -> Frame {
        Frame::message(data, OpCode::Data(Data::Continue), is_final)
    }

    #[tokio::test]
    async fn message_at_the_limit_reaches_the_gateway() {
        let (_, received) = tunnel_frames(vec![binary(vec![7; MAX_MESSAGE_SIZE], true)]).await;
        assert_eq!(received, vec![7; MAX_MESSAGE_SIZE]);
    }

    #[tokio::test]
    async fn oversized_frame_closes_the_tunnel_before_the_gateway() {
        let (ended, received) =
            tunnel_frames(vec![binary(vec![7; MAX_MESSAGE_SIZE + 1], true)]).await;
        assert!(received.is_empty(), "the gateway got {} bytes", received.len());
        assert_too_long(ended);
    }

    /// A frame header announcing more than the limit ends the tunnel by
    /// itself: the relay does not wait for, or make room for, its payload.
    #[tokio::test]
    async fn oversized_frame_is_refused_from_its_header() {
        // The header of a final, masked binary frame announcing 16 MiB, in
        // the 64 bit length form, and its masking key. No payload follows,
        // and the client keeps the connection open.
        let mut header = vec![0x82, 0x80 | 127];
        header.extend_from_slice(&(16u64 << 20).to_be_bytes());
        header.extend_from_slice(&[1, 2, 3, 4]);
        let (ended, received) = tunnel_with(|mut client_io| async move {
            client_io.write_all(&header).await.expect("send the frame header");
            std::future::pending::<()>().await;
        })
        .await;
        assert!(received.is_empty(), "the gateway got {} bytes", received.len());
        assert_too_long(ended);
    }

    #[tokio::test]
    async fn oversized_fragmented_message_closes_the_tunnel_before_the_gateway() {
        // Every frame is within the limit, the message they make up is not.
        let half = MAX_MESSAGE_SIZE / 2;
        let (ended, received) = tunnel_frames(vec![
            binary(vec![7; half], false),
            continuation(vec![7; half], false),
            continuation(vec![7; 1], true),
        ])
        .await;
        assert!(received.is_empty(), "the gateway got {} bytes", received.len());
        assert_too_long(ended);
    }

    /// While the gateway does not read, the tunnel takes from its client no
    /// more than it may hold, holds it without a copy, and the client's
    /// writes stall.
    #[tokio::test]
    async fn tunnel_holds_a_bounded_amount_while_the_gateway_does_not_read() {
        const COPY_BUFFER_SIZE: usize = 8 * 1024;
        const MAX_FRAME_HEADER_SIZE: usize = 14;
        // Once the gateway refuses, the tunnel has taken from its client the
        // message waiting in `WsIo`, what tungstenite read past it (at most
        // one read), what the gateway accepted and `copy_bidirectional`'s
        // buffer, plus two frame headers.
        const MAX_READ: usize = GATEWAY_CAPACITY
            + MAX_MESSAGE_SIZE
            + READ_BUFFER_SIZE
            + COPY_BUFFER_SIZE
            + 2 * MAX_FRAME_HEADER_SIZE;
        // What the tunnel may have allocated and not freed by then: the one
        // allocation tungstenite read the waiting message into, which the
        // message shares, as large as the message and what was read past
        // it, `copy_bidirectional`'s two buffers, one each way, and 4 KiB
        // for the WebSocket's and the copy's own state. A second copy of the
        // message does not fit.
        const MAX_HELD: usize = MAX_MESSAGE_SIZE + READ_BUFFER_SIZE + 2 * COPY_BUFFER_SIZE + 4096;
        // A whole copy buffer, so that the copy empties its buffer into the
        // gateway and asks `WsIo` for more while the rest of the message is
        // still held.
        const GATEWAY_CAPACITY: usize = COPY_BUFFER_SIZE;
        const SENT: usize = 64 * MAX_MESSAGE_SIZE;

        let read = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicUsize::new(0));
        let refused = Arc::new(AtomicBool::new(false));
        let (client_io, relay_io) = tokio::io::duplex(2 * MAX_MESSAGE_SIZE);
        let relay_io = CountingReader { inner: relay_io, read: read.clone() };
        let mut gateway = StalledGateway {
            capacity: GATEWAY_CAPACITY,
            accepted: accepted.clone(),
            refused: refused.clone(),
        };

        let relay = tokio::spawn(Tracked(Box::pin(async move {
            let mut ws_io = WsIo::new(accept_websocket(relay_io).await);
            tokio::io::copy_bidirectional(&mut ws_io, &mut gateway).await
        })));
        let client = tokio::spawn(async move {
            let mut ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
            for _ in 0..SENT / MAX_MESSAGE_SIZE {
                ws.send(Message::Binary(vec![7; MAX_MESSAGE_SIZE].into())).await?;
            }
            Ok::<_, tokio_tungstenite::tungstenite::Error>(())
        });

        let checked = tokio::time::timeout(Duration::from_secs(10), async {
            // The relay passed the gateway all it takes, and is now blocked
            // writing to it.
            while !refused.load(Ordering::SeqCst) {
                assert!(!relay.is_finished(), "the tunnel ended before the gateway stalled");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(accepted.load(Ordering::SeqCst), GATEWAY_CAPACITY);
            // Give the client time to fill its side, and the relay every
            // chance to read on.
            tokio::time::sleep(Duration::from_millis(200)).await;

            let taken = read.load(Ordering::SeqCst);
            assert!(taken >= MAX_MESSAGE_SIZE, "the relay took only {taken} bytes");
            assert!(taken <= MAX_READ, "the relay took {taken} bytes, more than {MAX_READ}");
            let held = HEAP.with(|heap| heap.get().live);
            assert!(held > 0, "nothing was tracked");
            assert!(
                held as usize <= MAX_HELD,
                "the tunnel holds {held} bytes of heap, more than {MAX_HELD}"
            );
            assert!(!relay.is_finished(), "the tunnel must still be running");
            assert!(!client.is_finished(), "the client's writes must stall");
        })
        .await;

        relay.abort();
        client.abort();
        let _ = relay.await;
        let _ = client.await;
        checked.expect("the tunnel must stall within the time limit");
    }
}
