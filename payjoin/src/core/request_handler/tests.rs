use std::sync::{Arc, Mutex};

use bitcoin::secp256k1::rand::rngs::StdRng;
use bitcoin::secp256k1::rand::SeedableRng;

use super::*;

fn urls() -> Vec<Url> {
    ["https://a.example", "https://b.example", "https://c.example"]
        .iter()
        .map(|s| Url::parse(s).unwrap())
        .collect()
}

fn unlisted() -> Url { Url::parse("https://receiver-chosen.example").unwrap() }

#[test]
fn error_display() {
    assert_eq!(Error::NoRelaysAvailable.to_string(), "No valid relays available");
    assert_eq!(Error::NoDirectoriesAvailable.to_string(), "No valid directories available");
    let all_failed = Error::AllRelaysFailed { attempts: 2, last_error: "boom".into() };
    assert_eq!(all_failed.to_string(), "Request failed via all 2 relays, last error: boom");
}

#[test]
fn new_dedups_relays_preserving_order() {
    let a = urls()[0].clone();
    let b = urls()[1].clone();
    let handler = RequestHandler::new(vec![a.clone(), a.clone(), b.clone()]);
    assert_eq!(handler.relays, vec![a, b]);
}

// A sender reaches the directory the receiver chose, which the handler
// has never seen: every relay is a candidate.
#[test]
fn relays_for_unlisted_directory_include_every_relay() {
    let handler = RequestHandler::new(urls());
    let mut rng = StdRng::seed_from_u64(1);
    let relays = handler.for_directory(unlisted()).relays(&mut rng);
    assert_eq!(relays.len(), urls().len());
    assert!(urls().iter().all(|u| relays.contains(u)));
}

#[test]
fn relays_never_include_the_directory() {
    let handler = RequestHandler::new(urls());
    let mailroom = handler.for_directory(urls()[0].clone());
    let mut rng = StdRng::seed_from_u64(2);
    for _ in 0..50 {
        let relays = mailroom.relays(&mut rng);
        assert_eq!(relays.len(), 2);
        assert!(!relays.contains(&urls()[0]));
    }
}

#[test]
fn relays_are_empty_when_only_the_directory_is_configured() {
    let handler = RequestHandler::new(vec![urls()[0].clone()]);
    let mut rng = StdRng::seed_from_u64(3);
    assert!(handler.for_directory(urls()[0].clone()).relays(&mut rng).is_empty());
}

// Each call starts fresh, and every relay is reached first eventually.
#[test]
fn relays_order_is_uniform_across_calls() {
    let handler = RequestHandler::new(urls());
    let mailroom = handler.for_directory(unlisted());
    let mut rng = StdRng::seed_from_u64(4);
    let mut first = std::collections::BTreeSet::new();
    for _ in 0..200 {
        first.insert(mailroom.relays(&mut rng)[0].to_string());
    }
    assert_eq!(first.len(), urls().len(), "random must reach every relay");
}

#[cfg(feature = "_manual-tls")]
#[test]
fn with_cert_der_pins_certificate() {
    let handler = RequestHandler::new(urls());
    assert!(handler.cert_der.is_none());
    let handler = handler.with_cert_der(b"cert".to_vec());
    assert_eq!(handler.cert_der.as_deref(), Some(b"cert".as_slice()));
}

/// Records every outcome reported to it: `None` for a success, the error
/// message for a failure.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<Record>>>);

type Record = (Url, Option<String>);

impl RelayObserver for Recorder {
    fn relay_succeeded(&self, relay: &Url) { self.0.lock().unwrap().push((relay.clone(), None)); }

    fn relay_failed(&self, relay: &Url, error: &dyn fmt::Display) {
        self.0.lock().unwrap().push((relay.clone(), Some(error.to_string())));
    }
}

impl Recorder {
    /// (successes, failures) reported for `relay`, or `None` if it was never
    /// reported.
    fn counts(&self, relay: &Url) -> Option<(usize, usize)> {
        let records = self.0.lock().unwrap();
        let for_relay: Vec<_> = records.iter().filter(|(r, _)| r == relay).collect();
        if for_relay.is_empty() {
            return None;
        }
        let successes = for_relay.iter().filter(|(_, e)| e.is_none()).count();
        Some((successes, for_relay.len() - successes))
    }

    fn last_error(&self, relay: &Url) -> String {
        self.0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find_map(|(r, e)| if r == relay { e.clone() } else { None })
            .unwrap_or_default()
    }
}

#[test]
fn observer_is_told_about_manual_reports() {
    let recorder = Recorder::default();
    let handler = RequestHandler::new(urls()).with_observer(recorder.clone());
    let mailroom = handler.for_directory(unlisted());
    mailroom.relay_succeeded(&urls()[0]);
    mailroom.relay_failed(&urls()[1], &"timeout");
    assert_eq!(recorder.counts(&urls()[0]), Some((1, 0)));
    assert_eq!(recorder.counts(&urls()[1]), Some((0, 1)));
    assert_eq!(recorder.last_error(&urls()[1]), "timeout");
    assert_eq!(recorder.counts(&urls()[2]), None);
}

#[cfg(feature = "io")]
mod io {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::persist::InMemoryPersister;

    /// Never contacted: the relay answers in its place.
    const DIRECTORY: &str = "http://directory.invalid/";

    fn directory() -> Url { Url::parse(DIRECTORY).unwrap() }

    struct MockRelay {
        url: Url,
        requests: Arc<AtomicUsize>,
    }

    impl MockRelay {
        fn requests(&self) -> usize { self.requests.load(Ordering::SeqCst) }
    }

    /// Start an HTTP proxy that answers every request with `status` and
    /// `body`.
    ///
    /// The directory is plain `http://`, so reqwest sends an absolute-form
    /// GET straight to the proxy instead of tunnelling with CONNECT, and the
    /// proxy can play the directory's part directly.
    async fn mock_relay(status: &'static str, body: Vec<u8>) -> MockRelay {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        mock_relay_raw(response).await
    }

    /// Start an HTTP proxy that reads each request and then writes
    /// `response` as is and closes the connection.
    async fn mock_relay_raw(response: Vec<u8>) -> MockRelay { serve_raw(response, false).await }

    /// Start an HTTP proxy that reads each request, writes `response` as is
    /// and then holds the connection open without sending anything more.
    async fn mid_response_stalling_relay(response: Vec<u8>) -> MockRelay {
        serve_raw(response, true).await
    }

    async fn serve_raw(response: Vec<u8>, hold_open: bool) -> MockRelay {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let response = response.clone();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let request_len = loop {
                        if let Some(head_len) = head_len(&buf) {
                            break head_len + content_length(&buf[..head_len]);
                        }
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    while buf.len() < request_len {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.write_all(&response).await;
                    if hold_open {
                        std::future::pending::<()>().await;
                    }
                });
            }
        });
        MockRelay { url: Url::parse(&format!("http://{addr}")).unwrap(), requests }
    }

    /// The length of the request head, including the blank line, once it
    /// has all arrived.
    fn head_len(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
    }

    /// The request's `Content-Length`, or 0 if it has none.
    fn content_length(head: &[u8]) -> usize {
        String::from_utf8_lossy(head)
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse().ok())
            .unwrap_or(0)
    }

    /// Start an HTTP proxy that accepts connections and never answers.
    async fn stalling_relay() -> MockRelay {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        });
        MockRelay { url: Url::parse(&format!("http://{addr}")).unwrap(), requests }
    }

    /// Short enough to keep the tests fast, and long enough for a working
    /// relay to answer while other tests run in parallel.
    const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

    /// Fails a test that would otherwise hang on a stalling relay.
    const HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(20);

    /// A relay URL nothing listens on, so connecting to it fails.
    async fn dead_relay() -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        drop(listener);
        url
    }

    fn handler(relays: &[&MockRelay]) -> (RequestHandler, Recorder) {
        let recorder = Recorder::default();
        let handler = RequestHandler::new(urls_of(relays)).with_observer(recorder.clone());
        (handler, recorder)
    }

    fn urls_of(relays: &[&MockRelay]) -> Vec<Url> { relays.iter().map(|r| r.url.clone()).collect() }

    #[tokio::test]
    async fn pinned_ohttp_keys_short_circuit_fetch() {
        let keys = crate::OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes()).unwrap();
        // No relays configured: only the pinned keys can satisfy the fetch.
        let handler = RequestHandler::new(Vec::new());
        let mailroom = handler.for_directory(unlisted()).with_ohttp_keys(keys.clone());
        let mut rng = StdRng::seed_from_u64(5);
        assert_eq!(mailroom.fetch_ohttp_keys(&mut rng).await.unwrap(), keys);
    }

    #[tokio::test]
    async fn fetch_fails_without_relays() {
        let handler = RequestHandler::new(Vec::new());
        let mut rng = StdRng::seed_from_u64(6);
        assert!(matches!(
            handler.for_directory(unlisted()).fetch_ohttp_keys(&mut rng).await,
            Err(Error::NoRelaysAvailable)
        ));
    }

    #[tokio::test]
    async fn fetch_from_fails_when_every_directory_fails() {
        // No relays: every directory fails, and the fallback reports it.
        let handler = RequestHandler::new(Vec::new());
        let mut rng = StdRng::seed_from_u64(7);
        assert!(matches!(
            handler.fetch_ohttp_keys_from(&urls(), &mut rng).await,
            Err(Error::NoDirectoriesAvailable)
        ));
        assert!(matches!(
            handler.fetch_ohttp_keys_from(&[], &mut rng).await,
            Err(Error::NoDirectoriesAvailable)
        ));
    }

    /// An error status looks like the directory's fault but may come from a
    /// misbehaving relay, so it counts against the relay and every other
    /// relay is still tried.
    #[tokio::test]
    async fn error_status_falls_through_to_every_relay() {
        let a = mock_relay("404 Not Found", vec![]).await;
        let b = mock_relay("503 Service Unavailable", vec![]).await;
        let (handler, recorder) = handler(&[&a, &b]);
        let mut rng = StdRng::seed_from_u64(8);

        let result = handler.for_directory(directory()).fetch_ohttp_keys(&mut rng).await;

        assert!(
            matches!(result, Err(Error::AllRelaysFailed { attempts: 2, .. })),
            "expected every relay to fail, got {result:?}"
        );
        for relay in [&a, &b] {
            assert_eq!(relay.requests(), 1, "{}", relay.url);
            assert_eq!(recorder.counts(&relay.url), Some((0, 1)), "{}", relay.url);
        }
        assert!(recorder.last_error(&a.url).contains("404"), "{}", recorder.last_error(&a.url));
        assert!(recorder.last_error(&b.url).contains("503"), "{}", recorder.last_error(&b.url));
    }

    /// After a relay returns an error status, keys are fetched through the
    /// next relay.
    #[tokio::test]
    async fn error_status_does_not_prevent_fetch_via_another_relay() {
        let bad = mock_relay("404 Not Found", vec![]).await;
        let good = mock_relay("200 OK", payjoin_test_utils::ohttp_key_config_bytes()).await;
        let (handler, recorder) = handler(&[&bad, &good]);

        // Try the bad relay first, so the fall-through always runs.
        handler
            .for_directory(directory())
            .fetch_ohttp_keys_via(urls_of(&[&bad, &good]))
            .await
            .expect("keys should be fetched");

        assert_eq!((bad.requests(), good.requests()), (1, 1));
        assert_eq!(recorder.counts(&bad.url), Some((0, 1)));
        assert_eq!(recorder.counts(&good.url), Some((1, 0)));
    }

    /// A connection failure fails over to the next relay.
    #[tokio::test]
    async fn transport_error_fails_over_to_next_relay() {
        let keys_bytes = payjoin_test_utils::ohttp_key_config_bytes();
        let keys = crate::OhttpKeys::decode(&keys_bytes).unwrap();
        let dead = dead_relay().await;
        let live = mock_relay("200 OK", keys_bytes).await;
        let recorder = Recorder::default();
        let handler = RequestHandler::new(vec![dead.clone(), live.url.clone()])
            .with_observer(recorder.clone());

        let result = handler
            .for_directory(directory())
            .fetch_ohttp_keys_via(vec![dead.clone(), live.url.clone()])
            .await;

        assert_eq!(result.expect("must fail over past the dead relay"), keys);
        assert_eq!(live.requests(), 1);
        assert_eq!(recorder.counts(&dead), Some((0, 1)));
        assert_eq!(recorder.counts(&live.url), Some((1, 0)));
    }

    /// A session that accepts any response except `transient`, `fatal` and
    /// `storage`.
    #[derive(Debug)]
    struct MockSession {
        expired: bool,
        /// Fail to create a request for a reason other than expiry.
        broken: bool,
        directory: Url,
    }

    fn session(expired: bool) -> MockSession {
        MockSession { expired, broken: false, directory: directory() }
    }

    #[derive(Debug, PartialEq)]
    struct MockError(&'static str);

    impl fmt::Display for MockError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.0) }
    }

    impl std::error::Error for MockError {}

    impl exchange::sealed::Expiring for MockError {
        fn expired(&self) -> bool { self.0 == "session expired" }
    }

    impl exchange::sealed::Sealed for MockSession {}

    impl RelayExchange<()> for MockSession {
        type Ctx = ();
        type Output = Vec<u8>;
        type Error = MockError;
        type CreateRequestError = MockError;

        fn directory(&self) -> &Url { &self.directory }

        fn create_request(&self, relay: &Url) -> Result<(crate::Request, ()), MockError> {
            if self.expired {
                return Err(MockError("session expired"));
            }
            if self.broken {
                return Err(MockError("cannot create request"));
            }
            let req = crate::Request {
                url: relay.to_string(),
                content_type: "message/ohttp-req",
                body: b"request".to_vec(),
            };
            Ok((req, ()))
        }

        fn process(self, body: &[u8], _: (), _: &()) -> Processed<Self, Vec<u8>, MockError> {
            match body {
                b"transient" => Processed::Transient(self, "transient rejection".to_string()),
                b"fatal" => Processed::Fatal(MockError("fatal rejection")),
                b"storage" => Processed::Storage(MockError("storage error")),
                _ => Processed::Done(body.to_vec()),
            }
        }
    }

    /// An error status, a truncated body and a transient rejection each move
    /// on to the next relay and count as failures.
    #[tokio::test]
    async fn post_falls_through_to_a_relay_that_works() {
        let error_status = mock_relay("503 Service Unavailable", vec![]).await;
        let truncated = mock_relay_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort".to_vec(),
        )
        .await;
        let transient = mock_relay("200 OK", b"transient".to_vec()).await;
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&error_status, &truncated, &transient, &good];
        let (handler, recorder) = handler(&relays);

        let outcome = handler
            .for_directory(directory())
            .post_via(urls_of(&relays), session(false), &())
            .await
            .expect("a relay should work");

        assert!(matches!(outcome, RelayOutcome::Done(body) if body == b"response"));
        for relay in &relays[..3] {
            assert_eq!(relay.requests(), 1, "{}", relay.url);
            assert_eq!(recorder.counts(&relay.url), Some((0, 1)), "{}", relay.url);
        }
        assert_eq!(good.requests(), 1);
        assert_eq!(recorder.counts(&good.url), Some((1, 0)));
        let error_status_error = recorder.last_error(&error_status.url);
        assert!(error_status_error.contains("503"), "{error_status_error}");
        let truncated_error = recorder.last_error(&truncated.url);
        assert!(truncated_error.contains("HTTP request failed"), "{truncated_error}");
        let transient_error = recorder.last_error(&transient.url);
        assert!(transient_error.contains("transient rejection"), "{transient_error}");
    }

    /// A relay that stalls times out, counts as failing, and the request
    /// goes through the next relay, whether it stalls before answering or
    /// partway through the body.
    #[tokio::test]
    async fn stalling_relay_falls_through_to_the_next() {
        let stalling = stalling_relay().await;
        let mid_body = mid_response_stalling_relay(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial".to_vec(),
        )
        .await;
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&stalling, &mid_body, &good];
        let (mut handler, recorder) = handler(&relays);
        handler.relay_timeout = TEST_TIMEOUT;

        let outcome = tokio::time::timeout(
            HANG_GUARD,
            handler.for_directory(directory()).post_via(urls_of(&relays), session(false), &()),
        )
        .await
        .expect("the stalling relays should time out")
        .expect("the third relay should work");

        assert!(matches!(outcome, RelayOutcome::Done(body) if body == b"response"));
        assert_eq!((stalling.requests(), mid_body.requests(), good.requests()), (1, 1, 1));
        assert_eq!(recorder.counts(&good.url), Some((1, 0)));
        for relay in [&stalling, &mid_body] {
            assert_eq!(recorder.counts(&relay.url), Some((0, 1)), "{}", relay.url);
            let last_error = recorder.last_error(&relay.url);
            assert!(last_error.contains("timed out"), "unexpected error: {last_error}");
        }
    }

    /// A body longer than an OHTTP response counts against the relay,
    /// whether or not the relay declared its length up front.
    #[tokio::test]
    async fn oversized_body_falls_through_to_the_next_relay() {
        let oversized = vec![0u8; MAX_RESPONSE_BYTES + 1];
        let declared = mock_relay("200 OK", oversized.clone()).await;
        let mut undeclared_response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        undeclared_response.extend_from_slice(&oversized);
        let undeclared = mock_relay_raw(undeclared_response).await;
        let good = mock_relay("200 OK", vec![0u8; MAX_RESPONSE_BYTES]).await;
        let relays = [&declared, &undeclared, &good];
        let (handler, recorder) = handler(&relays);

        let outcome = handler
            .for_directory(directory())
            .post_via(urls_of(&relays), session(false), &())
            .await
            .expect("the last relay should work");

        assert!(matches!(outcome, RelayOutcome::Done(body) if body.len() == MAX_RESPONSE_BYTES));
        for relay in [&declared, &undeclared] {
            assert_eq!(recorder.counts(&relay.url), Some((0, 1)), "{}", relay.url);
            let last_error = recorder.last_error(&relay.url);
            assert!(last_error.contains("longer than"), "unexpected error: {last_error}");
        }
        assert_eq!(recorder.counts(&good.url), Some((1, 0)));
    }

    /// When no relay's response is accepted and one rejection was
    /// transient, the session is handed back to retry later.
    #[tokio::test]
    async fn post_returns_the_session_after_transient_rejections() {
        let transient = mock_relay("200 OK", b"transient".to_vec()).await;
        let error_status = mock_relay("503 Service Unavailable", vec![]).await;
        let relays = [&transient, &error_status];
        let (handler, _recorder) = handler(&relays);

        let outcome = handler
            .for_directory(directory())
            .post_via(urls_of(&relays), session(false), &())
            .await
            .expect("a transient rejection is not an error");

        assert!(matches!(outcome, RelayOutcome::Transient(MockSession { expired: false, .. })));
        assert_eq!((transient.requests(), error_status.requests()), (1, 1));
    }

    /// When every relay fails before reaching the session, the request
    /// fails.
    #[tokio::test]
    async fn post_fails_when_every_relay_fails() {
        let a = mock_relay("503 Service Unavailable", vec![]).await;
        let b = mock_relay("502 Bad Gateway", vec![]).await;
        let relays = [&a, &b];
        let (handler, recorder) = handler(&relays);

        let err = handler
            .for_directory(directory())
            .post_via(urls_of(&relays), session(false), &())
            .await
            .expect_err("every relay failed");

        assert!(matches!(err, Error::AllRelaysFailed { attempts: 2, .. }), "{err}");
        assert_eq!(recorder.counts(&a.url), Some((0, 1)));
        assert_eq!(recorder.counts(&b.url), Some((0, 1)));
    }

    #[tokio::test]
    async fn post_fails_without_relays() {
        let handler = RequestHandler::new(Vec::new());
        let mut rng = StdRng::seed_from_u64(9);
        let result = handler.post(session(false), &(), &mut rng).await;
        assert!(matches!(result, Err(Error::NoRelaysAvailable)));
    }

    /// `post` routes by the session's own directory, so a relay that is
    /// that directory is never used.
    #[tokio::test]
    async fn post_skips_a_relay_that_is_the_session_directory() {
        let relay = mock_relay("200 OK", b"response".to_vec()).await;
        let (handler, _recorder) = handler(&[&relay]);
        let mut rng = StdRng::seed_from_u64(10);
        let session = MockSession { expired: false, broken: false, directory: relay.url.clone() };

        let result = handler.post(session, &(), &mut rng).await;

        assert!(matches!(result, Err(Error::NoRelaysAvailable)), "{result:?}");
        assert_eq!(relay.requests(), 0);
    }

    /// A fatal rejection has already been persisted, so no other relay is
    /// tried. A relay can cause a fatal rejection, so it counts as a
    /// failure.
    #[tokio::test]
    async fn post_stops_at_a_fatal_rejection() {
        let fatal = mock_relay("200 OK", b"fatal".to_vec()).await;
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&fatal, &good];
        let (handler, recorder) = handler(&relays);

        let outcome = handler
            .for_directory(directory())
            .post_via(urls_of(&relays), session(false), &())
            .await
            .expect("a fatal rejection is returned as an outcome");

        assert!(matches!(outcome, RelayOutcome::Failed(MockError("fatal rejection"))));
        assert_eq!(good.requests(), 0);
        assert_eq!(recorder.counts(&fatal.url), Some((0, 1)));
        assert_eq!(recorder.counts(&good.url), None);
    }

    /// A relay that answers with a correctly sized body it made up fails
    /// OHTTP decapsulation, which aborts a real session, and counts against
    /// the relay.
    #[tokio::test]
    async fn forged_reply_counts_against_the_relay() {
        use crate::receive::v2::ReceiverBuilder;

        let forged =
            mock_relay("200 OK", vec![0u8; crate::directory::ENCAPSULATED_MESSAGE_BYTES]).await;
        let honest = mock_relay("200 OK", vec![]).await;
        let relays = [&forged, &honest];
        let (handler, recorder) = handler(&relays);

        let keys = crate::OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes()).unwrap();
        let address =
            bitcoin::Address::p2wsh(&bitcoin::ScriptBuf::new(), bitcoin::Network::Regtest);
        let persister = InMemoryPersister::<crate::receive::v2::SessionEvent>::default();
        let receiver = ReceiverBuilder::new(address, DIRECTORY, keys)
            .unwrap()
            .build()
            .save(&persister)
            .unwrap();

        let outcome = handler
            .for_directory(directory())
            .post_via(urls_of(&relays), receiver, &persister)
            .await
            .expect("an outcome should be returned");

        assert!(matches!(outcome, RelayOutcome::Failed(e) if e.is_fatal()));
        assert_eq!(honest.requests(), 0);
        assert_eq!(recorder.counts(&forged.url), Some((0, 1)));
        let last_error = recorder.last_error(&forged.url);
        assert!(last_error.contains("Decapsulation"), "unexpected error: {last_error}");
    }

    /// A storage error stops without trying another relay, and is not
    /// counted for or against the relay.
    #[tokio::test]
    async fn post_stops_at_a_storage_error() {
        let storage = mock_relay("200 OK", b"storage".to_vec()).await;
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&storage, &good];
        let (handler, recorder) = handler(&relays);

        let outcome = handler
            .for_directory(directory())
            .post_via(urls_of(&relays), session(false), &())
            .await
            .expect("a storage error is returned as an outcome");

        assert!(matches!(outcome, RelayOutcome::Failed(MockError("storage error"))));
        assert_eq!(good.requests(), 0);
        assert_eq!(recorder.counts(&storage.url), None);
        assert_eq!(recorder.counts(&good.url), None);
    }

    /// An expired session sends nothing and records nothing.
    #[tokio::test]
    async fn post_stops_when_the_session_has_expired() {
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let (handler, recorder) = handler(&[&good]);

        let outcome = handler
            .for_directory(directory())
            .post_via(urls_of(&[&good]), session(true), &())
            .await
            .expect("expiry is returned as an outcome");

        assert!(matches!(outcome, RelayOutcome::Expired));
        assert_eq!(good.requests(), 0);
        assert_eq!(recorder.counts(&good.url), None);
    }

    /// A request that cannot be created for a reason other than expiry is an
    /// error, sends nothing and records nothing.
    #[tokio::test]
    async fn post_fails_when_the_request_cannot_be_created() {
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let (handler, recorder) = handler(&[&good]);
        let session = MockSession { expired: false, broken: true, directory: directory() };

        let result =
            handler.for_directory(directory()).post_via(urls_of(&[&good]), session, &()).await;

        let Err(Error::CreateRequest(e)) = result else {
            panic!("expected a create request error, got {result:?}");
        };
        assert_eq!(e.to_string(), "cannot create request");
        assert_eq!(good.requests(), 0);
        assert_eq!(recorder.counts(&good.url), None);
    }
}
