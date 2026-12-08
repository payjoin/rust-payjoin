use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use futures::{Stream, StreamExt};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use payjoin::bitcoin::consensus::encode::serialize_hex;
use payjoin::bitcoin::{Amount, FeeRate};
use payjoin::receive::v1::{PayjoinProposal, UncheckedOriginalPayload};
use payjoin::receive::{mark_checklist, Error};
use payjoin::send::v1::SenderBuilder;
use payjoin::{ImplementationError, IntoUrl, Uri, MAX_CONTENT_LENGTH};
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::config::Config;
use super::wallet::BitcoindWallet;
use super::App as AppTrait;
use crate::app::{handle_interrupt, http_agent};
use crate::db::Database;

struct Headers<'a>(&'a hyper::HeaderMap);
impl payjoin::receive::v1::Headers for Headers<'_> {
    fn get_header(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(|v| v.to_str()).transpose().ok().flatten()
    }
}

#[derive(Clone)]
pub(crate) struct App {
    config: Config,
    db: Arc<Database>,
    wallet: BitcoindWallet,
    interrupt: watch::Receiver<()>,
}

#[async_trait::async_trait]
impl AppTrait for App {
    async fn new(config: Config) -> Result<Self> {
        let db = Arc::new(Database::create(&config.db_path)?);
        let (interrupt_tx, interrupt_rx) = watch::channel(());
        tokio::spawn(handle_interrupt(interrupt_tx));
        let wallet = BitcoindWallet::new(&config.bitcoind).await?;
        let app = Self { config, db, wallet, interrupt: interrupt_rx };
        app.wallet()
            .network()
            .context("Failed to connect to bitcoind. Check config RPC connection.")?;
        Ok(app)
    }

    fn wallet(&self) -> BitcoindWallet { self.wallet.clone() }

    async fn send_payjoin(&self, bip21: &str, fee_rate: FeeRate) -> Result<()> {
        let uri =
            Uri::try_from(bip21).map_err(|e| anyhow!("Failed to create URI from BIP21: {}", e))?;
        let uri = uri.assume_checked();
        let uri = uri.check_pj_supported().map_err(|_| anyhow!("URI does not support Payjoin"))?;
        let amount = uri.amount().ok_or_else(|| anyhow!("please specify the amount in the Uri"))?;
        let psbt = self.create_original_psbt(uri.address(), amount, fee_rate)?;
        let fallback_tx = psbt.clone().extract_tx()?;
        let (req, ctx) = SenderBuilder::new(psbt, uri.clone())
            .build_recommended(fee_rate)
            .with_context(|| "Failed to build payjoin request")?
            .create_v1_post_request();
        let http = http_agent(&self.config)?;
        let body = String::from_utf8(req.body.clone()).unwrap();
        println!("Sending Original PSBT to {}", req.url);
        let response = match http
            .post(req.url)
            .header("Content-Type", req.content_type)
            .body(body.clone())
            .send()
            .await
        {
            Ok(response) => response,
            Err(e) => {
                tracing::error!("HTTP request failed: {e}");
                println!("Payjoin failed. To broadcast the fallback transaction, run:");
                println!(
                    "  bitcoin-cli -rpcwallet=<wallet> sendrawtransaction {:#}",
                    serialize_hex(&fallback_tx)
                );
                return Err(anyhow!("HTTP request failed: {e}"));
            }
        };
        let body = match read_limited_response(response).await {
            Ok(body) => body,
            Err(e) => {
                tracing::error!("Error reading response: {e}");
                println!("Payjoin failed. To broadcast the fallback transaction, run:");
                println!(
                    "  bitcoin-cli -rpcwallet=<wallet> sendrawtransaction {:#}",
                    serialize_hex(&fallback_tx)
                );
                return Err(e);
            }
        };
        let psbt = match ctx.process_response(&body) {
            Ok(psbt) => psbt,
            Err(e) => {
                tracing::error!("Error processing response: {e:?}");
                println!("Payjoin failed. To broadcast the fallback transaction, run:");
                println!(
                    "  bitcoin-cli -rpcwallet=<wallet> sendrawtransaction {:#}",
                    serialize_hex(&fallback_tx)
                );
                return Err(anyhow!("Failed to process response {e}"));
            }
        };

        let txid = match self.process_pj_response(&fallback_tx, psbt) {
            Ok(txid) => txid,
            Err(e) => {
                println!("Payjoin failed. To broadcast the fallback transaction, run:");
                println!(
                    "  bitcoin-cli -rpcwallet=<wallet> sendrawtransaction {:#}",
                    serialize_hex(&fallback_tx)
                );
                return Err(e);
            }
        };
        println!("Payjoin sent. TXID: {txid}");
        Ok(())
    }

    async fn receive_payjoin(&self, amount: Amount) -> Result<()> {
        let mut interrupt = self.interrupt.clone();
        tokio::select! {
            res = self.start_http_server(amount) => { res?; }
            _ = interrupt.changed() => {
                println!("Interrupted.");
            }
        }
        Ok(())
    }

    #[cfg(feature = "v2")]
    async fn resume_payjoins(&self, _session_id: Option<crate::db::v2::SessionId>) -> Result<()> {
        unimplemented!("resume_payjoins not implemented for v1");
    }

    #[cfg(feature = "v2")]
    async fn cancel(
        &self,
        _session_id: crate::db::v2::SessionId,
        _no_broadcast: bool,
        _role: Option<crate::cli::Role>,
    ) -> Result<()> {
        anyhow::bail!("cancel is only supported for v2 (BIP77) sessions")
    }
}

impl App {
    fn construct_payjoin_uri(&self, amount: Amount, endpoint: impl IntoUrl) -> Result<String> {
        let pj_receiver_address = self.wallet.get_new_address()?;

        let mut pj_uri = payjoin::receive::v1::build_v1_pj_uri(
            &pj_receiver_address,
            endpoint,
            payjoin::OutputSubstitution::Enabled,
        )?;
        pj_uri.set_amount(amount);

        Ok(pj_uri.to_string())
    }

    async fn start_http_server(&self, amount: Amount) -> Result<()> {
        let port = self.config.v1()?.port;
        let addr = SocketAddr::from(([0, 0, 0, 0], port));
        let listener = TcpListener::bind(addr).await?;

        let mut endpoint = self.config.v1()?.pj_endpoint.clone();

        // If --port 0 is specified, a free port is chosen, so we need to set it
        // on the endpoint which must not have a port.
        if port == 0 {
            endpoint.set_port(Some(listener.local_addr()?.port()));
        }

        let pj_uri_string = self.construct_payjoin_uri(amount, endpoint.as_str())?;
        println!(
            "Listening at {}. Configured to accept payjoin at BIP 21 Payjoin Uri:",
            listener.local_addr()?
        );

        #[cfg(not(feature = "_manual-tls"))]
        println!(
            "Make sure to configure a reverse proxy to handle TLS termination for the listener"
        );

        println!("{pj_uri_string}");

        let app = self.clone();

        #[cfg(feature = "_manual-tls")]
        let tls_acceptor = self.init_tls_acceptor()?;
        while let Ok((stream, _)) = listener.accept().await {
            let app = app.clone();
            #[cfg(feature = "_manual-tls")]
            let tls_acceptor = tls_acceptor.clone();
            tokio::spawn(async move {
                #[cfg(feature = "_manual-tls")]
                let stream = match tls_acceptor.accept(stream).await {
                    Ok(tls_stream) => tls_stream,
                    Err(e) => {
                        tracing::error!("TLS accept error: {e}");
                        return;
                    }
                };

                let _ = http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req| app.clone().handle_web_request(req)),
                    )
                    .await;
            });
        }
        Ok(())
    }

    #[cfg(feature = "_manual-tls")]
    fn init_tls_acceptor(&self) -> Result<tokio_rustls::TlsAcceptor> {
        use std::sync::Arc;

        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio_rustls::rustls::ServerConfig;
        use tokio_rustls::TlsAcceptor;

        let key_der = std::fs::read(
            self.config
                .certificate_key
                .as_ref()
                .expect("certificate key is required if listening with tls"),
        )?;
        let key = PrivateKeyDer::try_from(key_der.clone())
            .map_err(|e| anyhow::anyhow!("Could not parse key: {}", e))?;

        let cert_der = std::fs::read(
            self.config
                .root_certificate
                .as_ref()
                .expect("certificate key is required if listening with tls"),
        )?;
        let certs = vec![CertificateDer::from(cert_der)];

        let provider = tokio_rustls::rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no rustls CryptoProvider installed"))?;
        let mut server_config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("TLS error: {}", e))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| anyhow::anyhow!("TLS error: {}", e))?;

        server_config.alpn_protocols =
            vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"http/1.0".to_vec()];

        Ok(TlsAcceptor::from(Arc::new(server_config)))
    }

    async fn handle_web_request(
        self,
        req: Request<Incoming>,
    ) -> Result<Response<BoxBody<Bytes, hyper::Error>>> {
        tracing::trace!("Received {} request to {}", req.method(), req.uri().path());
        let mut response = match (req.method(), req.uri().path()) {
            (&Method::GET, "/bip21") => {
                let query_string = req.uri().query().unwrap_or("");
                tracing::trace!("{:?}, {query_string:?}", req.method());
                let query_url = payjoin::Url::parse(&format!("http://localhost/?{query_string}"))
                    .expect("valid query URL");
                let query_params: HashMap<String, String> =
                    query_url.query_pairs().into_iter().collect();
                let amount = query_params.get("amount").map(|amt| {
                    Amount::from_btc(amt.parse().expect("Failed to parse amount")).unwrap()
                });
                self.handle_get_bip21(amount)
                    .map_err(|e| {
                        tracing::error!("Error handling request: {e}");
                        Response::builder().status(500).body(full(e.to_string())).unwrap()
                    })
                    .unwrap_or_else(|err_resp| err_resp)
            }
            (&Method::POST, _) => self
                .handle_payjoin_post(req)
                .await
                .map_err(|e| {
                    let json = payjoin::receive::JsonReply::from(&e);
                    tracing::error!("Error handling request: {e}");
                    Response::builder()
                        .status(json.status_code())
                        .body(full(json.to_json().to_string()))
                        .unwrap()
                })
                .unwrap_or_else(|err_resp| err_resp),
            _ => Response::builder().status(StatusCode::NOT_FOUND).body(full("Not found")).unwrap(),
        };
        response
            .headers_mut()
            .insert("Access-Control-Allow-Origin", hyper::header::HeaderValue::from_static("*"));
        Ok(response)
    }

    fn handle_get_bip21(
        &self,
        amount: Option<Amount>,
    ) -> Result<Response<BoxBody<Bytes, hyper::Error>>, Error> {
        let v1_config = self.config.v1().map_err(|e| {
            Error::Implementation(ImplementationError::from(e.into_boxed_dyn_error()))
        })?;
        let address = self.wallet.get_new_address().map_err(|e| {
            Error::Implementation(ImplementationError::from(e.into_boxed_dyn_error()))
        })?;
        let uri_string = if let Some(amount) = amount {
            format!(
                "{}?amount={}&pj={}",
                address.to_qr_uri(),
                amount.to_btc(),
                v1_config.pj_endpoint
            )
        } else {
            format!("{}?pj={}", address.to_qr_uri(), v1_config.pj_endpoint)
        };
        let uri = Uri::try_from(uri_string.clone()).map_err(|_| {
            Error::Implementation(ImplementationError::from(
                anyhow!("Could not parse payjoin URI string.").into_boxed_dyn_error(),
            ))
        })?;
        let _ = uri.assume_checked(); // we just got it from bitcoind above

        Ok(Response::new(full(uri_string)))
    }

    async fn handle_payjoin_post(
        &self,
        req: Request<Incoming>,
    ) -> Result<Response<BoxBody<Bytes, hyper::Error>>, Error> {
        let (parts, body) = req.into_parts();
        let headers = Headers(&parts.headers);
        let query_string = parts.uri.query().unwrap_or("");
        let body = read_limited_request(body).await.map_err(|e| {
            Error::Implementation(ImplementationError::from(e.into_boxed_dyn_error()))
        })?;
        let proposal = UncheckedOriginalPayload::from_request(&body, query_string, headers)?;

        let payjoin_proposal = self.process_v1_proposal(proposal)?;
        let psbt = payjoin_proposal.psbt();
        let body = psbt.to_string();
        println!(
            "Responded with Payjoin proposal {}",
            psbt.clone().extract_tx_unchecked_fee_rate().compute_txid()
        );
        Ok(Response::new(full(body)))
    }

    fn process_v1_proposal(
        &self,
        proposal: UncheckedOriginalPayload,
    ) -> Result<PayjoinProposal, Error> {
        let wallet = self.wallet();

        // Receive Check 1: Can Broadcast
        let is_broadcast_suitable = wallet
            .can_broadcast(&proposal.extract_tx_to_check_broadcast_suitability())
            .map_err(|e| ImplementationError::from(e.into_boxed_dyn_error()))
            .map_err(Error::Implementation)?;
        let proposal = proposal.apply_broadcast_suitability(None, is_broadcast_suitable)?;
        tracing::trace!("check1");

        // in a payment processor where the sender could go offline, this is where you schedule to broadcast the original_tx
        let _to_broadcast_in_failure_case = proposal.extract_tx_to_schedule_broadcast();

        // Receive Check 2: receiver can't sign for proposal inputs
        let checklist = proposal.inputs_owned_checklist();
        let marked_checklist = mark_checklist(checklist, &mut |outpoint| {
            wallet
                .is_my_outpoint(outpoint)
                .map_err(|e| ImplementationError::from(e.into_boxed_dyn_error()))
        })
        .map_err(Error::Implementation)?;
        let proposal = proposal.apply_inputs_owned_checklist(marked_checklist)?;
        tracing::trace!("check2");

        // Receive Check 3: have we seen this input before? More of a check for non-interactive i.e. payment processor receivers.
        let checklist = proposal.inputs_seen_checklist();
        let marked_checklist =
            mark_checklist(checklist, &mut |input| Ok(self.db.insert_input_seen_before(*input)?))
                .map_err(Error::Implementation)?;
        let payjoin = proposal.apply_inputs_seen_checklist(marked_checklist)?;
        tracing::trace!("check3");

        let checklist = payjoin.outputs_owned_checklist();
        let marked_checklist = mark_checklist(checklist, &mut |output_script| {
            wallet
                .is_mine(output_script)
                .map_err(|e| ImplementationError::from(e.into_boxed_dyn_error()))
        })
        .map_err(Error::Implementation)?;
        let payjoin = payjoin.apply_outputs_owned_checklist(marked_checklist)?;

        let payjoin = payjoin
            .substitute_receiver_script(
                &self
                    .wallet
                    .get_new_address()
                    .map_err(|e| {
                        Error::Implementation(ImplementationError::from(e.into_boxed_dyn_error()))
                    })?
                    .script_pubkey(),
            )
            .map_err(|e| Error::Implementation(ImplementationError::new(e)))?
            .commit_outputs();

        let wants_fee_range = try_contributing_inputs(payjoin.clone(), &self.wallet)
            .map_err(Error::Implementation)?;
        let provisional_payjoin =
            wants_fee_range.apply_fee_range(None, self.config.max_fee_rate)?;

        let psbt = provisional_payjoin.psbt_to_sign();
        let signed_psbt = self
            .wallet
            .process_psbt(&psbt)
            .map_err(|e| ImplementationError::from(e.into_boxed_dyn_error()))
            .map_err(Error::Implementation)?;
        let payjoin_proposal = provisional_payjoin.finalize_signed_proposal(&signed_psbt)?;
        Ok(payjoin_proposal)
    }
}

fn try_contributing_inputs(
    payjoin: payjoin::receive::v1::WantsInputs,
    wallet: &BitcoindWallet,
) -> Result<payjoin::receive::v1::WantsFeeRange, ImplementationError> {
    let candidate_inputs =
        wallet.list_unspent().map_err(|e| ImplementationError::from(e.into_boxed_dyn_error()))?;

    if candidate_inputs.is_empty() {
        return Err(ImplementationError::from(
            anyhow::anyhow!(
                "No spendable UTXOs available in wallet. Please fund your wallet before resuming this session"
            )
            .into_boxed_dyn_error(),
        ));
    }

    let selected_input =
        payjoin.try_preserving_privacy(candidate_inputs).map_err(ImplementationError::new)?;

    Ok(payjoin
        .contribute_inputs(vec![selected_input])
        .map_err(ImplementationError::new)?
        .commit_inputs())
}

fn full<T: Into<Bytes>>(chunk: T) -> BoxBody<Bytes, hyper::Error> {
    Full::new(chunk.into()).map_err(|never| match never {}).boxed()
}

/// Read a request body, refusing more than the sender declared or
/// `MAX_CONTENT_LENGTH`, whichever is smaller.
async fn read_limited_request(body: Incoming) -> Result<Vec<u8>> {
    let expected_len = expected_length(body.size_hint().exact())?;
    read_limited_body(body.into_data_stream(), expected_len).await
}

/// Read a response body, refusing more than the receiver declared or
/// `MAX_CONTENT_LENGTH`, whichever is smaller.
async fn read_limited_response(response: reqwest::Response) -> Result<Vec<u8>> {
    let expected_len = expected_length(response.content_length())?;
    read_limited_body(response.bytes_stream(), expected_len).await
}

/// The number of bytes to accept for a body, given its declared length.
/// Bodies without one, such as chunked ones, may use up to the maximum.
fn expected_length(declared: Option<u64>) -> Result<usize> {
    match declared {
        Some(len) if len > MAX_CONTENT_LENGTH as u64 =>
            Err(anyhow!("Body of {len} bytes exceeds the maximum of {MAX_CONTENT_LENGTH} bytes")),
        Some(len) => Ok(len as usize),
        None => Ok(MAX_CONTENT_LENGTH),
    }
}

async fn read_limited_body<S, E>(mut stream: S, expected_len: usize) -> Result<Vec<u8>>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::error::Error + Send + Sync + 'static,
{
    let mut body = Vec::with_capacity(expected_len);

    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len() + chunk.len() > expected_len {
            return Err(anyhow!("Body exceeds expected size of {expected_len} bytes"));
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use hyper::body::Frame;

    use super::*;

    /// Wraps a body so it reports no exact size, the way a `Transfer-Encoding:
    /// chunked` response does, so the streaming check is the one exercised.
    struct UnknownLengthBody(reqwest::Body);

    impl Body for UnknownLengthBody {
        type Data = <reqwest::Body as Body>::Data;
        type Error = <reqwest::Body as Body>::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Pin::new(&mut self.0).poll_frame(cx)
        }
    }

    fn response(body: Vec<u8>) -> reqwest::Response { reqwest::Response::from(Response::new(body)) }

    fn chunked_response(body: Vec<u8>) -> reqwest::Response {
        let body = reqwest::Body::wrap(UnknownLengthBody(reqwest::Body::from(body)));
        let response = reqwest::Response::from(Response::new(body));
        assert_eq!(response.content_length(), None);
        response
    }

    #[tokio::test]
    async fn response_at_limit_is_read() {
        let body = read_limited_response(response(vec![0; MAX_CONTENT_LENGTH])).await.unwrap();
        assert_eq!(body.len(), MAX_CONTENT_LENGTH);

        let body =
            read_limited_response(chunked_response(vec![0; MAX_CONTENT_LENGTH])).await.unwrap();
        assert_eq!(body.len(), MAX_CONTENT_LENGTH);
    }

    #[tokio::test]
    async fn response_with_content_length_over_limit_is_rejected_before_reading() {
        let err =
            read_limited_response(response(vec![0; MAX_CONTENT_LENGTH + 1])).await.unwrap_err();
        assert!(err.to_string().contains(&format!("of {} bytes", MAX_CONTENT_LENGTH + 1)));
    }

    #[tokio::test]
    async fn chunked_response_over_limit_is_rejected() {
        assert!(read_limited_response(chunked_response(vec![0; MAX_CONTENT_LENGTH + 1]))
            .await
            .is_err());
    }

    #[test]
    fn expected_length_is_capped() {
        assert_eq!(expected_length(None).unwrap(), MAX_CONTENT_LENGTH);
        assert_eq!(expected_length(Some(10)).unwrap(), 10);
        assert_eq!(expected_length(Some(MAX_CONTENT_LENGTH as u64)).unwrap(), MAX_CONTENT_LENGTH);
        assert!(expected_length(Some(MAX_CONTENT_LENGTH as u64 + 1)).is_err());
    }

    #[tokio::test]
    async fn body_longer_than_expected_is_rejected() {
        let chunks = || {
            futures::stream::iter(vec![
                Ok::<_, std::io::Error>(Bytes::from_static(b"abc")),
                Ok(Bytes::from_static(b"def")),
            ])
        };
        assert_eq!(read_limited_body(chunks(), 6).await.unwrap(), b"abcdef");
        assert!(read_limited_body(chunks(), 5).await.is_err());
    }
}
