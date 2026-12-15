mod integration {
    use std::collections::HashMap;
    use std::str::FromStr;

    #[cfg(feature = "v2")]
    use bitcoin::bech32::primitives::decode::CheckedHrpstring;
    #[cfg(feature = "v2")]
    use bitcoin::bech32::NoChecksum;
    use bitcoin::policy::DEFAULT_MIN_RELAY_TX_FEE;
    use bitcoin::psbt::{Input as PsbtInput, Psbt};
    use bitcoin::{Amount, FeeRate, OutPoint, TxIn, TxOut, Weight};
    #[cfg(feature = "v1")]
    use payjoin::receive::v1::build_v1_pj_uri;
    use payjoin::receive::InputPair;
    use payjoin::{ImplementationError, PjUri, Request, Uri};
    #[cfg(feature = "v1")]
    use payjoin::{OutputSubstitution, Url};
    use payjoin_test_utils::bitcoind::vtype::ListUnspentItem;
    use payjoin_test_utils::bitcoind::AddressType;
    use payjoin_test_utils::{bitcoind, init_bitcoind_sender_receiver, init_tracing, BoxError};
    use serde_json::json;

    #[cfg(feature = "v1")]
    const EXAMPLE_URL: &str = "https://example.com";
    /// Transaction weight components for fee calculation
    /// Useful resource: https://bitcoin.stackexchange.com/a/84006
    const TX_HEADER_LEGACY_WEIGHT: u64 = 40;
    const TX_HEADER_WEIGHT: u64 = 42;
    const P2PKH_INPUT_WEIGHT: u64 = 592;
    #[cfg(feature = "v1")]
    const NESTED_P2WPKH_INPUT_WEIGHT: u64 = 364;
    const P2WPKH_INPUT_WEIGHT: u64 = 272;
    const P2TR_INPUT_WEIGHT: u64 = 230;
    const P2WPKH_OUTPUT_WEIGHT: u64 = 124;

    #[cfg(feature = "v1")]
    mod v1 {
        use payjoin::send::v1::SenderBuilder;
        use tracing::debug;

        use super::*;

        #[test]
        fn v1_to_v1_p2pkh() -> Result<(), BoxError> {
            init_tracing();
            let (_bitcoind, sender, receiver) = init_bitcoind_sender_receiver(
                Some(AddressType::Legacy),
                Some(AddressType::Legacy),
            )?;
            let expected_weight = Weight::from_wu(
                TX_HEADER_LEGACY_WEIGHT + (P2PKH_INPUT_WEIGHT * 2) + (P2WPKH_OUTPUT_WEIGHT * 2),
            )
            // bitcoin-cli wallet uses signature grinding to save one vbyte on the original PSBT.
            // subtract it here
            - Weight::from_vb_unchecked(1);
            do_v1_to_v1(sender, receiver, expected_weight)
        }

        #[test]
        fn v1_to_v1_nested_p2wpkh() -> Result<(), BoxError> {
            init_tracing();
            let (_bitcoind, sender, receiver) = init_bitcoind_sender_receiver(
                Some(AddressType::P2shSegwit),
                Some(AddressType::P2shSegwit),
            )?;
            let expected_weight = Weight::from_wu(
                TX_HEADER_WEIGHT + (NESTED_P2WPKH_INPUT_WEIGHT * 2) + (P2WPKH_OUTPUT_WEIGHT * 2),
            );
            do_v1_to_v1(sender, receiver, expected_weight)
        }

        #[test]
        fn v1_to_v1_p2wpkh() -> Result<(), BoxError> {
            init_tracing();
            let (_bitcoind, sender, receiver) = init_bitcoind_sender_receiver(
                Some(AddressType::Bech32),
                Some(AddressType::Bech32),
            )?;
            let expected_weight = Weight::from_wu(
                TX_HEADER_WEIGHT + (P2WPKH_INPUT_WEIGHT * 2) + (P2WPKH_OUTPUT_WEIGHT * 2),
            );
            do_v1_to_v1(sender, receiver, expected_weight)
        }

        #[test]
        fn v1_to_v1_taproot() -> Result<(), BoxError> {
            init_tracing();
            let (_bitcoind, sender, receiver) = init_bitcoind_sender_receiver(
                Some(AddressType::Bech32m),
                Some(AddressType::Bech32m),
            )?;
            let expected_weight = Weight::from_wu(
                TX_HEADER_WEIGHT
                    + (P2TR_INPUT_WEIGHT * 2)
                    + (P2WPKH_OUTPUT_WEIGHT * 2),
            )
            // bitcoin-cli wallet overestimates taproot inputs in the original PSBT by one vbyte:
            // https://github.com/payjoin/rust-payjoin/issues/369#issuecomment-2657539591
            // add it here
            + Weight::from_vb_unchecked(1);
            do_v1_to_v1(sender, receiver, expected_weight)
        }

        fn do_v1_to_v1(
            sender: bitcoind::Client,
            receiver: bitcoind::Client,
            expected_weight: Weight,
        ) -> Result<(), BoxError> {
            // Receiver creates the payjoin URI
            let pj_receiver_address = receiver.new_address()?;
            let mut pj_uri =
                build_v1_pj_uri(&pj_receiver_address, EXAMPLE_URL, OutputSubstitution::Enabled)?;
            pj_uri.set_amount(Amount::ONE_BTC);

            // **********************
            // Inside the Sender:
            // Sender create a funded PSBT (not broadcasted) to address with amount given in the pj_uri
            let uri = Uri::from_str(&pj_uri.to_string())
                .map_err(|e| e.to_string())?
                .assume_checked()
                .check_pj_supported()
                .map_err(|e| e.to_string())?;
            let psbt = build_original_psbt(&sender, &uri)?;
            debug!("Original psbt: {psbt:#?}");
            let (req, ctx) = SenderBuilder::new(psbt, uri)
                .build_with_additional_fee(Amount::from_sat(10000), None, FeeRate::ZERO, false)?
                .create_v1_post_request();
            let headers = HeaderMock::new(&req.body, req.content_type);

            // **********************
            // Inside the Receiver:
            // this data would transit from one party to another over the network in production
            let response = handle_v1_pj_request(req, headers, &receiver, None, None, None)?;
            // this response would be returned as http response to the sender

            // **********************
            // Inside the Sender:
            // Sender checks, signs, finalizes, extracts, and broadcasts
            let checked_payjoin_proposal_psbt = ctx.process_response(response.as_bytes())?;
            let network_fees = checked_payjoin_proposal_psbt.fee()?;
            let expected_fee = expected_weight * FeeRate::BROADCAST_MIN;
            assert_eq!(network_fees, expected_fee);
            let payjoin_tx = extract_pj_tx(&sender, checked_payjoin_proposal_psbt)?;
            sender.send_raw_transaction(&payjoin_tx)?;

            // Check resulting transaction and balances
            assert_eq!(payjoin_tx.input.len(), 2);
            assert_eq!(payjoin_tx.output.len(), 2);
            assert_eq!(
                receiver.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(51.0)?
            );
            assert_eq!(
                sender.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(49.0)? - network_fees
            );
            Ok(())
        }

        #[test]
        fn allow_mixed_input_scripts() -> Result<(), BoxError> {
            init_tracing();
            let (_bitcoind, sender, receiver) = init_bitcoind_sender_receiver(
                Some(AddressType::Bech32),
                Some(AddressType::P2shSegwit),
            )?;

            // Receiver creates the payjoin URI
            let pj_receiver_address = receiver.new_address()?;
            let mut pj_uri =
                build_v1_pj_uri(&pj_receiver_address, EXAMPLE_URL, OutputSubstitution::Enabled)?;
            pj_uri.set_amount(Amount::ONE_BTC);

            // **********************
            // Inside the Sender:
            // Sender create a funded PSBT (not broadcasted) to address with amount given in the pj_uri
            let uri = Uri::from_str(&pj_uri.to_string())
                .map_err(|e| e.to_string())?
                .assume_checked()
                .check_pj_supported()
                .map_err(|e| e.to_string())?;
            let psbt = build_original_psbt(&sender, &uri)?;
            debug!("Original psbt: {psbt:#?}");
            let (req, _ctx) = SenderBuilder::new(psbt, uri)
                .build_with_additional_fee(Amount::from_sat(10000), None, FeeRate::ZERO, false)?
                .create_v1_post_request();
            let headers = HeaderMock::new(&req.body, req.content_type);

            // **********************
            // Inside the Receiver:
            // This should NOT error because the receiver is attempting to introduce mixed input script types
            assert!(handle_v1_pj_request(req, headers, &receiver, None, None, None).is_ok());
            Ok(())
        }
    }

    #[cfg(all(feature = "io", feature = "v2", feature = "_manual-tls"))]
    mod v2 {
        #[cfg(feature = "v1")]
        use std::sync::Arc;
        use std::time::Duration;

        use bitcoin::{Address, Transaction};
        #[cfg(feature = "v1")]
        use http::StatusCode;
        use payjoin::persist::OptionalTransitionOutcome;
        use payjoin::receive::v2::{
            replay_event_log as replay_receiver_event_log, InitialReceiver, Initialized, Monitor,
            PayjoinProposal, ReceiveSession, Receiver, ReceiverBuilder, ResolvedBy, SessionStatus,
            UncheckedOriginalPayload,
        };
        use payjoin::send::v2::{
            replay_event_log as replay_sender_event_log, InitialSender, Sender, SenderBuilder,
            WithReplyKey,
        };
        use payjoin::send::ResponseError;
        use payjoin::{OhttpKeys, PjParam, PjUri};
        use payjoin_test_utils::{
            BoxSendSyncError, InMemoryPersister, SessionPersister, TestServices,
        };
        #[cfg(feature = "v1")]
        use reqwest::Client;
        use reqwest::Response;

        use super::*;

        /// The receiver of a session without the post-quantum layer, whose URI can be shared at
        /// once.
        fn initialized(receiver: InitialReceiver) -> Receiver<Initialized> {
            match receiver {
                InitialReceiver::Initialized(receiver) => receiver,
                other => panic!("expected a classic receiver, got {other:?}"),
            }
        }

        /// The sender of a URI without the post-quantum layer, ready to post its Original PSBT.
        fn with_reply_key(sender: InitialSender) -> Sender<WithReplyKey> {
            match sender {
                InitialSender::WithReplyKey(sender) => sender,
                other => panic!("expected a classic sender, got {other:?}"),
            }
        }

        /// Build a v2 sender the way a wallet does: match the URI's `pj` parameter and
        /// hand the v2 parts to `from_parts`.
        fn sender_builder(psbt: Psbt, pj_uri: &PjUri) -> SenderBuilder {
            match pj_uri.extras().pj_param() {
                PjParam::V2(pj_param) =>
                    SenderBuilder::from_parts(psbt, pj_param, pj_uri.address(), pj_uri.amount()),
                _ => panic!("v2 receiver issued a v1 payjoin URI"),
            }
        }

        /// Possible actions the sender can take after receiving the Payjoin proposal from the
        /// receiver.
        ///
        /// NOTE: This list is not finalized, as how the receiver can monitor non-segwit
        /// sender addresses are still pending implementation: https://github.com/payjoin/rust-payjoin/issues/1214
        enum SenderFinalAction {
            SignAndBroadcastPayjoinProposal,
            BroadcastFallbackTransaction,
        }

        #[tokio::test]
        async fn test_bad_ohttp_keys() -> Result<(), BoxSendSyncError> {
            let bytes = CheckedHrpstring::new::<NoChecksum>(
                "OH1QYPM5JXYNS754Y4R45QWE336QFX6ZR8DQGVQCULVZTV20TFVEYDMFQC",
            )?
            .byte_iter()
            .collect::<Vec<u8>>();
            let bad_ohttp_keys = OhttpKeys::try_from(&bytes[..]).expect("Invalid OhttpKeys");

            let mut services = TestServices::initialize().await?;
            let result = tokio::select!(
            err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
            res = try_request_with_bad_keys(&services, bad_ohttp_keys) => res
            );

            assert_eq!(
                result?.headers().get("content-type").expect("content type should be present"),
                "application/problem+json"
            );

            async fn try_request_with_bad_keys(
                services: &TestServices,
                bad_ohttp_keys: OhttpKeys,
            ) -> Result<Response, BoxSendSyncError> {
                let agent = services.http_agent();
                services.wait_for_services_ready().await?;
                let mock_address = Address::from_str("tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4")?
                    .assume_checked();
                let persister = InMemoryPersister::default();
                let bad_initializer = ReceiverBuilder::new(
                    mock_address,
                    services.directory_url().as_str(),
                    bad_ohttp_keys,
                )?
                .build()
                .save(&persister)?;
                let bad_initializer = initialized(bad_initializer);
                let (req, _ctx) =
                    bad_initializer.create_poll_request(services.ohttp_relay_url().as_str())?;
                agent
                    .post(req.url)
                    .header("Content-Type", req.content_type)
                    .body(req.body)
                    .send()
                    .await
                    .map_err(|e| e.into())
            }

            Ok(())
        }

        #[tokio::test]
        async fn test_session_expiration() -> Result<(), BoxSendSyncError> {
            init_tracing();
            let mut services = TestServices::initialize().await?;
            let result = tokio::select!(
            err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
            err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
            res = do_expiration_tests(&services) => res
            );

            assert!(result.is_ok(), "v2 send receive failed: {:#?}", result.unwrap_err());

            async fn do_expiration_tests(services: &TestServices) -> Result<(), BoxError> {
                let (_bitcoind, sender, receiver) = init_bitcoind_sender_receiver(None, None)?;
                services.wait_for_services_ready().await?;
                let ohttp_keys = services.fetch_ohttp_keys().await?;
                let recv_persister = InMemoryPersister::default();
                let send_persister = InMemoryPersister::default();
                // **********************
                // Inside the Receiver:
                let address = receiver.new_address()?;
                // test session with expiration in the past
                let expired_receiver =
                    ReceiverBuilder::new(address, services.directory_url().as_str(), ohttp_keys)?
                        .with_expiration(Duration::from_secs(0))
                        .build()
                        .save(&recv_persister)?;
                let expired_receiver = initialized(expired_receiver);
                match expired_receiver.create_poll_request(services.ohttp_relay_url().as_str()) {
                    // Internal error types are private, so check against a string
                    Err(err) => assert!(err.to_string().contains("expired")),
                    _ => panic!("Expired receive session should error"),
                };

                // **********************
                // Inside the Sender:
                let psbt = build_original_psbt(&sender, &expired_receiver.pj_uri())?;
                // Test that an expired pj_url errors
                let expired_req_ctx = sender_builder(psbt, &expired_receiver.pj_uri())
                    .build_non_incentivizing(FeeRate::BROADCAST_MIN)?
                    .save(&send_persister)?;
                let expired_req_ctx = with_reply_key(expired_req_ctx);

                match expired_req_ctx.create_v2_post_request(services.ohttp_relay_url().as_str()) {
                    // Internal error types are private, so check against a string
                    Err(err) => assert!(err.to_string().contains("expired")),
                    _ => panic!("Expired send session should error"),
                };
                Ok(())
            }

            Ok(())
        }

        #[tokio::test]
        async fn test_err_response() -> Result<(), BoxSendSyncError> {
            init_tracing();
            let mut services = TestServices::initialize().await?;
            let result = tokio::select!(
            err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
            err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
            res = do_err_test(&services) => res
            );

            assert!(result.is_ok(), "v2 send receive failed: {:#?}", result.unwrap_err());

            async fn do_err_test(services: &TestServices) -> Result<(), BoxError> {
                let (_bitcoind, sender, receiver) = init_bitcoind_sender_receiver(None, None)?;
                let agent = services.http_agent();
                services.wait_for_services_ready().await?;
                let ohttp_keys = services.fetch_ohttp_keys().await?;
                let persister = InMemoryPersister::default();
                let sender_persister = InMemoryPersister::default();
                // **********************
                // Inside the Receiver:
                let address = receiver.new_address()?;

                let session =
                    ReceiverBuilder::new(address, services.directory_url().as_str(), ohttp_keys)?
                        .build()
                        .save(&persister)?;
                let session = initialized(session);
                println!("session: {:#?}", session);
                // Poll receive request
                let (req, ctx) =
                    session.create_poll_request(services.ohttp_relay_url().as_str())?;
                let response = agent
                    .post(req.url)
                    .header("Content-Type", req.content_type)
                    .body(req.body)
                    .send()
                    .await?;
                assert!(response.status().is_success(), "error response: {}", response.status());
                let response_body = session
                    .process_response(response.bytes().await?.to_vec().as_slice(), ctx)
                    .save(&persister)?;
                // No proposal yet since sender has not responded
                let session =
                    if let OptionalTransitionOutcome::Stasis(current_state) = response_body {
                        current_state
                    } else {
                        panic!("Should still be in initialized state")
                    };

                // **********************
                // Inside the Sender:
                // Create a funded PSBT (not broadcasted) to address with amount given in the pj_uri
                let pj_uri = Uri::from_str(&session.pj_uri().to_string())
                    .map_err(|e| e.to_string())?
                    .assume_checked()
                    .check_pj_supported()
                    .map_err(|e| e.to_string())?;
                let psbt = build_sweep_psbt(&sender, &pj_uri)?;
                let req_ctx = sender_builder(psbt, &pj_uri)
                    .build_recommended(FeeRate::BROADCAST_MIN)?
                    .save(&sender_persister)?;
                let req_ctx = with_reply_key(req_ctx);
                let (Request { url, body, content_type, .. }, send_ctx) =
                    req_ctx.create_v2_post_request(services.ohttp_relay_url().as_str())?;
                let response =
                    agent.post(url).header("Content-Type", content_type).body(body).send().await?;
                tracing::info!("Response: {:#?}", &response);
                assert!(response.status().is_success(), "error response: {}", response.status());
                let req_ctx = req_ctx
                    .process_response(&response.bytes().await?, send_ctx)
                    .save(&sender_persister)?;

                // POST Original PSBT

                // **********************
                // Inside the Receiver:

                // GET fallback psbt
                let (req, ctx) =
                    session.create_poll_request(services.ohttp_relay_url().as_str())?;
                let response = agent
                    .post(req.url)
                    .header("Content-Type", req.content_type)
                    .body(req.body)
                    .send()
                    .await?;
                // POST payjoin
                let outcome = session
                    .process_response(response.bytes().await?.to_vec().as_slice(), ctx)
                    .save(&persister)?;
                let proposal = if let OptionalTransitionOutcome::Progress(psbt) = outcome {
                    psbt
                } else {
                    panic!("proposal should exist");
                };

                // Progress past the first typestate so we can send a encrypted error response
                // TODO: when the reply key is being persisted as its own session event we can fail at the
                // unchecked original typestate
                let proposal = proposal.assume_interactive_receiver().save(&persister)?;

                // Generate replyable error
                let server_error = proposal
                    .clone()
                    .check_inputs_not_owned(&mut |_| Ok(true))
                    .save(&persister)
                    .expect_err("should fail")
                    .api_error()
                    .expect("expected api error");
                match server_error {
                    payjoin::receive::Error::Protocol(
                        payjoin::receive::ProtocolError::OriginalPayload(_),
                    ) => {}
                    server_error =>
                        panic!("expected original payload rejection, got: {server_error:#?}"),
                }

                let (session, session_history) = replay_receiver_event_log(&persister)?;
                assert_eq!(session_history.status(), SessionStatus::Active);
                let has_error = match session {
                    ReceiveSession::HasReplyableError(r) => r,
                    _ => panic!("Expected HasError"),
                };
                let (err_req, err_ctx) =
                    has_error.create_error_request(services.ohttp_relay_url().as_str())?;
                let err_response = agent
                    .post(err_req.url)
                    .header("Content-Type", err_req.content_type)
                    .body(err_req.body)
                    .send()
                    .await?;

                let err_bytes = err_response.bytes().await?;
                has_error.process_error_response(&err_bytes, err_ctx).save(&persister)?;

                // The error response was sent successfully and the source state
                // carried a fallback transaction, so the session is now waiting
                // on the wallet to acknowledge the fallback obligation.
                let (session, session_history) = replay_receiver_event_log(&persister)?;
                assert_eq!(session_history.status(), SessionStatus::PendingFallback);
                let pending = match session {
                    ReceiveSession::PendingFallback(r) => r,
                    _ => panic!("Expected PendingFallback"),
                };
                pending.close().save(&persister)?;

                // After the wallet closes, the session terminates with a Failed status.
                let (_, session_history) = replay_receiver_event_log(&persister)?;
                assert_eq!(session_history.status(), SessionStatus::Failed);

                // Check that we can read the error response as a sender
                let (req, ctx) =
                    req_ctx.create_poll_request(services.ohttp_relay_url().as_str())?;
                let response = agent
                    .post(req.url)
                    .header("Content-Type", req.content_type)
                    .body(req.body)
                    .send()
                    .await?;
                assert!(response.status().is_success(), "error response: {}", response.status());
                let reply_error = req_ctx
                    .process_response(&response.bytes().await?, ctx)
                    .save(&sender_persister)
                    .expect_err("Should be a fatal error");

                let api_error = reply_error.api_error().expect("expecting error from API");
                match api_error {
                    ResponseError::WellKnown(well_known_error) => {
                        assert_eq!(
                            well_known_error.to_string(),
                            "The receiver rejected the original PSBT."
                        );
                    }
                    _ => panic!("Expected Unrecognized error, got {:?}", api_error),
                }

                Ok(())
            }

            Ok(())
        }

        #[tokio::test]
        async fn v2_to_v2_p2pkh() -> Result<(), BoxSendSyncError> {
            init_tracing();
            let mut services = TestServices::initialize().await?;
            let expected_weight = Weight::from_wu(
                TX_HEADER_LEGACY_WEIGHT + (P2PKH_INPUT_WEIGHT * 2) + P2WPKH_OUTPUT_WEIGHT,
            )
            // bitcoin-cli wallet uses signature grinding to save one vbyte on the original PSBT.
            // subtract it here
            - Weight::from_vb_unchecked(1);
            let expected_fee = expected_weight * FeeRate::BROADCAST_MIN;

            let (_bitcoind, sender, receiver) =
                init_bitcoind_sender_receiver(Some(AddressType::Legacy), Some(AddressType::Legacy))
                    .expect("should be able to initialize the sender and the receiver");
            let recv_persister = InMemoryPersister::default();
            let send_persister = InMemoryPersister::default();

            let result = tokio::select!(
                err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
                err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
                res = do_v2_to_v2(&services, &receiver, &sender, &recv_persister, &send_persister, SenderFinalAction::SignAndBroadcastPayjoinProposal) => res
            );

            assert!(result.is_ok(), "v2 p2pkh send receive failed: {:#?}", result.unwrap_err());

            let (broadcasted_transaction, monitoring_payment) = result.unwrap();

            // Sender should have sent the entire value of their UTXO to receiver (minus fees).
            assert_eq!(broadcasted_transaction.input.len(), 2);
            assert_eq!(broadcasted_transaction.output.len(), 1);
            assert_eq!(
                receiver.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(100.0)? - expected_fee
            );
            assert_eq!(
                sender.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(0.0)?
            );

            // The sender's non-SegWit signature changes the Payjoin txid.
            let resolution = monitoring_payment
                .classify_tx(&broadcasted_transaction)
                .expect("the transaction spends the sender's inputs");
            assert_eq!(resolution.resolved_by(), ResolvedBy::Payjoin);
            monitoring_payment
                .close(resolution)
                .save(&recv_persister)
                .expect("receiver should successfully close the session");

            let (_session, session_history) = replay_receiver_event_log(&recv_persister)?;
            assert_eq!(
                recv_persister.load().unwrap().last(),
                Some(payjoin::receive::v2::SessionEvent::Closed(
                    payjoin::receive::v2::SessionOutcome::PayjoinProposalSent
                )),
            );
            assert_eq!(session_history.status(), SessionStatus::Completed);
            Ok(())
        }

        #[tokio::test]
        async fn v2_to_v2_p2wpkh() -> Result<(), BoxSendSyncError> {
            init_tracing();
            let mut services = TestServices::initialize().await?;
            let expected_weight = Weight::from_wu(
                TX_HEADER_WEIGHT + (P2WPKH_INPUT_WEIGHT * 2) + P2WPKH_OUTPUT_WEIGHT,
            );
            let expected_fee = expected_weight * FeeRate::BROADCAST_MIN;

            let (_bitcoind, sender, receiver) =
                init_bitcoind_sender_receiver(Some(AddressType::Bech32), Some(AddressType::Bech32))
                    .expect("should be able to initialize the sender and the receiver");
            let recv_persister = InMemoryPersister::default();
            let send_persister = InMemoryPersister::default();

            let result = tokio::select!(
                err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
                err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
                res = do_v2_to_v2(&services, &receiver, &sender, &recv_persister, &send_persister, SenderFinalAction::SignAndBroadcastPayjoinProposal) => res
            );

            assert!(result.is_ok(), "v2 p2wpkh send receive failed: {:#?}", result.unwrap_err());

            let (broadcasted_transaction, monitoring_payment) = result.unwrap();

            // Sender should have sent the entire value of their UTXO to receiver (minus fees).
            assert_eq!(broadcasted_transaction.input.len(), 2);
            assert_eq!(broadcasted_transaction.output.len(), 1);
            assert_eq!(
                receiver.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(100.0)? - expected_fee
            );
            assert_eq!(
                sender.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(0.0)?
            );

            let found_tx = receiver
                .get_raw_transaction(broadcasted_transaction.compute_txid())?
                .transaction()
                .expect("transaction should be decodable");
            let resolution = monitoring_payment
                .classify_tx(&found_tx)
                .expect("the transaction spends the sender's inputs");
            assert_eq!(resolution.resolved_by(), ResolvedBy::Payjoin);
            monitoring_payment
                .close(resolution)
                .save(&recv_persister)
                .expect("receiver should successfully close the session");

            let (_session, session_history) = replay_receiver_event_log(&recv_persister)?;
            assert_eq!(
                recv_persister.load().unwrap().last(),
                Some(payjoin::receive::v2::SessionEvent::Closed(
                    payjoin::receive::v2::SessionOutcome::PayjoinProposalSent
                )),
            );
            assert_eq!(session_history.status(), SessionStatus::Completed);
            Ok(())
        }

        #[tokio::test]
        async fn v2_to_v2_taproot() -> Result<(), BoxSendSyncError> {
            init_tracing();
            let mut services = TestServices::initialize().await?;
            let expected_weight = Weight::from_wu(
                TX_HEADER_WEIGHT
                    + (P2TR_INPUT_WEIGHT * 2)
                    + P2WPKH_OUTPUT_WEIGHT,
            )
            // bitcoin-cli wallet overestimates taproot inputs in the original PSBT by one vbyte:
            // https://github.com/payjoin/rust-payjoin/issues/369#issuecomment-2657539591
            // add it here
            + Weight::from_vb_unchecked(1);
            let expected_fee = expected_weight * FeeRate::BROADCAST_MIN;

            let (_bitcoind, sender, receiver) = init_bitcoind_sender_receiver(
                Some(AddressType::Bech32m),
                Some(AddressType::Bech32m),
            )
            .expect("should be able to initialize the sender and the receiver");
            let recv_persister = InMemoryPersister::default();
            let send_persister = InMemoryPersister::default();

            let result = tokio::select!(
                err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
                err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
                res = do_v2_to_v2(&services, &receiver, &sender, &recv_persister, &send_persister, SenderFinalAction::SignAndBroadcastPayjoinProposal) => res
            );

            assert!(result.is_ok(), "v2 taproot send receive failed: {:#?}", result.unwrap_err());

            let (broadcasted_transaction, monitoring_payment) = result.unwrap();

            // Sender should have sent the entire value of their UTXO to receiver (minus fees).
            assert_eq!(broadcasted_transaction.input.len(), 2);
            assert_eq!(broadcasted_transaction.output.len(), 1);
            assert_eq!(
                receiver.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(100.0)? - expected_fee
            );
            assert_eq!(
                sender.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(0.0)?
            );

            let found_tx = receiver
                .get_raw_transaction(broadcasted_transaction.compute_txid())?
                .transaction()
                .expect("transaction should be decodable");
            let resolution = monitoring_payment
                .classify_tx(&found_tx)
                .expect("the transaction spends the sender's inputs");
            assert_eq!(resolution.resolved_by(), ResolvedBy::Payjoin);
            monitoring_payment
                .close(resolution)
                .save(&recv_persister)
                .expect("receiver should successfully close the session");

            let (_session, session_history) = replay_receiver_event_log(&recv_persister)?;
            assert_eq!(
                recv_persister.load().unwrap().last(),
                Some(payjoin::receive::v2::SessionEvent::Closed(
                    payjoin::receive::v2::SessionOutcome::PayjoinProposalSent
                )),
            );
            assert_eq!(session_history.status(), SessionStatus::Completed);
            Ok(())
        }

        #[tokio::test]
        async fn v2_to_v2_fallback_tx_broadcast() -> Result<(), BoxSendSyncError> {
            init_tracing();
            let mut services = TestServices::initialize().await?;
            let expected_weight =
                Weight::from_wu(TX_HEADER_WEIGHT + P2WPKH_INPUT_WEIGHT + P2WPKH_OUTPUT_WEIGHT);
            let expected_fee = expected_weight * FeeRate::BROADCAST_MIN;

            let (_bitcoind, sender, receiver) =
                init_bitcoind_sender_receiver(Some(AddressType::Bech32), Some(AddressType::Bech32))
                    .expect("should be able to initialize the sender and the receiver");
            let recv_persister = InMemoryPersister::default();
            let send_persister = InMemoryPersister::default();

            let result = tokio::select!(
                err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
                err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
                res = do_v2_to_v2(&services, &receiver, &sender, &recv_persister, &send_persister, SenderFinalAction::BroadcastFallbackTransaction) => res
            );

            assert!(
                result.is_ok(),
                "v2 send receive with fallback broadcast failed: {:#?}",
                result.unwrap_err()
            );

            let (broadcasted_transaction, monitoring_payment) = result.unwrap();

            // Fallback transaction was broadcasted, so there will only be a single input.
            assert_eq!(broadcasted_transaction.input.len(), 1);
            assert_eq!(broadcasted_transaction.output.len(), 1);
            assert_eq!(
                receiver.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(50.0)? - expected_fee
            );
            assert_eq!(
                sender.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(0.0)?
            );

            let found_tx = receiver
                .get_raw_transaction(broadcasted_transaction.compute_txid())?
                .transaction()
                .expect("transaction should be decodable");
            let resolution = monitoring_payment
                .classify_tx(&found_tx)
                .expect("the transaction spends the sender's inputs");
            assert_eq!(resolution.resolved_by(), ResolvedBy::Fallback);
            monitoring_payment
                .close(resolution)
                .save(&recv_persister)
                .expect("receiver should successfully close the session");

            let (_session, session_history) = replay_receiver_event_log(&recv_persister)?;
            assert_eq!(
                recv_persister.load().unwrap().last(),
                Some(payjoin::receive::v2::SessionEvent::Closed(
                    payjoin::receive::v2::SessionOutcome::PayjoinProposalSent
                )),
            );
            assert_eq!(session_history.status(), SessionStatus::Completed);
            Ok(())
        }

        /// Helper function for running a Payjoin v2 session. Uses the `sender_final_action`
        /// parameter to determine what action the sender will take after they receive the Payjoin
        /// proposal from the receiver.
        ///
        /// Returns the transaction which the sender broadcasts and the state of the Receiver
        /// before they begin monitoring ([`Receiver<Monitor>`]) so that different tests can modify
        /// how the receiver is going to validate the action the sender takes.
        async fn do_v2_to_v2<R, S>(
            services: &TestServices,
            receiver: &bitcoind::Client,
            sender: &bitcoind::Client,
            recv_persister: &R,
            send_persister: &S,
            sender_final_action: SenderFinalAction,
        ) -> Result<(Transaction, Receiver<Monitor>), BoxError>
        where
            R: SessionPersister<SessionEvent = payjoin::receive::v2::SessionEvent>,
            S: SessionPersister<SessionEvent = payjoin::send::v2::SessionEvent>,
        {
            let agent = services.http_agent();
            services.wait_for_services_ready().await?;
            let ohttp_keys = services.fetch_ohttp_keys().await?;
            // **********************
            // Inside the Receiver:
            let address = receiver.new_address()?;

            // test session with expiration in the future
            let session =
                ReceiverBuilder::new(address, services.directory_url().as_str(), ohttp_keys)?
                    .build()
                    .save(recv_persister)?;
            let session = initialized(session);
            println!("session: {:#?}", session);
            // Poll receive request
            let (req, ctx) = session.create_poll_request(services.ohttp_relay_url().as_str())?;
            let response = agent
                .post(req.url)
                .header("Content-Type", req.content_type)
                .body(req.body)
                .send()
                .await?;
            assert!(response.status().is_success(), "error response: {}", response.status());
            let response_body = session
                .process_response(response.bytes().await?.to_vec().as_slice(), ctx)
                .save(recv_persister)?;
            // No proposal yet since sender has not responded
            let session = if let OptionalTransitionOutcome::Stasis(current_state) = response_body {
                current_state
            } else {
                panic!("Should still be in initialized state")
            };

            // **********************
            // Inside the Sender:
            // Create a funded PSBT (not broadcasted) to address with amount given in the pj_uri
            let pj_uri = Uri::from_str(&session.pj_uri().to_string())
                .map_err(|e| e.to_string())?
                .assume_checked()
                .check_pj_supported()
                .map_err(|e| e.to_string())?;
            let psbt = build_sweep_psbt(sender, &pj_uri)?;
            let req_ctx = sender_builder(psbt, &pj_uri)
                .build_recommended(FeeRate::BROADCAST_MIN)?
                .save(send_persister)?;
            let req_ctx = with_reply_key(req_ctx);
            let (Request { url, body, content_type, .. }, send_ctx) =
                req_ctx.create_v2_post_request(services.ohttp_relay_url().as_str())?;
            let response =
                agent.post(url).header("Content-Type", content_type).body(body).send().await?;
            tracing::info!("Response: {:#?}", &response);
            assert!(response.status().is_success(), "error response: {}", response.status());
            let send_ctx = req_ctx
                .process_response(&response.bytes().await?, send_ctx)
                .save(send_persister)?;
            // POST Original PSBT

            // **********************
            // Inside the Receiver:

            // GET fallback psbt
            let (req, ctx) = session.create_poll_request(services.ohttp_relay_url().as_str())?;
            let response = agent
                .post(req.url)
                .header("Content-Type", req.content_type)
                .body(req.body)
                .send()
                .await?;
            // POST payjoin
            let outcome = session
                .process_response(response.bytes().await?.to_vec().as_slice(), ctx)
                .save(recv_persister)?;
            let proposal = if let OptionalTransitionOutcome::Progress(psbt) = outcome {
                psbt
            } else {
                panic!("proposal should exist");
            };
            let payjoin_proposal =
                handle_directory_proposal(receiver, proposal, recv_persister, None)?;
            let (req, ctx) =
                payjoin_proposal.create_post_request(services.ohttp_relay_url().as_str())?;
            let response = agent
                .post(req.url)
                .header("Content-Type", req.content_type)
                .body(req.body)
                .send()
                .await?;
            let monitoring_payment = payjoin_proposal
                .process_response(&response.bytes().await?, ctx)
                .save(recv_persister)?;

            // **********************
            // Inside the Sender:
            // Sender checks, signs, finalizes, constructs, and broadcasts
            // Replay post fallback to get the response
            let (Request { url, body, content_type, .. }, ohttp_ctx) =
                send_ctx.create_poll_request(services.ohttp_relay_url().as_str())?;
            let response =
                agent.post(url).header("Content-Type", content_type).body(body).send().await?;
            tracing::info!("Response: {:#?}", &response);
            let response = send_ctx
                .process_response(&response.bytes().await?, ohttp_ctx)
                .save(send_persister)
                .expect("psbt should exist");

            let checked_payjoin_proposal_psbt =
                if let OptionalTransitionOutcome::Progress(psbt) = response {
                    psbt
                } else {
                    panic!("psbt should exist");
                };

            let broadcasted_transaction = match sender_final_action {
                SenderFinalAction::SignAndBroadcastPayjoinProposal =>
                    extract_pj_tx(sender, checked_payjoin_proposal_psbt.clone())?,
                SenderFinalAction::BroadcastFallbackTransaction =>
                    replay_sender_event_log(send_persister)?.1.fallback_tx(),
            };
            sender.send_raw_transaction(&broadcasted_transaction)?;
            Ok((broadcasted_transaction, monitoring_payment))
        }

        #[cfg(feature = "v1")]
        #[test]
        fn v2_to_v1() -> Result<(), BoxError> {
            init_tracing();
            let (_bitcoind, sender, receiver) = init_bitcoind_sender_receiver(None, None)?;
            // Receiver creates the payjoin URI
            let pj_receiver_address = receiver.new_address()?;
            let mut pj_uri =
                build_v1_pj_uri(&pj_receiver_address, EXAMPLE_URL, OutputSubstitution::Enabled)?;
            pj_uri.set_amount(Amount::ONE_BTC);

            // **********************
            // Inside the Sender:
            // Create a funded PSBT (not broadcasted) to address with amount given in the pj_uri
            let pj_uri = Uri::from_str(&pj_uri.to_string())
                .map_err(|e| e.to_string())?
                .assume_checked()
                .check_pj_supported()
                .map_err(|e| e.to_string())?;
            // FIXME this test no longer sends v2 to v1 because that concept is gone and should now be
            // Handled by the implementation. Therefore, the e2e test should now test v2-capable sender
            // successfully sending to v1.
            assert!(matches!(pj_uri.extras().pj_param(), payjoin::PjParam::V1(_)));
            let psbt = build_original_psbt(&sender, &pj_uri)?;
            let req_ctx = payjoin::send::v1::SenderBuilder::new(psbt, pj_uri)
                .build_recommended(FeeRate::BROADCAST_MIN)?;
            let (req, ctx) = req_ctx.create_v1_post_request();
            let headers = HeaderMock::new(&req.body, req.content_type);

            // **********************
            // Inside the Receiver:
            // this data would transit from one party to another over the network in production
            let response = handle_v1_pj_request(req, headers, &receiver, None, None, None)?;
            // this response would be returned as http response to the sender

            // **********************
            // Inside the Sender:
            // Sender checks, signs, finalizes, constructs, and broadcasts
            let checked_payjoin_proposal_psbt = ctx.process_response(response.as_bytes())?;
            let network_fees = checked_payjoin_proposal_psbt.fee()?;
            let expected_weight = Weight::from_wu(
                TX_HEADER_WEIGHT + (P2WPKH_INPUT_WEIGHT * 2) + (P2WPKH_OUTPUT_WEIGHT * 2),
            );
            let expected_fee = expected_weight * FeeRate::BROADCAST_MIN;
            assert_eq!(network_fees, expected_fee);
            let payjoin_tx = extract_pj_tx(&sender, checked_payjoin_proposal_psbt)?;
            sender.send_raw_transaction(&payjoin_tx)?;

            // Check resulting transaction and balances
            assert_eq!(payjoin_tx.input.len(), 2);
            assert_eq!(payjoin_tx.output.len(), 2);
            assert_eq!(
                receiver.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(51.0)?
            );
            assert_eq!(
                sender.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(49.0)? - network_fees
            );
            Ok(())
        }

        #[cfg(feature = "v1")]
        #[tokio::test]
        async fn v1_to_v2() -> Result<(), BoxSendSyncError> {
            init_tracing();
            let mut services = TestServices::initialize().await?;
            let result = tokio::select!(
            err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
            err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
            res = do_v1_to_v2(&services) => res
            );

            assert!(result.is_ok(), "v2 send receive failed: {:#?}", result.unwrap_err());

            async fn do_v1_to_v2(services: &TestServices) -> Result<(), BoxError> {
                let (_bitcoind, sender, receiver) = init_bitcoind_sender_receiver(None, None)?;
                let agent = services.http_agent();
                services.wait_for_services_ready().await?;
                let ohttp_keys = services.fetch_ohttp_keys().await?;
                let recv_persister = InMemoryPersister::default();
                let address = receiver.new_address()?;
                let session = ReceiverBuilder::new(
                    address,
                    services.directory_url().as_str(),
                    ohttp_keys.clone(),
                )?
                .build()
                .save(&recv_persister)?;
                let session = initialized(session);

                // **********************
                // Inside the V1 Sender:
                // Create a funded PSBT (not broadcasted) to address with amount given in the pj_uri
                let pj_uri = Uri::from_str(&session.pj_uri().to_string())
                    .map_err(|e| e.to_string())?
                    .assume_checked()
                    .check_pj_supported()
                    .map_err(|e| e.to_string())?;
                let psbt = build_original_psbt(&sender, &pj_uri)?;
                let req_ctx = payjoin::send::v1::SenderBuilder::new(psbt, pj_uri)
                    .build_with_additional_fee(
                        Amount::from_sat(10000),
                        None,
                        FeeRate::ZERO,
                        false,
                    )?;
                let (Request { url, body, content_type, .. }, send_ctx) =
                    req_ctx.create_v1_post_request();
                tracing::info!("send fallback v1 to offline receiver fail");
                let res = agent
                    .post(url.clone())
                    .header("Content-Type", content_type)
                    .body(body.clone())
                    .send()
                    .await;
                assert!(res?.status() == StatusCode::SERVICE_UNAVAILABLE);

                // **********************
                // Inside the Receiver:
                let agent_clone: Arc<Client> = agent.clone();
                let receiver: Arc<bitcoind::Client> = Arc::new(receiver);
                let receiver_clone = receiver.clone();
                let ohttp_relay = services.ohttp_relay_url().to_string();
                let receiver_loop = tokio::task::spawn(async move {
                    let agent_clone = agent_clone.clone();
                    let proposal = loop {
                        let (req, ctx) = session.create_poll_request(&ohttp_relay)?;
                        let response = agent_clone
                            .post(req.url)
                            .header("Content-Type", req.content_type)
                            .body(req.body)
                            .send()
                            .await?;

                        if response.status() == 200 {
                            let proposal = session
                                .clone()
                                .process_response(response.bytes().await?.to_vec().as_slice(), ctx)
                                .save(&recv_persister)?;
                            if let OptionalTransitionOutcome::Progress(unchecked_proposal) =
                                proposal
                            {
                                break unchecked_proposal.clone();
                            } else {
                                tracing::info!(
                                    "No response yet for POST payjoin request, retrying some seconds"
                                );
                            }
                        } else {
                            tracing::error!("Unexpected response status: {}", response.status());
                            panic!("Unexpected response status: {}", response.status())
                        }
                    };
                    let payjoin_proposal =
                        handle_directory_proposal(&receiver_clone, proposal, &recv_persister, None)
                            .map_err(|e| e.to_string())?;
                    // Respond with payjoin psbt within the time window the sender is willing to wait
                    // this response would be returned as http response to the sender
                    let (req, ctx) = payjoin_proposal.create_post_request(ohttp_relay)?;
                    let response = agent_clone
                        .post(req.url)
                        .header("Content-Type", req.content_type)
                        .body(req.body)
                        .send()
                        .await?;
                    payjoin_proposal
                        .process_response(&response.bytes().await?, ctx)
                        .save(&recv_persister)
                        .map_err(|e| e.to_string())?;
                    Ok::<_, BoxSendSyncError>(())
                });

                // **********************
                // send fallback v1 to online receiver
                tracing::info!("send fallback v1 to online receiver should succeed");
                let response =
                    agent.post(url).header("Content-Type", content_type).body(body).send().await?;
                tracing::info!("Response: {:#?}", &response);
                assert!(response.status().is_success(), "error response: {}", response.status());

                let checked_payjoin_proposal_psbt =
                    send_ctx.process_response(&response.bytes().await?)?;
                let network_fees = checked_payjoin_proposal_psbt.fee()?;
                let expected_weight = Weight::from_wu(
                    TX_HEADER_WEIGHT + (P2WPKH_INPUT_WEIGHT * 2) + (P2WPKH_OUTPUT_WEIGHT * 2),
                );
                let expected_fee = expected_weight * FeeRate::BROADCAST_MIN;
                assert_eq!(network_fees, expected_fee);
                let payjoin_tx = extract_pj_tx(&sender, checked_payjoin_proposal_psbt)?;
                sender.send_raw_transaction(&payjoin_tx)?;
                tracing::info!("sent");
                assert!(
                    receiver_loop.await.is_ok(),
                    "The spawned task panicked or returned an error"
                );

                // Check resulting transaction and balances
                assert_eq!(payjoin_tx.input.len(), 2);
                assert_eq!(payjoin_tx.output.len(), 2);
                assert_eq!(
                    receiver.get_balances()?.into_model()?.mine.untrusted_pending,
                    Amount::from_btc(51.0)?
                );
                assert_eq!(
                    sender.get_balances()?.into_model()?.mine.untrusted_pending,
                    Amount::from_btc(49.0)? - network_fees
                );
                Ok(())
            }

            Ok(())
        }

        fn handle_directory_proposal(
            receiver: &bitcoind::Client,
            proposal: Receiver<UncheckedOriginalPayload>,
            recv_persister: &impl SessionPersister<SessionEvent = payjoin::receive::v2::SessionEvent>,
            custom_inputs: Option<Vec<InputPair>>,
        ) -> Result<Receiver<PayjoinProposal>, BoxError> {
            // Receive Check 1: Can Broadcast
            let proposal = proposal
                .check_broadcast_suitability(None, |tx| {
                    Ok(receiver
                        .test_mempool_accept(std::slice::from_ref(tx))
                        .map_err(ImplementationError::new)?
                        .0
                        .first()
                        .ok_or(ImplementationError::from(
                            "testmempoolaccept should return a result",
                        ))?
                        .allowed)
                })
                .save(recv_persister)?;

            // Receive Check 2: receiver can't sign for proposal inputs
            let proposal = proposal
                .check_inputs_not_owned(&mut |outpoint| {
                    let tx_out = receiver
                        .get_tx_out(outpoint.txid, u64::from(outpoint.vout))
                        .map_err(ImplementationError::new)?
                        .into_model()
                        .map_err(ImplementationError::new)?;
                    let address = bitcoin::Address::from_script(
                        &tx_out.tx_out.script_pubkey,
                        bitcoin::Network::Regtest,
                    )
                    .map_err(ImplementationError::new)?;
                    receiver
                        .get_address_info(&address)
                        .map(|info| info.is_mine)
                        .map_err(ImplementationError::new)
                })
                .save(recv_persister)?;

            // Receive Check 3: have we seen this input before? More of a check for non-interactive i.e. payment processor receivers.
            let payjoin = proposal
                .check_no_inputs_seen_before(&mut |_| Ok(false))
                .save(recv_persister)?
                .identify_receiver_outputs(&mut |output_script| {
                    let address =
                        bitcoin::Address::from_script(output_script, bitcoin::Network::Regtest)
                            .map_err(ImplementationError::new)?;
                    receiver
                        .get_address_info(&address)
                        .map(|info| info.is_mine)
                        .map_err(ImplementationError::new)
                })
                .save(recv_persister)?;

            let payjoin = payjoin.commit_outputs().save(recv_persister)?;

            let inputs = match custom_inputs {
                Some(inputs) => inputs,
                None => {
                    let candidate_inputs = receiver
                        .list_unspent()
                        .map_err(ImplementationError::new)?
                        .0
                        .into_iter()
                        .map(input_pair_from_list_unspent);
                    let selected_input =
                        payjoin.try_preserving_privacy(candidate_inputs).map_err(|e| {
                            format!("Failed to make privacy preserving selection: {e:?}")
                        })?;
                    vec![selected_input]
                }
            };
            let payjoin = payjoin
                .contribute_inputs(inputs)
                .map_err(|e| format!("Failed to contribute inputs: {e:?}"))?
                .commit_inputs()
                .save(recv_persister)?;

            let payjoin = payjoin
                .apply_fee_range(
                    Some(FeeRate::BROADCAST_MIN),
                    Some(FeeRate::from_sat_per_vb_u32(2)),
                )
                .save(recv_persister)?;

            // Sign and finalize the proposal PSBT
            let payjoin = payjoin
                .finalize_proposal(|psbt: &Psbt| {
                    receiver
                        // call RPC manually to pass custom options
                        .call::<bitcoind::vtype::WalletProcessPsbt>(
                            "walletprocesspsbt",
                            &[
                                json!(psbt.to_string()),
                                json!(None as Option<bool>),
                                json!(None as Option<&str>),
                                json!(Some(true)), // check that the receiver properly clears keypaths
                            ],
                        )
                        .map(|res| Psbt::from_str(&res.psbt).expect("psbt should be valid"))
                        .map_err(ImplementationError::new)
                })
                .save(recv_persister)?;
            Ok(payjoin)
        }

        /// BIP 77's post-quantum layer, end to end.
        mod pq {
            use std::path::Path;
            use std::sync::Mutex;

            use bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
            use hpke::{Deserializable, Kem as _, Serializable};
            use payjoin::directory::{ShortId, ENCAPSULATED_MESSAGE_BYTES};
            use payjoin::receive::v2::{Initialized, PublishingPqKey};
            use payjoin::send::v2::{FetchingPqKeys, SendSession, Sender, WithReplyKey};
            use payjoin::DirectoryPqKeyConfig;
            use payjoin_test_utils::rfc9458;

            use super::*;

            const PQ_REQUEST_BYTES: usize = payjoin::directory::PQ_ENCAPSULATED_REQUEST_BYTES;
            const PQ_RESPONSE_BYTES: usize = payjoin::directory::PQ_ENCAPSULATED_RESPONSE_BYTES;

            /// Every request a client sent through the relay and the response it got back:
            /// exactly the bytes the relay sees.
            #[derive(Default)]
            struct Wire(Mutex<Vec<(Vec<u8>, Vec<u8>)>>);

            impl Wire {
                fn exchanges(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.0.lock().unwrap().clone() }
            }

            async fn exchange(
                services: &TestServices,
                req: Request,
                wire: &Wire,
            ) -> Result<Vec<u8>, BoxError> {
                let response = services
                    .http_agent()
                    .post(req.url)
                    .header("Content-Type", req.content_type)
                    .body(req.body.clone())
                    .send()
                    .await?;
                assert!(response.status().is_success(), "error response: {}", response.status());
                let body = response.bytes().await?.to_vec();
                wire.0.lock().unwrap().push((req.body, body.clone()));
                Ok(body)
            }

            /// A receiver session that offers the post-quantum layer, before it has stored its
            /// key message at the directory.
            async fn pq_receiver(
                services: &TestServices,
                wallet: &bitcoind::Client,
                persister: &InMemoryPersister<payjoin::receive::v2::SessionEvent>,
                wire: &Wire,
            ) -> Result<Receiver<PublishingPqKey>, BoxError> {
                let relay = services.ohttp_relay_url();
                let builder = ReceiverBuilder::new(
                    wallet.new_address()?,
                    services.directory_url().as_str(),
                    services.fetch_ohttp_keys().await?,
                )?;
                let (req, ctx) = builder.create_pq_config_request(relay.as_str())?;
                let res = exchange(services, req, wire).await?;
                match builder.process_pq_config_response(&res, ctx)?.build().save(persister)? {
                    InitialReceiver::PublishingPqKey(receiver) => Ok(receiver),
                    other => panic!("the test directory serves a post-quantum key, got {other:?}"),
                }
            }

            /// Store the receiver's key message, after which its URI can be shared.
            async fn store_pq_key(
                services: &TestServices,
                receiver: Receiver<PublishingPqKey>,
                persister: &InMemoryPersister<payjoin::receive::v2::SessionEvent>,
                wire: &Wire,
            ) -> Result<Receiver<Initialized>, BoxError> {
                let (req, ctx) =
                    receiver.create_pq_key_request(services.ohttp_relay_url().as_str())?;
                let res = exchange(services, req, wire).await?;
                let receiver = receiver.process_pq_key_response(&res, ctx).save(persister)?;
                assert!(receiver.pj_uri().to_string().contains("-PQ1"));
                Ok(receiver)
            }

            /// Fetch the post-quantum OHTTP key configurations the directory lists. Nothing is
            /// persisted: the caller holds them until the receiver's keys arrive.
            async fn fetch_directory_pq_key_config(
                services: &TestServices,
                sender: &Sender<FetchingPqKeys>,
                persister: &InMemoryPersister<payjoin::send::v2::SessionEvent>,
                wire: &Wire,
            ) -> Result<DirectoryPqKeyConfig, BoxError> {
                let events = persister.load()?.count();
                let (req, ctx) = sender
                    .create_directory_pq_key_config_request(services.ohttp_relay_url().as_str())?;
                let res = exchange(services, req, wire).await?;
                let directory = sender.process_directory_pq_key_config_response(&res, ctx)?;
                assert_eq!(persister.load()?.count(), events);
                Ok(directory)
            }

            /// Fetch the receiver's post-quantum keys, polling while the key mailbox is empty.
            async fn fetch_pq_keys(
                services: &TestServices,
                mut sender: Sender<FetchingPqKeys>,
                directory: &DirectoryPqKeyConfig,
                persister: &InMemoryPersister<payjoin::send::v2::SessionEvent>,
                wire: &Wire,
            ) -> Result<Sender<WithReplyKey>, BoxError> {
                loop {
                    let (req, ctx) = sender
                        .create_pq_key_request(services.ohttp_relay_url().as_str(), directory)?;
                    let res = exchange(services, req, wire).await?;
                    sender = match sender
                        .process_pq_key_response(&res, ctx, directory)
                        .save(persister)?
                    {
                        OptionalTransitionOutcome::Progress(sender) => return Ok(sender),
                        OptionalTransitionOutcome::Stasis(sender) => sender,
                    };
                }
            }

            /// The session a wallet gets back from its event log after a restart.
            fn resume_sender(
                persister: &InMemoryPersister<payjoin::send::v2::SessionEvent>,
            ) -> Result<SendSession, BoxError> {
                Ok(replay_sender_event_log(persister)?.0)
            }

            /// The URI as a sender that doesn't implement the post-quantum layer reads it, without
            /// its `PQ` parameter.
            fn without_pq(pj_uri: &PjUri) -> Result<PjUri, BoxError> {
                let uri = pj_uri.to_string();
                let start = uri.find("-PQ1").expect("the URI offers the post-quantum layer");
                let end =
                    uri[start + 1..].find(['-', '&']).map_or(uri.len(), |len| start + 1 + len);
                let classic = format!("{}{}", &uri[..start], &uri[end..]);
                Ok(Uri::from_str(&classic)
                    .map_err(|e| e.to_string())?
                    .assume_checked()
                    .check_pj_supported()
                    .map_err(|e| e.to_string())?)
            }

            fn parse_pj_uri(uri: &PjUri) -> Result<PjUri, BoxError> {
                Ok(Uri::from_str(&uri.to_string())
                    .map_err(|e| e.to_string())?
                    .assume_checked()
                    .check_pj_supported()
                    .map_err(|e| e.to_string())?)
            }

            /// One BIP 77 session from an existing receiver to a payjoin broadcast.
            #[allow(clippy::too_many_arguments)]
            async fn finish_session(
                services: &TestServices,
                session: Receiver<Initialized>,
                receiver: &bitcoind::Client,
                sender: &bitcoind::Client,
                recv_persister: &InMemoryPersister<payjoin::receive::v2::SessionEvent>,
                send_persister: &InMemoryPersister<payjoin::send::v2::SessionEvent>,
                classic_sender: bool,
                wire: &Wire,
            ) -> Result<Transaction, BoxError> {
                let relay = services.ohttp_relay_url();
                let pj_uri = parse_pj_uri(&session.pj_uri())?;
                let pj_uri = if classic_sender { without_pq(&pj_uri)? } else { pj_uri };
                let psbt = build_sweep_psbt(sender, &pj_uri)?;
                let builder = sender_builder(psbt, &pj_uri);
                let req_ctx = match builder
                    .build_recommended(FeeRate::BROADCAST_MIN)?
                    .save(send_persister)?
                {
                    InitialSender::WithReplyKey(sender) => sender,
                    InitialSender::FetchingPqKeys(fetching) => {
                        // A sender stopped after the first step holds nothing of it in its
                        // event log, so once rebuilt it starts again at the first step.
                        fetch_directory_pq_key_config(services, &fetching, send_persister, wire)
                            .await?;
                        let fetching = match resume_sender(send_persister)? {
                            SendSession::FetchingPqKeys(fetching) => fetching,
                            other => panic!("unexpected sender state {other:?}"),
                        };
                        let directory = fetch_directory_pq_key_config(
                            services,
                            &fetching,
                            send_persister,
                            wire,
                        )
                        .await?;
                        let sender =
                            fetch_pq_keys(services, fetching, &directory, send_persister, wire)
                                .await?;
                        match resume_sender(send_persister)? {
                            SendSession::WithReplyKey(resumed) => assert_eq!(resumed, sender),
                            other => panic!("unexpected sender state {other:?}"),
                        }
                        sender
                    }
                };
                let (req, ctx) = req_ctx.create_v2_post_request(relay.as_str())?;
                let res = exchange(services, req, wire).await?;
                let send_ctx = req_ctx.process_response(&res, ctx).save(send_persister)?;

                let (req, ctx) = session.create_poll_request(relay.as_str())?;
                let res = exchange(services, req, wire).await?;
                let proposal = match session.process_response(&res, ctx).save(recv_persister)? {
                    OptionalTransitionOutcome::Progress(proposal) => proposal,
                    _ => panic!("the Original PSBT should be in the mailbox"),
                };
                // A receiver resumed from its event log, as after a restart, must be the same
                // receiver, so its replies still take the form the sender's Message A did.
                match replay_receiver_event_log(recv_persister)?.0 {
                    ReceiveSession::UncheckedOriginalPayload(replayed) =>
                        assert_eq!(replayed, proposal),
                    other => panic!("unexpected receiver state {other:?}"),
                };
                let payjoin_proposal =
                    handle_directory_proposal(receiver, proposal, recv_persister, None)?;
                let (req, ctx) = payjoin_proposal.create_post_request(relay.as_str())?;
                let res = exchange(services, req, wire).await?;
                payjoin_proposal.process_response(&res, ctx).save(recv_persister)?;

                let (req, ctx) = send_ctx.create_poll_request(relay.as_str())?;
                let res = exchange(services, req, wire).await?;
                let psbt = match send_ctx.process_response(&res, ctx).save(send_persister)? {
                    OptionalTransitionOutcome::Progress(psbt) => psbt,
                    _ => panic!("the Payjoin proposal should be in the mailbox"),
                };
                let tx = extract_pj_tx(sender, psbt)?;
                sender.send_raw_transaction(&tx)?;
                Ok(tx)
            }

            fn assert_confirms(
                bitcoind: &bitcoind::BitcoinD,
                wallet: &bitcoind::Client,
                tx: &Transaction,
            ) -> Result<(), BoxError> {
                bitcoind.client.generate_to_address(1, &wallet.new_address()?)?;
                let info: serde_json::Value =
                    wallet.call("gettransaction", &[json!(tx.compute_txid().to_string())])?;
                assert!(info["confirmations"].as_i64().unwrap_or_default() >= 1, "{info}");
                Ok(())
            }

            /// The keys of a session as its persisted events hold them.
            fn json_key(events: &serde_json::Value, path: &[&str]) -> Vec<u8> {
                let mut value = events;
                for p in path {
                    value = &value[p];
                }
                value
                    .as_array()
                    .unwrap_or_else(|| panic!("{path:?} in {events}"))
                    .iter()
                    .map(|b| b.as_u64().unwrap() as u8)
                    .collect()
            }

            /// The secp256k1 secrets of a session, everything a later secp256k1 break hands
            /// an attacker who recorded it.
            struct Secrets {
                directory_sk: Vec<u8>,
                receiver_sk: Vec<u8>,
                receiver_pk: Vec<u8>,
                reply_sk: Vec<u8>,
            }

            impl Secrets {
                fn collect(
                    services: &TestServices,
                    recv_persister: &InMemoryPersister<payjoin::receive::v2::SessionEvent>,
                    send_persister: &InMemoryPersister<payjoin::send::v2::SessionEvent>,
                ) -> Result<Self, BoxError> {
                    let ikm = std::fs::read(
                        services.directory_storage().join("ohttp-keys").join("1.ikm"),
                    )?;
                    let (sk, _) = hpke::kem::SecpK256HkdfSha256::derive_keypair(&ikm);
                    let recv = serde_json::to_value(recv_persister.load()?.collect::<Vec<_>>())?;
                    let send = serde_json::to_value(send_persister.load()?.collect::<Vec<_>>())?;
                    let receiver_key = &recv[0]["Created"]["receiver_key"];
                    Ok(Self {
                        directory_sk: sk.to_bytes().to_vec(),
                        receiver_sk: json_key(&receiver_key[0], &[]),
                        receiver_pk: json_key(&receiver_key[1], &[]),
                        reply_sk: json_key(&send[0]["Created"]["reply_key"], &[]),
                    })
                }
            }

            fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
                let mut engine = HmacEngine::<sha256::Hash>::new(salt);
                engine.input(ikm);
                Hmac::from_engine(engine).to_byte_array()
            }

            fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
                let mut engine = HmacEngine::<sha256::Hash>::new(prk);
                engine.input(info);
                engine.input(&[1]);
                Hmac::from_engine(engine).to_byte_array()[..len].to_vec()
            }

            type SecpKem = hpke::kem::SecpK256HkdfSha256;
            type Aead = hpke::aead::ChaCha20Poly1305;
            type Kdf = hpke::kdf::HkdfSha256;

            /// Open the secp256k1 HPKE layer of a BIP 77 message: Message A (Base mode), classic
            /// or post-quantum, or a classic Message B (Auth mode). A post-quantum Message B is
            /// AuthPSK with a PSK from Message A's inner layer, which secp256k1 secrets don't open.
            fn open_message(secrets: &Secrets, msg: &[u8]) -> Vec<Vec<u8>> {
                use bitcoin::secp256k1::ellswift::ElligatorSwift;
                let Some((enc, ct)) = msg.split_at_checked(64) else { return vec![] };
                let enc = bitcoin::secp256k1::PublicKey::from_ellswift(ElligatorSwift::from_array(
                    enc.try_into().unwrap(),
                ));
                let Ok(enc) =
                    <SecpKem as hpke::Kem>::EncappedKey::from_bytes(&enc.serialize_uncompressed())
                else {
                    return vec![];
                };
                let receiver_sk =
                    <SecpKem as hpke::Kem>::PrivateKey::from_bytes(&secrets.receiver_sk).unwrap();
                let reply_sk =
                    <SecpKem as hpke::Kem>::PrivateKey::from_bytes(&secrets.reply_sk).unwrap();
                let receiver_pk = <SecpKem as hpke::Kem>::PublicKey::from_bytes(
                    &bitcoin::secp256k1::PublicKey::from_slice(&secrets.receiver_pk)
                        .unwrap()
                        .serialize_uncompressed(),
                )
                .unwrap();
                let mut opened = vec![];
                for info in [&b"PjV2MsgA"[..], b"PjV2PqMsgA"] {
                    if let Ok(mut ctx) = hpke::setup_receiver::<Aead, Kdf, SecpKem>(
                        &hpke::OpModeR::Base,
                        &receiver_sk,
                        &enc,
                        info,
                    ) {
                        opened.extend(ctx.open(ct, &[]).ok());
                    }
                }
                if let Ok(mut ctx) = hpke::setup_receiver::<Aead, Kdf, SecpKem>(
                    &hpke::OpModeR::Auth(receiver_pk),
                    &reply_sk,
                    &enc,
                    b"PjV2MsgB",
                ) {
                    opened.extend(ctx.open(ct, &[]).ok());
                }
                opened
            }

            /// Everything someone holding `secrets` can read from the relay's records and the
            /// directory's stored messages.
            struct Harvest {
                /// Plaintext recovered from the relay's records.
                wire: Vec<Vec<u8>>,
                /// Plaintext recovered from the messages the directory stored.
                stored: Vec<Vec<u8>>,
            }

            fn harvest(wire: &Wire, storage: &Path, secrets: &Secrets) -> Harvest {
                let mut recovered = Vec::new();
                for (req, res) in wire.exchanges() {
                    let Some((bhttp, secret)) =
                        rfc9458::open_secp256k1_request(&secrets.directory_sk, &req)
                    else {
                        continue;
                    };
                    recovered.push(bhttp.clone());
                    let mut cursor = std::io::Cursor::new(&bhttp);
                    if let Ok(request) = bhttp::Message::read_bhttp(&mut cursor) {
                        if let Some((inner, _)) = rfc9458::open_secp256k1_request(
                            &secrets.directory_sk,
                            request.content(),
                        ) {
                            recovered.push(inner);
                        }
                        recovered.extend(open_message(secrets, request.content()));
                    }
                    if let Some(response) = rfc9458::open_response(&secret, &res) {
                        let mut cursor = std::io::Cursor::new(&response);
                        if let Ok(response) = bhttp::Message::read_bhttp(&mut cursor) {
                            recovered.extend(open_message(secrets, response.content()));
                        }
                        recovered.push(response);
                    }
                }

                let mut stored = Vec::new();
                for entry in walk(storage) {
                    let Some(xor) =
                        entry.parent().and_then(|d| std::fs::read(d.join("xor.dat")).ok())
                    else {
                        continue;
                    };
                    let name = entry.file_name().unwrap().to_string_lossy().to_string();
                    if ShortId::from_str(&name).is_err() {
                        continue;
                    }
                    let mut payload = std::fs::read(&entry).unwrap();
                    for (byte, pattern) in payload.iter_mut().zip(xor.iter().cycle()) {
                        *byte ^= pattern;
                    }
                    stored.extend(open_message(secrets, &payload));
                    stored.push(payload);
                }
                Harvest { wire: recovered, stored }
            }

            fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
                let mut files = Vec::new();
                for entry in std::fs::read_dir(dir).unwrap().flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        files.extend(walk(&path));
                    } else {
                        files.push(path);
                    }
                }
                files
            }

            fn contains(haystack: &[u8], needle: &[u8]) -> bool {
                haystack.windows(needle.len()).any(|w| w == needle)
            }

            /// Whether any plaintext holds a PSBT, base64 or binary.
            fn has_psbt(plaintexts: &[Vec<u8>]) -> bool {
                plaintexts.iter().any(|p| contains(p, b"cHNidP8") || contains(p, b"psbt\xff"))
            }

            fn has_any(plaintexts: &[Vec<u8>], needles: &[String]) -> bool {
                plaintexts.iter().any(|p| needles.iter().any(|n| contains(p, n.as_bytes())))
            }

            /// The receiver key `RK` in a Payjoin URI, compressed.
            fn receiver_key(pj_uri: &PjUri) -> Vec<u8> {
                let uri = pj_uri.to_string().replace("%23", "#");
                let param = uri
                    .split('#')
                    .nth(1)
                    .and_then(|f| f.split(['-', '&']).find(|p| p.starts_with("RK1")))
                    .expect("a BIP 77 URI has a receiver key");
                CheckedHrpstring::new::<NoChecksum>(param).unwrap().byte_iter().collect()
            }

            /// BIP 77's key mailbox: `HKDF-Expand(HKDF-Extract("", RK), "PjV2PqKeyMailbox", 8)`.
            fn key_mailbox(receiver_key: &[u8]) -> ShortId {
                let prk = hkdf_extract(&[], receiver_key);
                ShortId(hkdf_expand(&prk, b"PjV2PqKeyMailbox", 8).try_into().unwrap())
            }

            fn reply_pk(secrets: &Secrets) -> Vec<u8> {
                let reply_sk =
                    bitcoin::secp256k1::SecretKey::from_slice(&secrets.reply_sk).unwrap();
                reply_sk.public_key(&bitcoin::secp256k1::Secp256k1::new()).serialize().to_vec()
            }

            /// The mailbox IDs of a session: the receiver's, the sender's reply mailbox and,
            /// for a post-quantum session, the key mailbox.
            fn mailbox_ids(pj_uri: &PjUri, secrets: &Secrets) -> Vec<String> {
                let receiver_pk =
                    bitcoin::secp256k1::PublicKey::from_slice(&secrets.receiver_pk).unwrap();
                let receiver = ShortId::from(sha256::Hash::hash(&receiver_pk.serialize()));
                let reply = ShortId::from(sha256::Hash::hash(&reply_pk(secrets)));
                let mut ids = vec![receiver.to_string(), reply.to_string()];
                if pj_uri.to_string().contains("-PQ1") {
                    ids.push(key_mailbox(&receiver_key(pj_uri)).to_string());
                }
                ids
            }

            /// J1: a post-quantum receiver and sender complete a payjoin, and nothing in the
            /// relay's records opens with every secp256k1 secret of the session. The same
            /// procedure run on a classic session recovers mailbox IDs and PSBTs.
            #[tokio::test]
            async fn pq_receiver_pq_sender() -> Result<(), BoxSendSyncError> {
                init_tracing();
                let mut services = TestServices::initialize().await?;
                let (bitcoind, senders, receiver) =
                    payjoin_test_utils::init_bitcoind_multi_sender_single_receiver(2)
                        .map_err(|e| e.to_string())?;
                let result = tokio::select!(
                    err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
                    err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
                    res = async {
                        services.wait_for_services_ready().await?;
                        let pq = run(&services, &receiver, &senders[0], true).await?;
                        // Confirm the first payjoin so the receiver has a coin to contribute.
                        bitcoind.client.generate_to_address(1, &receiver.new_address()?)?;
                        let classic = run(&services, &receiver, &senders[1], false).await?;
                        Ok::<_, BoxError>((pq, classic))
                    } => res
                );
                let (
                    (pq_tx, pq_wire, pq_secrets, pq_ids),
                    (classic_tx, classic_wire, classic_secrets, classic_ids),
                ) = result.map_err(|e| e.to_string())?;
                assert_confirms(&bitcoind, &receiver, &pq_tx).map_err(|e| e.to_string())?;
                assert_confirms(&bitcoind, &receiver, &classic_tx).map_err(|e| e.to_string())?;

                // Only the key configuration list requests are classic: the receiver's, and the
                // sender's before and after its restart. Every other request and response is
                // nested, and exactly the nested sizes.
                let exchanges = pq_wire.exchanges();
                let classic: Vec<_> = exchanges
                    .iter()
                    .filter(|(req, _)| req.len() == ENCAPSULATED_MESSAGE_BYTES)
                    .collect();
                assert_eq!(classic.len(), 3);
                for (req, res) in &classic {
                    let (bhttp, ..) =
                        rfc9458::open_secp256k1_request(&pq_secrets.directory_sk, req).unwrap();
                    assert!(contains(&bhttp, b"/.well-known/ohttp-gateway?config_list"));
                    assert_eq!(res.len(), ENCAPSULATED_MESSAGE_BYTES);
                }
                for (req, res) in
                    exchanges.iter().filter(|(req, _)| req.len() != ENCAPSULATED_MESSAGE_BYTES)
                {
                    assert_eq!(req.len(), PQ_REQUEST_BYTES);
                    assert_eq!(res.len(), PQ_RESPONSE_BYTES);
                }

                let storage = services.directory_storage();
                let pq_harvest = harvest(&pq_wire, storage, &pq_secrets);
                assert!(!pq_harvest.wire.is_empty(), "the outer layer opens");
                assert!(!has_any(&pq_harvest.wire, &pq_ids), "a mailbox ID leaked");
                assert!(!has_psbt(&pq_harvest.wire), "a PSBT leaked from the relay's records");
                assert!(!has_psbt(&pq_harvest.stored), "a PSBT leaked from stored messages");
                let pq_reply_pk = reply_pk(&pq_secrets);
                assert!(
                    !pq_harvest
                        .wire
                        .iter()
                        .chain(&pq_harvest.stored)
                        .any(|p| contains(p, &pq_reply_pk)),
                    "the reply key leaked, and with it the sender's mailbox"
                );

                let classic_harvest = harvest(&classic_wire, storage, &classic_secrets);
                assert!(has_any(&classic_harvest.wire, &classic_ids));
                assert!(has_psbt(&classic_harvest.wire));
                assert!(has_psbt(&classic_harvest.stored));
                let classic_reply_pk = reply_pk(&classic_secrets);
                assert!(classic_harvest.wire.iter().any(|p| contains(p, &classic_reply_pk)));
                Ok(())
            }

            type Run = (Transaction, Wire, Secrets, Vec<String>);

            async fn run(
                services: &TestServices,
                receiver: &bitcoind::Client,
                sender: &bitcoind::Client,
                pq: bool,
            ) -> Result<Run, BoxError> {
                let wire = Wire::default();
                let recv_persister = InMemoryPersister::default();
                let send_persister = InMemoryPersister::default();
                let session = if pq {
                    let receiver = pq_receiver(services, receiver, &recv_persister, &wire).await?;
                    store_pq_key(services, receiver, &recv_persister, &wire).await?
                } else {
                    initialized(
                        ReceiverBuilder::new(
                            receiver.new_address()?,
                            services.directory_url().as_str(),
                            services.fetch_ohttp_keys().await?,
                        )?
                        .build()
                        .save(&recv_persister)?,
                    )
                };
                let pj_uri = parse_pj_uri(&session.pj_uri())?;
                let tx = finish_session(
                    services,
                    session,
                    receiver,
                    sender,
                    &recv_persister,
                    &send_persister,
                    false,
                    &wire,
                )
                .await?;
                let secrets = Secrets::collect(services, &recv_persister, &send_persister)?;
                let ids = mailbox_ids(&pj_uri, &secrets);
                Ok((tx, wire, secrets, ids))
            }

            /// J2: a post-quantum receiver completes a payjoin with a sender that doesn't
            /// implement the layer, over classic encryption.
            #[tokio::test]
            async fn pq_receiver_classic_sender() -> Result<(), BoxSendSyncError> {
                init_tracing();
                let mut services = TestServices::initialize().await?;
                let (bitcoind, sender, receiver) =
                    init_bitcoind_sender_receiver(None, None).map_err(|e| e.to_string())?;
                let result = tokio::select!(
                    err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
                    err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
                    res = async {
                        services.wait_for_services_ready().await?;
                        let wire = Wire::default();
                        let recv_persister = InMemoryPersister::default();
                        let send_persister = InMemoryPersister::default();
                        let session = pq_receiver(&services, &receiver, &recv_persister, &wire).await?;
                        let session = store_pq_key(&services, session, &recv_persister, &wire).await?;
                        finish_session(&services, session, &receiver, &sender, &recv_persister, &send_persister, true, &wire).await
                    } => res
                );
                let tx = result.map_err(|e| e.to_string())?;
                assert_confirms(&bitcoind, &receiver, &tx).map_err(|e| e.to_string())?;
                Ok(())
            }

            /// J3: the directory serves a key message that doesn't match the URI. The sender
            /// gives up without sending any classic session request, and the fallback
            /// transaction can still be broadcast.
            #[tokio::test]
            async fn directory_serves_unmatched_key() -> Result<(), BoxSendSyncError> {
                init_tracing();
                let mut services = TestServices::initialize().await?;
                let (_bitcoind, sender, receiver) =
                    init_bitcoind_sender_receiver(None, None).map_err(|e| e.to_string())?;
                let result = tokio::select!(
                    err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
                    err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
                    res = unmatched_key(&services, &receiver, &sender) => res
                );
                result.map_err(|e| e.to_string())?;
                Ok(())
            }

            async fn unmatched_key(
                services: &TestServices,
                receiver: &bitcoind::Client,
                sender: &bitcoind::Client,
            ) -> Result<(), BoxError> {
                services.wait_for_services_ready().await?;
                let relay = services.ohttp_relay_url();
                let ohttp_keys = services.fetch_ohttp_keys().await?;
                let recv_wire = Wire::default();
                let recv_persister = InMemoryPersister::default();
                let builder = ReceiverBuilder::new(
                    receiver.new_address()?,
                    services.directory_url().as_str(),
                    ohttp_keys.clone(),
                )?;
                let (req, ctx) = builder.create_pq_config_request(relay.as_str())?;
                let res = exchange(services, req, &recv_wire).await?;
                let session = match builder
                    .process_pq_config_response(&res, ctx)?
                    .build()
                    .save(&recv_persister)?
                {
                    InitialReceiver::PublishingPqKey(session) => session,
                    other => panic!("the test directory serves a post-quantum key, got {other:?}"),
                };
                // Someone who learned the URI early, from a receiver that shared it before its
                // key message was stored, knows the receiver key. The session history withholds
                // the URI until then, so this copy of the log claims the key message is stored.
                let leaked = InMemoryPersister::default();
                for event in recv_persister.load()? {
                    leaked.save_event(event)?;
                }
                leaked.save_event(payjoin::receive::v2::SessionEvent::PublishedPqKey())?;
                let pj_uri = replay_receiver_event_log(&leaked)?
                    .1
                    .pj_uri()
                    .expect("the copied log claims the key message is stored");
                let pj_uri = parse_pj_uri(&pj_uri)?;

                let forged = vec![7u8; payjoin::directory::ENCAPSULATED_MESSAGE_BYTES - 1024];
                classic_post(services, &ohttp_keys, &key_mailbox(&receiver_key(&pj_uri)), &forged)
                    .await?;
                let (req, ctx) = session.create_pq_key_request(relay.as_str())?;
                let res = exchange(services, req, &recv_wire).await?;
                let session = session.process_pq_key_response(&res, ctx).save(&recv_persister)?;

                let psbt = build_sweep_psbt(sender, &pj_uri)?;
                let send_wire = Wire::default();
                let send_persister = InMemoryPersister::default();
                let InitialSender::FetchingPqKeys(fetching) = sender_builder(psbt, &pj_uri)
                    .build_recommended(FeeRate::BROADCAST_MIN)?
                    .save(&send_persister)?
                else {
                    panic!("a URI with a PQ parameter starts the sender fetching keys")
                };
                let directory =
                    fetch_directory_pq_key_config(services, &fetching, &send_persister, &send_wire)
                        .await?;
                let fetched =
                    fetch_pq_keys(services, fetching, &directory, &send_persister, &send_wire)
                        .await;
                assert!(fetched.is_err(), "the sender must reject the forged key message");
                let (state, history) = replay_sender_event_log(&send_persister)?;
                assert!(matches!(state, SendSession::Closed(_)), "{state:?}");

                let directory_sk = Secrets::directory_sk(services)?;
                for (req, _) in send_wire.exchanges() {
                    if req.len() == ENCAPSULATED_MESSAGE_BYTES {
                        let (bhttp, ..) =
                            rfc9458::open_secp256k1_request(&directory_sk, &req).unwrap();
                        assert!(contains(&bhttp, b"/.well-known/ohttp-gateway?config_list"));
                    } else {
                        assert_eq!(req.len(), PQ_REQUEST_BYTES);
                    }
                }
                // No Original PSBT reached the receiver.
                let (req, ctx) = session.create_poll_request(relay.as_str())?;
                let res = exchange(services, req, &recv_wire).await?;
                assert!(matches!(
                    session.process_response(&res, ctx).save(&recv_persister)?,
                    OptionalTransitionOutcome::Stasis(_)
                ));

                let fallback = history.fallback_tx();
                let accept = sender.test_mempool_accept(std::slice::from_ref(&fallback))?;
                assert!(accept.0.first().is_some_and(|r| r.allowed));
                Ok(())
            }

            impl Secrets {
                fn directory_sk(services: &TestServices) -> Result<Vec<u8>, BoxError> {
                    let ikm = std::fs::read(
                        services.directory_storage().join("ohttp-keys").join("1.ikm"),
                    )?;
                    Ok(hpke::kem::SecpK256HkdfSha256::derive_keypair(&ikm).0.to_bytes().to_vec())
                }
            }

            /// POST `body` to a mailbox over classic OHTTP, as any client of the directory can.
            async fn classic_post(
                services: &TestServices,
                ohttp_keys: &OhttpKeys,
                mailbox: &ShortId,
                body: &[u8],
            ) -> Result<(), BoxError> {
                let directory = payjoin::Url::parse(&services.directory_url())?;
                let mut msg = bhttp::Message::request(
                    b"POST".to_vec(),
                    b"https".to_vec(),
                    format!("localhost:{}", directory.port().unwrap()).into_bytes(),
                    format!("/{mailbox}").into_bytes(),
                );
                msg.write_content(body);
                // The padded BHTTP size of a classic BIP 77 request.
                let mut bhttp_req = vec![0u8; 8104];
                msg.write_bhttp(bhttp::Mode::KnownLength, &mut bhttp_req.as_mut_slice())?;
                let config = ohttp::KeyConfig::decode(&ohttp_keys.encode()?)?;
                let (req, ctx) =
                    ohttp::ClientRequest::from_config(&config)?.encapsulate(&bhttp_req)?;
                let url = format!("{}/{}/", services.ohttp_relay_url(), services.directory_url());
                let res = services
                    .http_agent()
                    .post(url)
                    .header("Content-Type", "message/ohttp-req")
                    .body(req)
                    .send()
                    .await?
                    .bytes()
                    .await?;
                let res = ctx.decapsulate(&res)?;
                let res = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(res))?;
                assert_eq!(res.control().status().map(|s| s.code()), Some(200));
                Ok(())
            }

            /// J4: sessions persisted by payjoin 1.3.0 load in this version and finish classic.
            ///
            /// The fixture holds a receiver and a sender session created with payjoin 1.3.0's
            /// `ReceiverBuilder` and `SenderBuilder`, serialized as their event logs. Only the
            /// values that tie them to a place and a wallet are replaced: the directory URL and
            /// OHTTP keys of this test's directory, and the receiver's address. The sender's
            /// Original PSBT spends coins this test's wallets don't have, so the sender session
            /// is resumed only as far as posting its Message A.
            #[tokio::test]
            async fn sessions_from_1_3_0_resume() -> Result<(), BoxSendSyncError> {
                init_tracing();
                let mut services = TestServices::initialize().await?;
                let (bitcoind, sender, receiver) =
                    init_bitcoind_sender_receiver(None, None).map_err(|e| e.to_string())?;
                let result = tokio::select!(
                    err = services.take_ohttp_relay_handle() => panic!("Ohttp relay exited early: {:?}", err),
                    err = services.take_directory_handle() => panic!("Directory server exited early: {:?}", err),
                    res = resume_1_3_0(&services, &receiver, &sender) => res
                );
                let tx = result.map_err(|e| e.to_string())?;
                assert_confirms(&bitcoind, &receiver, &tx).map_err(|e| e.to_string())?;
                Ok(())
            }

            async fn resume_1_3_0(
                services: &TestServices,
                receiver: &bitcoind::Client,
                sender: &bitcoind::Client,
            ) -> Result<Transaction, BoxError> {
                services.wait_for_services_ready().await?;
                let fixture: serde_json::Value =
                    serde_json::from_str(include_str!("vectors/payjoin-1.3.0-sessions.json"))?;
                let directory = format!("{}/", services.directory_url());
                let ohttp_keys = serde_json::to_value(services.fetch_ohttp_keys().await?)?;
                let fixture_directory = fixture["receiver_events"][0]["Created"]["directory"]
                    .as_str()
                    .unwrap()
                    .to_string();

                let mut recv_events = fixture["receiver_events"].clone();
                let created = &mut recv_events[0]["Created"];
                created["directory"] = json!(directory);
                created["ohttp_keys"] = ohttp_keys.clone();
                created["address"] = json!(receiver.new_address()?.to_string());
                let recv_persister = InMemoryPersister::default();
                for event in
                    serde_json::from_value::<Vec<payjoin::receive::v2::SessionEvent>>(recv_events)?
                {
                    recv_persister.save_event(event)?;
                }
                let session = match replay_receiver_event_log(&recv_persister)?.0 {
                    ReceiveSession::Initialized(session) => session,
                    other => panic!("unexpected receiver state {other:?}"),
                };
                assert!(!session.pj_uri().to_string().contains("-PQ1"));

                let send_events = serde_json::to_string(&fixture["sender_events"])?
                    .replace(&fixture_directory, &directory);
                let mut send_events: serde_json::Value = serde_json::from_str(&send_events)?;
                send_events[0]["Created"]["pj_param"]["ohttp_keys"] = ohttp_keys;
                let send_persister = InMemoryPersister::default();
                for event in
                    serde_json::from_value::<Vec<payjoin::send::v2::SessionEvent>>(send_events)?
                {
                    send_persister.save_event(event)?;
                }
                let old_sender = match replay_sender_event_log(&send_persister)?.0 {
                    payjoin::send::v2::SendSession::WithReplyKey(sender) => sender,
                    other => panic!("unexpected sender state {other:?}"),
                };
                let wire = Wire::default();
                let (req, ctx) =
                    old_sender.create_v2_post_request(services.ohttp_relay_url().as_str())?;
                assert_eq!(req.body.len(), ENCAPSULATED_MESSAGE_BYTES);
                let res = exchange(services, req, &wire).await?;
                old_sender.process_response(&res, ctx).save(&send_persister)?;

                // The mailbox is write-once, so the receiver reads the 1.3.0 sender's Original PSBT.
                let (req, ctx) =
                    session.create_poll_request(services.ohttp_relay_url().as_str())?;
                let res = exchange(services, req, &wire).await?;
                match session.clone().process_response(&res, ctx).save(&recv_persister)? {
                    OptionalTransitionOutcome::Progress(proposal) => {
                        let fixture_psbt: Psbt = serde_json::from_value(
                            fixture["sender_events"][0]["Created"]["psbt_ctx"]["original_psbt"]
                                .clone(),
                        )?;
                        // The ntxid leaves out the signatures the receiver sees and the
                        // unsigned transaction lacks.
                        assert_eq!(
                            proposal.extract_tx_to_check_broadcast_suitability().compute_ntxid(),
                            fixture_psbt.unsigned_tx.compute_ntxid()
                        );
                    }
                    _ => panic!("the 1.3.0 sender's Original PSBT should be in the mailbox"),
                }

                let mut recv_events = fixture["receiver_events"].clone();
                let created = &mut recv_events[0]["Created"];
                created["directory"] = json!(directory);
                created["ohttp_keys"] = serde_json::to_value(services.fetch_ohttp_keys().await?)?;
                created["address"] = json!(receiver.new_address()?.to_string());
                created["receiver_key"] =
                    serde_json::to_value(payjoin::HpkeKeyPair::gen_keypair())?;
                let recv_persister = InMemoryPersister::default();
                for event in
                    serde_json::from_value::<Vec<payjoin::receive::v2::SessionEvent>>(recv_events)?
                {
                    recv_persister.save_event(event)?;
                }
                let session = match replay_receiver_event_log(&recv_persister)?.0 {
                    ReceiveSession::Initialized(session) => session,
                    other => panic!("unexpected receiver state {other:?}"),
                };
                let send_persister = InMemoryPersister::default();
                finish_session(
                    services,
                    session,
                    receiver,
                    sender,
                    &recv_persister,
                    &send_persister,
                    false,
                    &wire,
                )
                .await
            }
        }

        pub fn build_sweep_psbt(
            sender: &bitcoind::Client,
            pj_uri: &PjUri,
        ) -> Result<Psbt, BoxError> {
            let mut outputs = HashMap::with_capacity(1);
            outputs.insert(pj_uri.address().to_string(), Amount::from_btc(50.0)?.to_btc());
            let options = serde_json::json!({
                "lockUnspents": true,
                // The minimum relay feerate ensures that tests fail if the receiver would add inputs/outputs
                // that cannot be covered by the sender's additional fee contributions.
                "feeRate": Amount::from_sat(DEFAULT_MIN_RELAY_TX_FEE.into()).to_btc(),
                "subtractFeeFromOutputs": [0],
            });
            let psbt = sender
                // call RPC manually to pass custom options
                .call::<bitcoind::vtype::WalletCreateFundedPsbt>(
                    "walletcreatefundedpsbt",
                    &[
                        json!(&[] as &[serde_json::Value]), // inputs
                        json!(&outputs),
                        json!(None as Option<u64>), // locktime
                        json!(options),
                        json!(Some(true)), // check that the sender properly clears keypaths
                    ],
                )?
                .psbt;
            let psbt = sender.wallet_process_psbt(&Psbt::from_str(&psbt)?)?.psbt;
            Ok(Psbt::from_str(&psbt)?)
        }
    }

    #[cfg(feature = "v1")]
    mod batching {
        use payjoin::send::v1::SenderBuilder;

        use super::*;

        // In this test the receiver consolidates a bunch of UTXOs into the destination output
        #[test]
        fn receiver_consolidates_utxos() -> Result<(), BoxError> {
            init_tracing();
            let (bitcoind, sender, receiver) = init_bitcoind_sender_receiver(None, None)?;
            // Generate more UTXOs for the receiver
            let receiver_address = receiver.new_address_with_type(AddressType::Bech32)?;
            bitcoind.client.generate_to_address(199, &receiver_address)?;
            let receiver_utxos = receiver.list_unspent()?.0;
            assert_eq!(100, receiver_utxos.len(), "receiver doesn't have enough UTXOs");
            assert_eq!(
                Amount::from_btc(3650.0)?, // 50 (starting receiver balance) + 46*50.0 + 52*25.0 (halving occurs every 150 blocks)
                receiver.get_balances()?.into_model()?.mine.trusted,
                "receiver doesn't have enough bitcoin"
            );

            // Receiver creates the payjoin URI
            let pj_receiver_address = receiver.new_address()?;
            let mut pj_uri =
                build_v1_pj_uri(&pj_receiver_address, EXAMPLE_URL, OutputSubstitution::Enabled)?;
            pj_uri.set_amount(Amount::ONE_BTC);

            // **********************
            // Inside the Sender:
            // Sender create a funded PSBT (not broadcasted) to address with amount given in the pj_uri
            let uri = Uri::from_str(&pj_uri.to_string())
                .map_err(|e| e.to_string())?
                .assume_checked()
                .check_pj_supported()
                .map_err(|e| e.to_string())?;
            let psbt = build_original_psbt(&sender, &uri)?;
            tracing::debug!("Original psbt: {psbt:#?}");
            let max_additional_fee = Amount::from_sat(1000);
            let (req, ctx) = SenderBuilder::new(psbt.clone(), uri)
                .build_with_additional_fee(max_additional_fee, None, FeeRate::ZERO, false)?
                .create_v1_post_request();
            let headers = HeaderMock::new(&req.body, req.content_type);

            // **********************
            // Inside the Receiver:
            // this data would transit from one party to another over the network in production
            let outputs = vec![TxOut {
                value: Amount::from_btc(3650.0)?,
                script_pubkey: receiver.new_address()?.script_pubkey(),
            }];
            let drain_script = outputs[0].script_pubkey.clone();
            let inputs = receiver_utxos.into_iter().map(input_pair_from_list_unspent).collect();
            let response = handle_v1_pj_request(
                req,
                headers,
                &receiver,
                Some(outputs),
                Some(&drain_script),
                Some(inputs),
            )?;
            // this response would be returned as http response to the sender

            // **********************
            // Inside the Sender:
            // Sender checks, signs, finalizes, extracts, and broadcasts
            let checked_payjoin_proposal_psbt = ctx.process_response(response.as_bytes())?;
            let network_fees = checked_payjoin_proposal_psbt.fee()?;
            let expected_weight = Weight::from_wu(
                TX_HEADER_WEIGHT + (P2WPKH_INPUT_WEIGHT * 101) + (P2WPKH_OUTPUT_WEIGHT * 2),
            );
            let expected_fee = expected_weight * FeeRate::BROADCAST_MIN;
            assert_eq!(network_fees, expected_fee);
            let payjoin_tx = extract_pj_tx(&sender, checked_payjoin_proposal_psbt)?;
            sender.send_raw_transaction(&payjoin_tx)?;

            // Check resulting transaction and balances
            // The sender pays (original tx fee + max additional fee)
            let original_tx_fee = psbt.fee()?;
            let sender_fee = original_tx_fee + max_additional_fee;
            // The receiver pays the difference
            let receiver_fee = network_fees - sender_fee;
            assert_eq!(payjoin_tx.input.len(), 101);
            assert_eq!(payjoin_tx.output.len(), 2);
            assert_eq!(
                receiver.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(3651.0)? - receiver_fee
            );
            assert_eq!(
                sender.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(49.0)? - sender_fee
            );
            Ok(())
        }

        // In this test the receiver forwards part of the sender payment to another payee
        #[test]
        fn receiver_forwards_payment() -> Result<(), BoxError> {
            init_tracing();
            let (bitcoind, sender, receiver) = init_bitcoind_sender_receiver(None, None)?;
            let third_party = bitcoind.create_wallet("third-party")?;

            // Receiver creates the payjoin URI
            let pj_receiver_address = receiver.new_address()?;
            let mut pj_uri =
                build_v1_pj_uri(&pj_receiver_address, EXAMPLE_URL, OutputSubstitution::Enabled)?;
            pj_uri.set_amount(Amount::ONE_BTC);

            // **********************
            // Inside the Sender:
            // Sender create a funded PSBT (not broadcasted) to address with amount given in the pj_uri
            let uri = Uri::from_str(&pj_uri.to_string())
                .map_err(|e| e.to_string())?
                .assume_checked()
                .check_pj_supported()
                .map_err(|e| e.to_string())?;
            let psbt = build_original_psbt(&sender, &uri)?;
            tracing::debug!("Original psbt: {psbt:#?}");
            let (req, ctx) = SenderBuilder::new(psbt.clone(), uri)
                .build_with_additional_fee(Amount::from_sat(10000), None, FeeRate::ZERO, false)?
                .create_v1_post_request();
            let headers = HeaderMock::new(&req.body, req.content_type);

            // **********************
            // Inside the Receiver:
            // this data would transit from one party to another over the network in production
            let outputs = vec![
                TxOut {
                    value: Amount::from_sat(10000000),
                    script_pubkey: third_party.new_address()?.script_pubkey(),
                },
                TxOut {
                    value: Amount::from_sat(90000000),
                    script_pubkey: receiver.new_address()?.script_pubkey(),
                },
            ];
            let drain_script = outputs[1].script_pubkey.clone();
            let inputs = vec![];
            let response = handle_v1_pj_request(
                req,
                headers,
                &receiver,
                Some(outputs),
                Some(&drain_script),
                Some(inputs),
            )?;
            // this response would be returned as http response to the sender

            // **********************
            // Inside the Sender:
            // Sender checks, signs, finalizes, extracts, and broadcasts
            let checked_payjoin_proposal_psbt = ctx.process_response(response.as_bytes())?;
            let network_fees = checked_payjoin_proposal_psbt.fee()?;
            let expected_weight = Weight::from_wu(
                TX_HEADER_WEIGHT + (P2WPKH_INPUT_WEIGHT) + (P2WPKH_OUTPUT_WEIGHT * 3),
            );
            let expected_fee = expected_weight * FeeRate::BROADCAST_MIN;
            assert_eq!(network_fees, expected_fee);
            let payjoin_tx = extract_pj_tx(&sender, checked_payjoin_proposal_psbt)?;
            sender.send_raw_transaction(&payjoin_tx)?;

            // Check resulting transaction and balances
            // The sender pays original tx fee
            let original_tx_fee = psbt.fee()?;
            let sender_fee = original_tx_fee;
            // The receiver pays the difference
            let receiver_fee = network_fees - sender_fee;
            assert_eq!(payjoin_tx.input.len(), 1);
            assert_eq!(payjoin_tx.output.len(), 3);
            assert_eq!(
                receiver.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(0.9)? - receiver_fee
            );
            assert_eq!(
                third_party.get_balances()?.into_model()?.mine.untrusted_pending,
                Amount::from_btc(0.1)?
            );
            // sender balance is considered "trusted" because all inputs in the transaction were
            // created by their wallet
            assert_eq!(
                sender.get_balances()?.into_model()?.mine.trusted,
                Amount::from_btc(49.0)? - sender_fee
            );
            Ok(())
        }
    }

    fn build_original_psbt(sender: &bitcoind::Client, pj_uri: &PjUri) -> Result<Psbt, BoxError> {
        let mut outputs = HashMap::with_capacity(1);
        outputs.insert(
            pj_uri.address().to_string(),
            pj_uri.amount().unwrap_or(Amount::ONE_BTC).to_btc(),
        );
        let options = json!({
            "lockUnspents": true,
            // The minimum relay feerate ensures that tests fail if the receiver would add inputs/outputs
            // that cannot be covered by the sender's additional fee contributions.
            "feeRate": Amount::from_sat(DEFAULT_MIN_RELAY_TX_FEE.into()).to_btc(),
        });
        let psbt = sender
            // call RPC manually to pass custom options
            .call::<bitcoind::vtype::WalletCreateFundedPsbt>(
                "walletcreatefundedpsbt",
                &[
                    json!(&[] as &[serde_json::Value]), // inputs
                    json!(&outputs),
                    json!(None as Option<u64>), // locktime
                    json!(options),
                    json!(Some(true)), // check that the sender properly clears keypaths
                ],
            )?
            .psbt;
        let psbt = sender.wallet_process_psbt(&Psbt::from_str(&psbt)?)?.psbt;
        Ok(Psbt::from_str(&psbt)?)
    }

    // Receiver receive and process original_psbt from a sender
    // In production it it will come in as an HTTP request (over ssl or onion)
    #[cfg(feature = "v1")]
    fn handle_v1_pj_request(
        req: Request,
        headers: impl payjoin::receive::v1::Headers,
        receiver: &bitcoind::Client,
        custom_outputs: Option<Vec<TxOut>>,
        drain_script: Option<&bitcoin::Script>,
        custom_inputs: Option<Vec<InputPair>>,
    ) -> Result<String, BoxError> {
        // Receiver receive payjoin proposal, IRL it will be an HTTP request (over ssl or onion)
        let proposal = payjoin::receive::v1::UncheckedOriginalPayload::from_request(
            req.body.as_slice(),
            Url::from_str(&req.url).expect("Could not parse url").query().unwrap_or(""),
            headers,
        )?;
        let proposal =
            handle_proposal(proposal, receiver, custom_outputs, drain_script, custom_inputs)?;
        let psbt = proposal.psbt();
        tracing::debug!("Receiver's Payjoin proposal PSBT: {psbt:#?}");
        Ok(psbt.to_string())
    }

    #[cfg(feature = "v1")]
    fn handle_proposal(
        proposal: payjoin::receive::v1::UncheckedOriginalPayload,
        receiver: &bitcoind::Client,
        custom_outputs: Option<Vec<TxOut>>,
        drain_script: Option<&bitcoin::Script>,
        custom_inputs: Option<Vec<InputPair>>,
    ) -> Result<payjoin::receive::v1::PayjoinProposal, BoxError> {
        // Receive Check 1: Can Broadcast
        let proposal = proposal.check_broadcast_suitability(None, |tx| {
            Ok(receiver
                .test_mempool_accept(std::slice::from_ref(tx))
                .map_err(ImplementationError::new)?
                .0
                .first()
                .ok_or(ImplementationError::from("testmempoolaccept should return a result"))?
                .allowed)
        })?;
        // in a payment processor where the sender could go offline, this is where you schedule to broadcast the original_tx
        let _to_broadcast_in_failure_case = proposal.extract_tx_to_schedule_broadcast();

        // Receive Check 2: receiver can't sign for proposal inputs
        let proposal = proposal.check_inputs_not_owned(&mut |outpoint| {
            let tx_out = receiver
                .get_tx_out(outpoint.txid, u64::from(outpoint.vout))
                .map_err(ImplementationError::new)?
                .into_model()
                .map_err(ImplementationError::new)?;
            let address = bitcoin::Address::from_script(
                &tx_out.tx_out.script_pubkey,
                bitcoin::Network::Regtest,
            )
            .map_err(ImplementationError::new)?;
            receiver
                .get_address_info(&address)
                .map(|info| info.is_mine)
                .map_err(ImplementationError::new)
        })?;

        // Receive Check 3: have we seen this input before? More of a check for non-interactive i.e. payment processor receivers.
        let payjoin = proposal
            .check_no_inputs_seen_before(&mut |_| Ok(false))?
            .identify_receiver_outputs(&mut |output_script| {
                let address =
                    bitcoin::Address::from_script(output_script, bitcoin::Network::Regtest)
                        .map_err(ImplementationError::new)?;
                receiver
                    .get_address_info(&address)
                    .map(|info| info.is_mine)
                    .map_err(ImplementationError::new)
            })?;

        let payjoin = match custom_outputs {
            Some(txos) => payjoin.replace_receiver_outputs(
                txos,
                drain_script.expect("drain_script should be provided with custom_outputs"),
            )?,
            None => payjoin.substitute_receiver_script(&receiver.new_address()?.script_pubkey())?,
        }
        .commit_outputs();

        let inputs = match custom_inputs {
            Some(inputs) => inputs,
            None => {
                let candidate_inputs =
                    receiver.list_unspent()?.0.into_iter().map(input_pair_from_list_unspent);
                let selected_input = payjoin
                    .try_preserving_privacy(candidate_inputs)
                    .map_err(|e| format!("Failed to make privacy preserving selection: {e:?}"))?;
                vec![selected_input]
            }
        };
        let payjoin = payjoin
            .contribute_inputs(inputs)
            .map_err(|e| format!("Failed to contribute inputs: {e:?}"))?
            .commit_inputs();
        let payjoin = payjoin
            .apply_fee_range(Some(FeeRate::BROADCAST_MIN), Some(FeeRate::from_sat_per_vb_u32(2)))?;

        let payjoin_proposal = payjoin.finalize_proposal(|psbt: &Psbt| {
            receiver
                // call RPC manually to pass custom options
                .call::<bitcoind::vtype::WalletProcessPsbt>(
                    "walletprocesspsbt",
                    &[
                        json!(psbt.to_string()),
                        json!(None as Option<bool>),
                        json!(None as Option<&str>),
                        json!(Some(true)), // check that the receiver properly clears keypaths
                    ],
                )
                .map(|res| Psbt::from_str(&res.psbt).expect("psbt should be valid"))
                .map_err(ImplementationError::new)
        })?;
        Ok(payjoin_proposal)
    }

    fn extract_pj_tx(
        sender: &bitcoind::Client,
        psbt: Psbt,
    ) -> Result<bitcoin::Transaction, Box<dyn std::error::Error>> {
        let payjoin_psbt = sender.wallet_process_psbt(&psbt)?.psbt;
        let payjoin_psbt = sender
            .finalize_psbt(&Psbt::from_str(&payjoin_psbt)?)?
            .psbt
            .expect("should contain a PSBT");
        let payjoin_psbt = Psbt::from_str(&payjoin_psbt)?;
        tracing::debug!("Sender's Payjoin PSBT: {payjoin_psbt:#?}");

        Ok(payjoin_psbt.extract_tx()?)
    }

    fn input_pair_from_list_unspent(utxo: ListUnspentItem) -> InputPair {
        let utxo = utxo.into_model().expect("listunspent utxo should be convertible to model type");
        let script_pubkey = utxo.script_pubkey.clone();
        let psbtin = PsbtInput {
            // NOTE: non_witness_utxo is not necessary because bitcoin-cli always supplies
            // witness_utxo, even for non-witness inputs
            witness_utxo: Some(TxOut { value: utxo.amount, script_pubkey: utxo.script_pubkey }),
            redeem_script: utxo.redeem_script,
            //FIXME needs later bitcoind bitcoin version
            //witness_script: utxo.witness_script.clone(),
            ..Default::default()
        };
        let txin = TxIn {
            previous_output: OutPoint { txid: utxo.txid, vout: utxo.vout },
            ..Default::default()
        };
        // P2TR without witness requires explicit weight (spend type unknown until signing)
        let expected_weight =
            if script_pubkey.is_p2tr() { Some(Weight::from_wu(P2TR_INPUT_WEIGHT)) } else { None };
        InputPair::new(txin, psbtin, expected_weight).expect("Input pair should be valid")
    }

    #[cfg(feature = "v1")]
    struct HeaderMock(HashMap<String, String>);

    #[cfg(feature = "v1")]
    impl payjoin::receive::v1::Headers for HeaderMock {
        fn get_header(&self, key: &str) -> Option<&str> { self.0.get(key).map(|e| e.as_str()) }
    }

    #[cfg(feature = "v1")]
    impl HeaderMock {
        fn new(body: &[u8], content_type: &str) -> HeaderMock {
            let mut h = HashMap::new();
            h.insert("content-type".to_string(), content_type.to_string());
            h.insert("content-length".to_string(), body.len().to_string());
            HeaderMock(h)
        }
    }
}
