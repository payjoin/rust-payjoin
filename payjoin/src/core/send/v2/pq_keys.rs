use super::error::{InternalCreateRequestError, InternalDecapsulationError};
use super::{full_relay_url, CreateRequestError, DecapsulationError};
use crate::ohttp::{
    ohttp_encapsulate, process_config_list_res, process_get_res, Encapsulation, OhttpResponse,
    PqOhttpKeys,
};
use crate::uri::v2::PjParam;
use crate::{HpkePublicKey, IntoUrl, Request};

/// The receiver's post-quantum keys, checked against the receiver key of the URI they were
/// fetched for.
///
/// Returned by [`PqKeyFetch::process_response`]. Pass them to
/// [`SenderBuilder::with_pq_keys`](super::SenderBuilder::with_pq_keys) to build a session that
/// uses BIP 77's post-quantum layer.
#[derive(Debug, Clone)]
pub struct PqKeys {
    /// The receiver key the keys were checked against.
    pub(super) receiver_key: HpkePublicKey,
    /// The receiver's ML-KEM-768 encapsulation key.
    pub(super) ek: Vec<u8>,
    /// The directory's post-quantum OHTTP key configuration the receiver committed to.
    pub(super) ohttp_keys: PqOhttpKeys,
}

/// Fetches the post-quantum OHTTP key configurations of the directory named in a URI that offers
/// BIP 77's post-quantum layer, the first of two steps that fetch the receiver's keys before a
/// session exists.
///
/// [`PqConfigFetch::create_request`] asks the directory for its key configuration list, and
/// [`PqConfigFetch::process_response`] returns the second step, a [`PqKeyFetch`].
///
/// The directory's configurations are fetched afresh for each session and never kept across
/// sessions. Nothing of either step is persisted, so an interrupted fetch starts again here.
///
/// The fetch needs no PSBT. Finish both steps before funding the Original PSBT, so that a fetch
/// that fails leaves no coins reserved.
#[derive(Debug, Clone)]
pub struct PqConfigFetch {
    pj_param: PjParam,
}

impl PqConfigFetch {
    /// Prepare to fetch the keys the URI commits to. Returns `None` if the URI doesn't offer the
    /// post-quantum layer.
    pub fn new(pj_param: &PjParam) -> Option<PqConfigFetch> {
        pj_param.pq().then(|| PqConfigFetch { pj_param: pj_param.clone() })
    }

    /// Construct an OHTTP encapsulated request for the directory's key configuration list.
    ///
    /// The request goes over classic OHTTP and names nothing specific to the session. Pass the
    /// response to [`PqConfigFetch::process_response`].
    pub fn create_request(
        &self,
        ohttp_relay: impl IntoUrl,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        create_get_request(
            &self.pj_param,
            ohttp_relay,
            Encapsulation::Classic(self.pj_param.ohttp_keys()),
            "/.well-known/ohttp-gateway?config_list",
        )
    }

    /// Process the directory's response to the request from [`PqConfigFetch::create_request`].
    ///
    /// Returns the step that fetches the receiver's keys with the post-quantum OHTTP key
    /// configurations the directory lists, or an answer worth asking again for.
    ///
    /// An `Err` is fatal: the directory refused the request, sent a response that can't be read,
    /// or lists no usable post-quantum configuration although the URI commits to one there. End
    /// the session. The error is never a reason to pay the URI as classic BIP 77.
    pub fn process_response(
        &self,
        response: &[u8],
        ohttp_ctx: OhttpResponse,
    ) -> Result<PqConfigFetchStep, DecapsulationError> {
        let listed = match process_config_list_res(response, ohttp_ctx) {
            Ok(listed) => listed,
            Err(e) if e.is_fatal() =>
                return Err(InternalDecapsulationError::DirectoryResponse(e).into()),
            Err(e) =>
                return Ok(PqConfigFetchStep::Retry(
                    InternalDecapsulationError::DirectoryResponse(e).into(),
                )),
        };
        let first = listed.first().cloned().ok_or(InternalDecapsulationError::NoPqOhttpKeys)?;
        Ok(PqConfigFetchStep::Ready(PqKeyFetch { pj_param: self.pj_param.clone(), first, listed }))
    }
}

/// The outcome of [`PqConfigFetch::process_response`].
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum PqConfigFetchStep {
    /// The directory lists a post-quantum configuration. Fetch the receiver's key message with
    /// this [`PqKeyFetch`].
    Ready(PqKeyFetch),
    /// The directory's answer is unusable for now. Ask again with the same [`PqConfigFetch`].
    Retry(DecapsulationError),
}

/// Fetches the receiver's key message, the second of two steps that fetch the receiver's keys
/// before a session exists.
///
/// Returned by [`PqConfigFetch::process_response`]. [`PqKeyFetch::create_request`] GETs the key
/// mailbox, and [`PqKeyFetch::process_response`] opens the receiver's key message against the
/// receiver key and the configurations the directory lists.
///
/// A receiver shares its URI only once the directory has stored its key message, so the key
/// mailbox of a valid URI is never empty. An empty one means the directory withheld or lost the
/// key message, and [`PqKeyFetch::process_response`] returns an error that ends the session.
#[derive(Debug, Clone)]
pub struct PqKeyFetch {
    pj_param: PjParam,
    /// The first listed configuration, the one the directory names for new sessions.
    first: PqOhttpKeys,
    /// Every post-quantum configuration the directory lists, in list order.
    listed: Vec<PqOhttpKeys>,
}

/// The outcome of [`PqKeyFetch::process_response`].
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum PqKeyFetchStep {
    /// The receiver's keys match the URI. Pass them to
    /// [`SenderBuilder::with_pq_keys`](super::SenderBuilder::with_pq_keys).
    Ready(PqKeys),
    /// The directory's answer is unusable for now. Ask again with the same [`PqKeyFetch`].
    Retry(DecapsulationError),
    /// The receiver's keys match the URI but name a suite this crate doesn't implement. Only the
    /// receiver could have chosen that suite, so a session built without keys may pay the URI as
    /// classic BIP 77.
    UnsupportedSuite,
}

impl PqKeyFetch {
    /// Construct an OHTTP encapsulated request for the receiver's key message, nested inside the
    /// first configuration the directory lists.
    ///
    /// Pass the response to [`PqKeyFetch::process_response`].
    pub fn create_request(
        &self,
        ohttp_relay: impl IntoUrl,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        create_get_request(
            &self.pj_param,
            ohttp_relay,
            Encapsulation::Nested(self.pj_param.ohttp_keys(), &self.first),
            &crate::pq::key_mailbox_id(self.pj_param.receiver_pubkey()).to_string(),
        )
    }

    /// Process the directory's response to the request from [`PqKeyFetch::create_request`].
    ///
    /// An `Err` is fatal: the key mailbox is empty, the directory refused the request or sent a
    /// response that can't be read, or the key message is malformed, doesn't match the URI, or
    /// names a supported OHTTP key configuration the directory doesn't list. End the session and
    /// don't pay the URI as classic BIP 77: the directory can cause any of these, and paying
    /// classic would let it strip the post-quantum layer. Only
    /// [`PqKeyFetchStep::UnsupportedSuite`], which the directory can't cause, allows that.
    pub fn process_response(
        &self,
        response: &[u8],
        ohttp_ctx: OhttpResponse,
    ) -> Result<PqKeyFetchStep, DecapsulationError> {
        let key_message = match process_get_res(response, ohttp_ctx) {
            Ok(Some(key_message)) => key_message,
            Ok(None) => return Err(InternalDecapsulationError::PqKeyMailboxEmpty.into()),
            Err(e) if e.is_fatal() =>
                return Err(InternalDecapsulationError::DirectoryResponse(e).into()),
            Err(e) =>
                return Ok(PqKeyFetchStep::Retry(
                    InternalDecapsulationError::DirectoryResponse(e).into(),
                )),
        };
        let receiver_key = self.pj_param.receiver_pubkey();
        let opened = crate::pq::open_key_message(&key_message, receiver_key, &self.listed)
            .map_err(InternalDecapsulationError::PqKeyMessage)?;
        Ok(match opened {
            Some(keys) => PqKeyFetchStep::Ready(PqKeys {
                receiver_key: receiver_key.clone(),
                ek: keys.ek.to_vec(),
                ohttp_keys: keys.config,
            }),
            None => PqKeyFetchStep::UnsupportedSuite,
        })
    }
}

/// An encapsulated GET of `path` at the URI's directory, unless the URI has expired.
fn create_get_request(
    pj_param: &PjParam,
    ohttp_relay: impl IntoUrl,
    encapsulation: Encapsulation<'_>,
    path: &str,
) -> Result<(Request, OhttpResponse), CreateRequestError> {
    let expiration = pj_param.expiration();
    if expiration.elapsed() {
        return Err(InternalCreateRequestError::Expired(expiration).into());
    }
    let url =
        pj_param.endpoint().join(path).map_err(|e| InternalCreateRequestError::Url(e.into()))?;
    let (body, ohttp_ctx) = ohttp_encapsulate(encapsulation, "GET", url.as_str(), None)
        .map_err(InternalCreateRequestError::OhttpEncapsulation)?;
    Ok((Request::new_v2(&full_relay_url(pj_param, ohttp_relay)?, &body), ohttp_ctx))
}

#[cfg(test)]
pub(super) mod test {
    use std::time::{Duration, SystemTime};

    use payjoin_test_utils::{BoxError, EXAMPLE_URL};

    use super::*;
    use crate::core::Url;
    use crate::ohttp::test::{
        answer_classic, answer_nested, config_list, nested_gateway, relay_corruptions, NestedAnswer,
    };
    use crate::ohttp::DirectoryResponseError;
    use crate::time::Time;
    use crate::HpkeKeyPair;

    /// A receiver's keys at the directory of [`nested_gateway`], that directory's gateway and key
    /// configuration list, the receiver's key message, and the URI parameter that commits to them.
    struct Offer {
        gateway: ohttp::Server,
        config_list: Vec<u8>,
        key_message: Vec<u8>,
        ek: Vec<u8>,
        pj_param: PjParam,
    }

    /// A URI parameter for `receiver_key` that offers the post-quantum layer.
    pub(in crate::core::send::v2) fn offering_pj_param(
        receiver_key: HpkePublicKey,
        expiration: Time,
    ) -> PjParam {
        let (_, ohttp_keys, _) = nested_gateway();
        PjParam::new(
            Url::parse(EXAMPLE_URL).expect("a valid URL"),
            crate::uri::ShortId::from(&receiver_key),
            expiration,
            ohttp_keys,
            receiver_key,
        )
        .with_pq()
    }

    /// An [`Offer`] that commits to `committed`, from a directory that lists its own
    /// post-quantum configuration, its classic one and then `also_listed`.
    fn offer(
        committed: &PqOhttpKeys,
        also_listed: Option<&PqOhttpKeys>,
    ) -> Result<Offer, BoxError> {
        let (gateway, ohttp_keys, first) = nested_gateway();
        let mut listed = vec![first.encode(), ohttp_keys.encode()?];
        listed.extend(also_listed.map(PqOhttpKeys::encode));
        let ek = crate::pq::MlKemSecretKey::generate().encapsulation_key();
        let (receiver_key, key_message) = crate::pq::seal_key_message(
            HpkeKeyPair::gen_keypair().public_key(),
            &ek,
            &committed.encode(),
        )?;
        Ok(Offer {
            gateway,
            config_list: config_list(&listed.iter().map(Vec::as_slice).collect::<Vec<_>>()),
            key_message,
            ek: ek.to_vec(),
            pj_param: offering_pj_param(receiver_key, Time::from_now(Duration::from_secs(60))?),
        })
    }

    /// A post-quantum OHTTP key configuration other than the one of [`nested_gateway`].
    fn other_pq_ohttp_keys() -> PqOhttpKeys {
        use hpke::{Kem, Serializable};

        let (_, pk) = hpke::kem::MlKem768::derive_keypair(&[2; 64]);
        let mut config = vec![1, 0x00, 0x41];
        config.extend_from_slice(&pk.to_bytes());
        config.extend_from_slice(&[0, 4, 0, 1, 0, 3]);
        PqOhttpKeys::decode(&config).expect("a valid configuration")
    }

    fn config_fetch(offer: &Offer) -> PqConfigFetch {
        PqConfigFetch::new(&offer.pj_param).expect("the URI offers the layer")
    }

    /// Fetch what the directory lists, the first step, to get the second.
    fn key_fetch(offer: &Offer) -> Result<PqKeyFetch, BoxError> {
        let fetch = config_fetch(offer);
        let (request, ctx) = fetch.create_request(EXAMPLE_URL)?;
        let (_, response) = answer_classic(&offer.gateway, &request.body, 200, &offer.config_list);
        match fetch.process_response(&response, ctx)? {
            PqConfigFetchStep::Ready(fetch) => Ok(fetch),
            step => panic!("expected Ready, got {step:?}"),
        }
    }

    /// Ask for the key message, the second step, and have the gateway give `answer`.
    fn fetch_key_message(
        offer: &Offer,
        fetch: &PqKeyFetch,
        answer: NestedAnswer<'_>,
    ) -> Result<Result<PqKeyFetchStep, DecapsulationError>, BoxError> {
        let (request, ctx) = fetch.create_request(EXAMPLE_URL)?;
        let (inner_request, response) = answer_nested(&offer.gateway, &request.body, answer);
        let key_mailbox = crate::pq::key_mailbox_id(offer.pj_param.receiver_pubkey());
        assert_eq!(inner_request.control().path(), Some(format!("/{key_mailbox}").as_bytes()));
        Ok(fetch.process_response(&response, ctx))
    }

    /// A URI without the `PQ` parameter has no keys to fetch.
    #[test]
    fn new_needs_the_pq_parameter() -> Result<(), BoxError> {
        let (_, ohttp_keys, _) = nested_gateway();
        let receiver_key = HpkeKeyPair::gen_keypair().1;
        let classic = PjParam::new(
            Url::parse(EXAMPLE_URL)?,
            crate::uri::ShortId::from(&receiver_key),
            Time::from_now(Duration::from_secs(60))?,
            ohttp_keys,
            receiver_key,
        );
        assert!(PqConfigFetch::new(&classic).is_none());
        assert!(PqConfigFetch::new(&classic.with_pq()).is_some());
        Ok(())
    }

    /// The first step asks for the directory's key configuration list and returns its
    /// post-quantum configurations. A list without one, or a directory that serves no list, ends
    /// the fetch.
    #[test]
    fn process_config_list() -> Result<(), BoxError> {
        let (_, _, pq_ohttp_keys) = nested_gateway();
        let offer = offer(&pq_ohttp_keys, None)?;
        let fetch = config_fetch(&offer);
        let no_pq_ohttp_keys =
            DecapsulationError::from(InternalDecapsulationError::NoPqOhttpKeys).to_string();
        for (status, body) in [(200, &[0, 0][..]), (404, &[][..])] {
            let (request, ctx) = fetch.create_request(EXAMPLE_URL)?;
            let (bhttp_request, response) =
                answer_classic(&offer.gateway, &request.body, status, body);
            assert_eq!(
                bhttp_request.control().path(),
                Some(&b"/.well-known/ohttp-gateway?config_list"[..])
            );
            let error = fetch
                .process_response(&response, ctx)
                .expect_err("a list without a post-quantum configuration is no use");
            assert_eq!(error.to_string(), no_pq_ohttp_keys, "{status}");
            assert!(!error.is_ohttp_decapsulation_failure(), "{status}");
        }

        let fetch = key_fetch(&offer)?;
        assert_eq!(fetch.listed, vec![pq_ohttp_keys.clone()]);
        assert_eq!(fetch.first, pq_ohttp_keys);
        Ok(())
    }

    /// A client error status or a response that can't be read ends the first step, and a server
    /// error is asked again.
    #[test]
    fn fatal_directory_error_ends_the_config_fetch() -> Result<(), BoxError> {
        let (_, _, pq_ohttp_keys) = nested_gateway();
        let offer = offer(&pq_ohttp_keys, None)?;
        let fetch = config_fetch(&offer);
        let bad_request = DecapsulationError::from(InternalDecapsulationError::DirectoryResponse(
            DirectoryResponseError::UnexpectedStatusCode(http::StatusCode::BAD_REQUEST),
        ))
        .to_string();

        let (request, ctx) = fetch.create_request(EXAMPLE_URL)?;
        let (_, response) = answer_classic(&offer.gateway, &request.body, 400, &[]);
        let error =
            fetch.process_response(&response, ctx).expect_err("the directory refused the request");
        assert_eq!(error.to_string(), bad_request);

        let (request, ctx) = fetch.create_request(EXAMPLE_URL)?;
        let (_, response) = answer_classic(&offer.gateway, &request.body, 503, &[]);
        match fetch.process_response(&response, ctx)? {
            PqConfigFetchStep::Retry(error) => assert!(!error.is_ohttp_decapsulation_failure()),
            step => panic!("expected Retry, got {step:?}"),
        }
        Ok(())
    }

    /// An empty key mailbox ends the fetch, and the key message, fetched nested inside the listed
    /// configuration, yields the receiver's keys.
    #[test]
    fn process_pq_key_message() -> Result<(), BoxError> {
        let (_, _, pq_ohttp_keys) = nested_gateway();
        let offer = offer(&pq_ohttp_keys, None)?;
        let fetch = key_fetch(&offer)?;
        let empty = NestedAnswer::Inner(202, &[]);
        let error = fetch_key_message(&offer, &fetch, empty)?.expect_err("the mailbox is empty");
        let expected = DecapsulationError::from(InternalDecapsulationError::PqKeyMailboxEmpty);
        assert_eq!(error.to_string(), expected.to_string());
        assert!(!error.is_ohttp_decapsulation_failure());
        let answer = NestedAnswer::Inner(200, &offer.key_message);
        match fetch_key_message(&offer, &fetch, answer)?? {
            PqKeyFetchStep::Ready(keys) => {
                assert_eq!(&keys.receiver_key, offer.pj_param.receiver_pubkey());
                assert_eq!(keys.ek, offer.ek);
                assert_eq!(keys.ohttp_keys, pq_ohttp_keys);
            }
            step => panic!("expected Ready, got {step:?}"),
        }
        Ok(())
    }

    /// A client error status or an unreadable inner response comes from the directory, which
    /// another request won't change, so it ends the fetch. A server error is asked again.
    #[test]
    fn fatal_directory_error_ends_the_key_fetch() -> Result<(), BoxError> {
        use http::StatusCode;
        use DirectoryResponseError::*;

        let (_, _, pq_ohttp_keys) = nested_gateway();
        let offer = offer(&pq_ohttp_keys, None)?;
        let fetch = key_fetch(&offer)?;
        let unreadable = [0; 8];
        for (answer, expected) in [
            (NestedAnswer::Inner(404, &[]), UnexpectedStatusCode(StatusCode::NOT_FOUND)),
            (NestedAnswer::Inner(400, &[]), UnexpectedStatusCode(StatusCode::BAD_REQUEST)),
            (NestedAnswer::Refused(403), NestedRequestRefused(StatusCode::FORBIDDEN)),
            (
                NestedAnswer::RawInner(&unreadable),
                InvalidInnerResponse(Box::new(InvalidSize {
                    size: 8,
                    expected: crate::directory::ENCAPSULATED_MESSAGE_BYTES,
                })),
            ),
        ] {
            let expected =
                DecapsulationError::from(InternalDecapsulationError::DirectoryResponse(expected))
                    .to_string();
            let error = fetch_key_message(&offer, &fetch, answer)?
                .expect_err("the directory's answer won't change");
            assert_eq!(error.to_string(), expected);
            assert!(!error.is_ohttp_decapsulation_failure());
        }

        let answer = NestedAnswer::Inner(503, &[]);
        match fetch_key_message(&offer, &fetch, answer)?? {
            PqKeyFetchStep::Retry(error) => assert!(!error.is_ohttp_decapsulation_failure()),
            step => panic!("expected Retry, got {step:?}"),
        }
        Ok(())
    }

    /// A response the relay corrupted is a relay failure in both steps, and either step can be
    /// asked again.
    #[test]
    fn relay_corruption_is_an_ohttp_decapsulation_failure() -> Result<(), BoxError> {
        let (_, _, pq_ohttp_keys) = nested_gateway();
        let offer = offer(&pq_ohttp_keys, None)?;
        let config_fetch = config_fetch(&offer);
        let key_fetch = key_fetch(&offer)?;
        for corrupt in relay_corruptions() {
            let (request, ctx) = config_fetch.create_request(EXAMPLE_URL)?;
            let (_, response) =
                answer_classic(&offer.gateway, &request.body, 200, &offer.config_list);
            match config_fetch.process_response(&corrupt(response), ctx)? {
                PqConfigFetchStep::Retry(error) =>
                    assert!(error.is_ohttp_decapsulation_failure(), "{error}"),
                step => panic!("expected Retry, got {step:?}"),
            }

            let (request, ctx) = key_fetch.create_request(EXAMPLE_URL)?;
            let answer = NestedAnswer::Inner(200, &offer.key_message);
            let (_, response) = answer_nested(&offer.gateway, &request.body, answer);
            match key_fetch.process_response(&corrupt(response), ctx)? {
                PqKeyFetchStep::Retry(error) =>
                    assert!(error.is_ohttp_decapsulation_failure(), "{error}"),
                step => panic!("expected Retry, got {step:?}"),
            }
        }
        Ok(())
    }

    /// The directory's post-quantum configurations are kept in list order, around a classic
    /// one: the key mailbox is fetched nested inside the first, and a key message that commits
    /// to the second is accepted.
    #[test]
    fn key_fetch_keeps_every_listed_configuration() -> Result<(), BoxError> {
        let (_, _, first) = nested_gateway();
        let second = other_pq_ohttp_keys();
        let offer = offer(&second, Some(&second))?;
        let fetch = key_fetch(&offer)?;
        assert_eq!(fetch.listed, vec![first.clone(), second.clone()]);
        assert_eq!(fetch.first, first);

        // The gateway holds only the first post-quantum configuration, so it opens only a
        // request nested inside that one.
        let answer = NestedAnswer::Inner(200, &offer.key_message);
        match fetch_key_message(&offer, &fetch, answer)?? {
            PqKeyFetchStep::Ready(keys) => assert_eq!(keys.ohttp_keys, second),
            step => panic!("expected Ready, got {step:?}"),
        }
        Ok(())
    }

    /// A key message that commits to a configuration the directory doesn't list, or that doesn't
    /// match the URI, ends the fetch.
    #[test]
    fn bad_key_message_is_fatal() -> Result<(), BoxError> {
        use crate::pq::KeyMessageError;

        let (_, _, pq_ohttp_keys) = nested_gateway();
        let unlisted = offer(&other_pq_ohttp_keys(), None)?;
        let offered = offer(&pq_ohttp_keys, None)?;
        let other = offer(&pq_ohttp_keys, None)?;
        for (offer, key_message, expected) in [
            (&unlisted, &unlisted.key_message, KeyMessageError::ConfigNotListed),
            (&offered, &other.key_message, KeyMessageError::Decryption),
        ] {
            let fetch = key_fetch(offer)?;
            let answer = NestedAnswer::Inner(200, key_message);
            let error =
                fetch_key_message(offer, &fetch, answer)?.expect_err("the key message is unusable");
            let expected =
                DecapsulationError::from(InternalDecapsulationError::PqKeyMessage(expected));
            assert_eq!(error.to_string(), expected.to_string());
            assert!(!error.is_ohttp_decapsulation_failure());
        }
        Ok(())
    }

    /// A key message that matches the URI but names a KEM this crate doesn't implement is neither
    /// an error nor keys.
    #[test]
    fn unknown_kem_is_an_unsupported_suite() -> Result<(), BoxError> {
        use bitcoin::hex::FromHex;

        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../../tests/vectors/bip77-pq-vectors.json"))?;
        let case = vectors["negative"]
            .as_array()
            .and_then(|cases| cases.iter().find(|case| case["name"] == "kem_id_unknown"))
            .expect("the vector is there");
        let bytes = |field: &str| {
            Vec::<u8>::from_hex(case[field].as_str().expect("a hex string")).expect("valid hex")
        };
        let receiver_key = HpkePublicKey::from_compressed_bytes(&bytes("receiver_secp256k1_pk"))?;
        let (_, _, pq_ohttp_keys) = nested_gateway();
        let offer = Offer {
            pj_param: offering_pj_param(receiver_key, Time::from_now(Duration::from_secs(60))?),
            ..offer(&pq_ohttp_keys, None)?
        };
        let fetch = key_fetch(&offer)?;
        let key_message = bytes("key_message");
        let answer = NestedAnswer::Inner(200, &key_message);
        assert!(matches!(
            fetch_key_message(&offer, &fetch, answer)??,
            PqKeyFetchStep::UnsupportedSuite
        ));
        Ok(())
    }

    /// Neither request of the key fetch is built once the URI has expired.
    #[test]
    fn expired_uri_fetches_no_pq_keys() -> Result<(), BoxError> {
        let expired = Time::try_from(SystemTime::now() - Duration::from_secs(1))?;
        let pj_param = offering_pj_param(HpkeKeyPair::gen_keypair().1, expired);
        let config_fetch = PqConfigFetch::new(&pj_param).expect("the URI offers the layer");
        let first = other_pq_ohttp_keys();
        let key_fetch = PqKeyFetch { pj_param, first: first.clone(), listed: vec![first] };
        let error = config_fetch.create_request(EXAMPLE_URL).err().expect("the URI has expired");
        assert!(error.is_expired());
        let error = key_fetch.create_request(EXAMPLE_URL).err().expect("the URI has expired");
        assert!(error.is_expired());
        Ok(())
    }
}
