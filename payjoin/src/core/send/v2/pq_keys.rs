use super::error::{InternalCreateRequestError, InternalDecapsulationError};
use super::{full_relay_url, CreateRequestError, DecapsulationError};
use crate::ohttp::{ohttp_encapsulate, process_get_res, OhttpResponse};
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
}

/// Fetches the receiver's key message for a URI that offers BIP 77's post-quantum layer, before
/// a session exists.
///
/// [`PqKeyFetch::create_request`] GETs the key mailbox, and [`PqKeyFetch::process_response`]
/// opens the receiver's key message against the receiver key.
///
/// A receiver shares its URI only once the directory has stored its key message, so the key
/// mailbox of a valid URI is never empty. An empty one means the directory withheld or lost the
/// key message, and [`PqKeyFetch::process_response`] returns an error that ends the session.
///
/// Nothing of the fetch is persisted, so an interrupted fetch starts again. The fetch needs no
/// PSBT. Finish it before funding the Original PSBT, so that a fetch that fails leaves no coins
/// reserved.
#[derive(Debug, Clone)]
pub struct PqKeyFetch {
    pj_param: PjParam,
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
    /// Prepare to fetch the keys the URI commits to. Returns `None` if the URI doesn't offer the
    /// post-quantum layer.
    pub fn new(pj_param: &PjParam) -> Option<PqKeyFetch> {
        pj_param.pq().then(|| PqKeyFetch { pj_param: pj_param.clone() })
    }

    /// Construct an OHTTP encapsulated request for the receiver's key message.
    ///
    /// Pass the response to [`PqKeyFetch::process_response`].
    pub fn create_request(
        &self,
        ohttp_relay: impl IntoUrl,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        let expiration = self.pj_param.expiration();
        if expiration.elapsed() {
            return Err(InternalCreateRequestError::Expired(expiration).into());
        }
        let key_mailbox = crate::pq::key_mailbox_id(self.pj_param.receiver_pubkey());
        let url = self
            .pj_param
            .endpoint()
            .join(&key_mailbox.to_string())
            .map_err(|e| InternalCreateRequestError::Url(e.into()))?;
        let (body, ohttp_ctx) =
            ohttp_encapsulate(self.pj_param.ohttp_keys(), "GET", url.as_str(), None)
                .map_err(InternalCreateRequestError::OhttpEncapsulation)?;
        Ok((Request::new_v2(&full_relay_url(&self.pj_param, ohttp_relay)?, &body), ohttp_ctx))
    }

    /// Process the directory's response to the request from [`PqKeyFetch::create_request`].
    ///
    /// An `Err` is fatal: the key mailbox is empty, the directory refused the request or sent a
    /// response that can't be read, or the key message is malformed or doesn't match the URI. End
    /// the session and don't pay the URI as classic BIP 77: the directory can cause any of these,
    /// and paying classic would let it strip the post-quantum layer. Only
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
        let opened = crate::pq::open_key_message(&key_message, receiver_key)
            .map_err(InternalDecapsulationError::PqKeyMessage)?;
        Ok(match opened {
            Some(ek) => PqKeyFetchStep::Ready(PqKeys {
                receiver_key: receiver_key.clone(),
                ek: ek.to_vec(),
            }),
            None => PqKeyFetchStep::UnsupportedSuite,
        })
    }
}

#[cfg(test)]
pub(super) mod test {
    use std::time::{Duration, SystemTime};

    use payjoin_test_utils::{BoxError, EXAMPLE_URL};

    use super::*;
    use crate::core::Url;
    use crate::ohttp::test::{answer_classic, gateway, relay_corruptions};
    use crate::ohttp::DirectoryResponseError;
    use crate::time::Time;
    use crate::HpkeKeyPair;

    /// A receiver's keys at the directory of [`gateway`], that directory's gateway, the
    /// receiver's key message, and the URI parameter that commits to it.
    struct Offer {
        gateway: ohttp::Server,
        key_message: Vec<u8>,
        ek: Vec<u8>,
        pj_param: PjParam,
    }

    /// A URI parameter for `receiver_key` that offers the post-quantum layer.
    pub(in crate::core::send::v2) fn offering_pj_param(
        receiver_key: HpkePublicKey,
        expiration: Time,
    ) -> PjParam {
        let (_, ohttp_keys) = gateway();
        PjParam::new(
            Url::parse(EXAMPLE_URL).expect("a valid URL"),
            crate::uri::ShortId::from(&receiver_key),
            expiration,
            ohttp_keys,
            receiver_key,
        )
        .with_pq()
    }

    fn offer() -> Result<Offer, BoxError> {
        let (gateway, _) = gateway();
        let ek = crate::pq::MlKemSecretKey::generate().encapsulation_key();
        let (receiver_key, key_message) =
            crate::pq::seal_key_message(HpkeKeyPair::gen_keypair().public_key(), &ek)?;
        Ok(Offer {
            gateway,
            key_message,
            ek: ek.to_vec(),
            pj_param: offering_pj_param(receiver_key, Time::from_now(Duration::from_secs(60))?),
        })
    }

    fn key_fetch(offer: &Offer) -> PqKeyFetch {
        PqKeyFetch::new(&offer.pj_param).expect("the URI offers the layer")
    }

    /// Ask for the key message and have the gateway answer with `status` and `body`.
    fn fetch_key_message(
        offer: &Offer,
        fetch: &PqKeyFetch,
        status: u16,
        body: &[u8],
    ) -> Result<Result<PqKeyFetchStep, DecapsulationError>, BoxError> {
        let (request, ctx) = fetch.create_request(EXAMPLE_URL)?;
        let (bhttp_request, response) = answer_classic(&offer.gateway, &request.body, status, body);
        let key_mailbox = crate::pq::key_mailbox_id(offer.pj_param.receiver_pubkey());
        assert_eq!(bhttp_request.control().method(), Some(&b"GET"[..]));
        assert_eq!(bhttp_request.control().path(), Some(format!("/{key_mailbox}").as_bytes()));
        Ok(fetch.process_response(&response, ctx))
    }

    /// A URI without the `PQ` parameter has no keys to fetch.
    #[test]
    fn new_needs_the_pq_parameter() -> Result<(), BoxError> {
        let (_, ohttp_keys) = gateway();
        let receiver_key = HpkeKeyPair::gen_keypair().1;
        let classic = PjParam::new(
            Url::parse(EXAMPLE_URL)?,
            crate::uri::ShortId::from(&receiver_key),
            Time::from_now(Duration::from_secs(60))?,
            ohttp_keys,
            receiver_key,
        );
        assert!(PqKeyFetch::new(&classic).is_none());
        assert!(PqKeyFetch::new(&classic.with_pq()).is_some());
        Ok(())
    }

    /// An empty key mailbox ends the fetch, and the key message, fetched over classic OHTTP,
    /// yields the receiver's keys.
    #[test]
    fn process_pq_key_message() -> Result<(), BoxError> {
        let offer = offer()?;
        let fetch = key_fetch(&offer);
        let error = fetch_key_message(&offer, &fetch, 202, &[])?.expect_err("the mailbox is empty");
        let expected = DecapsulationError::from(InternalDecapsulationError::PqKeyMailboxEmpty);
        assert_eq!(error.to_string(), expected.to_string());
        assert!(!error.is_ohttp_decapsulation_failure());
        match fetch_key_message(&offer, &fetch, 200, &offer.key_message)?? {
            PqKeyFetchStep::Ready(keys) => {
                assert_eq!(&keys.receiver_key, offer.pj_param.receiver_pubkey());
                assert_eq!(keys.ek, offer.ek);
            }
            step => panic!("expected Ready, got {step:?}"),
        }
        Ok(())
    }

    /// A client error status comes from the directory, which another request won't change, so
    /// it ends the fetch. A server error is asked again.
    #[test]
    fn fatal_directory_error_ends_the_key_fetch() -> Result<(), BoxError> {
        use http::StatusCode;
        use DirectoryResponseError::*;

        let offer = offer()?;
        let fetch = key_fetch(&offer);
        for (status, expected) in [
            (404, UnexpectedStatusCode(StatusCode::NOT_FOUND)),
            (400, UnexpectedStatusCode(StatusCode::BAD_REQUEST)),
        ] {
            let expected =
                DecapsulationError::from(InternalDecapsulationError::DirectoryResponse(expected))
                    .to_string();
            let error = fetch_key_message(&offer, &fetch, status, &[])?
                .expect_err("the directory's answer won't change");
            assert_eq!(error.to_string(), expected);
            assert!(!error.is_ohttp_decapsulation_failure());
        }

        match fetch_key_message(&offer, &fetch, 503, &[])?? {
            PqKeyFetchStep::Retry(error) => assert!(!error.is_ohttp_decapsulation_failure()),
            step => panic!("expected Retry, got {step:?}"),
        }
        Ok(())
    }

    /// A response the relay corrupted is a relay failure, and the fetch can be asked again.
    #[test]
    fn relay_corruption_is_an_ohttp_decapsulation_failure() -> Result<(), BoxError> {
        let offer = offer()?;
        let fetch = key_fetch(&offer);
        for corrupt in relay_corruptions() {
            let (request, ctx) = fetch.create_request(EXAMPLE_URL)?;
            let (_, response) =
                answer_classic(&offer.gateway, &request.body, 200, &offer.key_message);
            match fetch.process_response(&corrupt(response), ctx)? {
                PqKeyFetchStep::Retry(error) =>
                    assert!(error.is_ohttp_decapsulation_failure(), "{error}"),
                step => panic!("expected Retry, got {step:?}"),
            }
        }
        Ok(())
    }

    /// A key message that doesn't match the URI ends the fetch.
    #[test]
    fn bad_key_message_is_fatal() -> Result<(), BoxError> {
        use crate::pq::KeyMessageError;

        let offer = offer()?;
        let other = self::offer()?;
        let fetch = key_fetch(&offer);
        let error = fetch_key_message(&offer, &fetch, 200, &other.key_message)?
            .expect_err("the key message is unusable");
        let expected = DecapsulationError::from(InternalDecapsulationError::PqKeyMessage(
            KeyMessageError::Decryption,
        ));
        assert_eq!(
            payjoin_test_utils::format_chain(&error),
            payjoin_test_utils::format_chain(&expected)
        );
        assert!(!error.is_ohttp_decapsulation_failure());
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
        let offer = Offer {
            pj_param: offering_pj_param(receiver_key, Time::from_now(Duration::from_secs(60))?),
            ..offer()?
        };
        let fetch = key_fetch(&offer);
        assert!(matches!(
            fetch_key_message(&offer, &fetch, 200, &bytes("key_message"))??,
            PqKeyFetchStep::UnsupportedSuite
        ));
        Ok(())
    }

    /// No request of the key fetch is built once the URI has expired.
    #[test]
    fn expired_uri_fetches_no_pq_keys() -> Result<(), BoxError> {
        let expired = Time::try_from(SystemTime::now() - Duration::from_secs(1))?;
        let pj_param = offering_pj_param(HpkeKeyPair::gen_keypair().1, expired);
        let key_fetch = PqKeyFetch::new(&pj_param).expect("the URI offers the layer");
        let error = key_fetch.create_request(EXAMPLE_URL).err().expect("the URI has expired");
        assert!(error.is_expired());
        Ok(())
    }
}
