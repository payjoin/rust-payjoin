use core::fmt;
use std::error;

use crate::hpke::HpkeError;
use crate::ohttp::{DirectoryResponseError, OhttpEncapsulationError};
use crate::time::Time;

/// Error that may occur during a v2 session typestate change
///
/// This is currently opaque type because we aren't sure which variants will stay.
/// You can only display it.
#[derive(Debug)]
pub struct SessionError(pub(super) InternalSessionError);

impl From<InternalSessionError> for SessionError {
    fn from(value: InternalSessionError) -> Self { SessionError(value) }
}

impl SessionError {
    pub(crate) fn is_ohttp_decapsulation_failure(&self) -> bool {
        matches!(
            &self.0,
            InternalSessionError::DirectoryResponse(e) if e.is_ohttp_decapsulation_failure()
        )
    }
}

impl From<crate::into_url::Error> for SessionError {
    fn from(e: crate::into_url::Error) -> Self { SessionError(InternalSessionError::ParseUrl(e)) }
}

#[derive(Debug)]
pub(crate) enum InternalSessionError {
    /// Url parsing failed
    ParseUrl(crate::into_url::Error),
    /// Hybrid Public Key Encryption failed
    Hpke(HpkeError),
    /// The directory returned a bad response
    DirectoryResponse(DirectoryResponseError),
    /// A session offering the post-quantum layer received a plaintext BIP 78 body
    Bip78Refused,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use InternalSessionError::*;

        match &self.0 {
            ParseUrl(_) => write!(f, "URL parsing failed"),
            Hpke(_) => write!(f, "Decryption failed"),
            DirectoryResponse(_) => write!(f, "Directory response error"),
            Bip78Refused =>
                write!(f, "BIP 78 request refused by a session offering post-quantum encryption"),
        }
    }
}

impl error::Error for SessionError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        use InternalSessionError::*;

        match &self.0 {
            ParseUrl(e) => Some(e),
            Hpke(e) => Some(e),
            DirectoryResponse(e) => Some(e),
            Bip78Refused => None,
        }
    }
}

/// Error returned when a receiver request could not be created.
///
/// Mirrors [`crate::send::v2::CreateRequestError`]: a narrow, opaque error for
/// the `create_poll_request` and `create_post_request` constructors. It carries
/// only their real failure modes, so callers can branch on expiry without
/// matching the broad [`crate::receive::Error`] or its Display string.
#[derive(Debug)]
pub struct CreateRequestError(InternalCreateRequestError);

#[derive(Debug)]
pub(crate) enum InternalCreateRequestError {
    /// Url parsing failed
    Url(crate::into_url::Error),
    /// Hybrid Public Key Encryption failed
    Hpke(HpkeError),
    /// OHTTP Encapsulation failed
    OhttpEncapsulation(OhttpEncapsulationError),
    /// The session has expired
    Expired(Time),
}

impl fmt::Display for CreateRequestError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use InternalCreateRequestError::*;

        match &self.0 {
            Url(_) => write!(f, "cannot parse url"),
            Hpke(_) => write!(f, "encryption failed"),
            OhttpEncapsulation(_) => write!(f, "encapsulation failed"),
            Expired(_expiration) => write!(f, "session expired"),
        }
    }
}

impl error::Error for CreateRequestError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        use InternalCreateRequestError::*;

        match &self.0 {
            Url(e) => Some(e),
            Hpke(e) => Some(e),
            OhttpEncapsulation(e) => Some(e),
            Expired(_) => None,
        }
    }
}

impl CreateRequestError {
    /// Returns `true` if the request could not be created because the session
    /// has expired.
    pub fn is_expired(&self) -> bool { matches!(self.0, InternalCreateRequestError::Expired(_)) }
}

impl From<InternalCreateRequestError> for CreateRequestError {
    fn from(value: InternalCreateRequestError) -> Self { CreateRequestError(value) }
}

impl From<crate::into_url::Error> for CreateRequestError {
    fn from(e: crate::into_url::Error) -> Self {
        CreateRequestError(InternalCreateRequestError::Url(e))
    }
}

impl From<HpkeError> for CreateRequestError {
    fn from(e: HpkeError) -> Self { CreateRequestError(InternalCreateRequestError::Hpke(e)) }
}

impl From<OhttpEncapsulationError> for CreateRequestError {
    fn from(e: OhttpEncapsulationError) -> Self {
        CreateRequestError(InternalCreateRequestError::OhttpEncapsulation(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::error::format_chain;
    use crate::ohttp::InvalidBhttpResponse;
    use crate::receive::{Error as ReceiveError, ProtocolError};

    #[test]
    fn create_request_error_is_expired() {
        let expired = CreateRequestError(InternalCreateRequestError::Expired(Time::now()));
        assert!(expired.is_expired());

        let other =
            CreateRequestError(InternalCreateRequestError::Url(crate::into_url::Error::BadScheme));
        assert!(!other.is_expired());
    }

    #[test]
    fn session_errors_report_cause_once() {
        let error = SessionError::from(crate::into_url::Error::BadScheme);
        assert_eq!(error.to_string(), "URL parsing failed");
        assert_eq!(format_chain(&error), "URL parsing failed: URL scheme is not allowed");

        let error = SessionError::from(InternalSessionError::Hpke(HpkeError::from(
            hpke::HpkeError::OpenError,
        )));
        assert_eq!(error.to_string(), "Decryption failed");
        assert_eq!(
            format_chain(&error),
            "Decryption failed: HPKE error: Failed to open ciphertext"
        );

        let receive_err = ReceiveError::from(ProtocolError::V2(error));
        assert_eq!(receive_err.to_string(), "Protocol error: Decryption failed");
        assert_eq!(
            format_chain(&receive_err),
            "Protocol error: Decryption failed: HPKE error: Failed to open ciphertext"
        );

        let dir_err = DirectoryResponseError::OhttpDecapsulation(ohttp::Error::Truncated);
        let error = SessionError::from(InternalSessionError::DirectoryResponse(dir_err));
        assert_eq!(error.to_string(), "Directory response error");
        assert_eq!(
            format_chain(&error),
            "Directory response error: OHTTP Decapsulation Error: a field was truncated"
        );

        let dir_err = DirectoryResponseError::InvalidBhttp(InvalidBhttpResponse::from(
            bhttp::Error::InvalidMode,
        ));
        let error = SessionError::from(InternalSessionError::DirectoryResponse(dir_err));
        assert_eq!(error.to_string(), "Directory response error");
        assert_eq!(
            format_chain(&error),
            "Directory response error: Invalid response: BHTTP error: the mode of the message was invalid"
        );
    }

    #[test]
    fn create_request_errors_report_cause_once() {
        let error = CreateRequestError::from(crate::into_url::Error::BadScheme);
        assert_eq!(error.to_string(), "cannot parse url");
        assert_eq!(format_chain(&error), "cannot parse url: URL scheme is not allowed");

        let error = CreateRequestError::from(HpkeError::from(hpke::HpkeError::OpenError));
        assert_eq!(error.to_string(), "encryption failed");
        assert_eq!(
            format_chain(&error),
            "encryption failed: HPKE error: Failed to open ciphertext"
        );

        let error =
            CreateRequestError::from(OhttpEncapsulationError::from(ohttp::Error::Truncated));
        assert_eq!(error.to_string(), "encapsulation failed");
        assert_eq!(
            format_chain(&error),
            "encapsulation failed: OHTTP error: a field was truncated"
        );
    }
}
