use core::fmt;

use crate::ohttp::DirectoryResponseError;
use crate::time::Time;

/// Error returned when request could not be created.
///
/// This error can currently only happen due to programmer mistake.
/// `unwrap()`ing it is thus considered OK in Rust but you may achieve nicer message by displaying
/// it.
#[derive(Debug)]
pub struct CreateRequestError(InternalCreateRequestError);

#[derive(Debug)]
pub(crate) enum InternalCreateRequestError {
    Url(crate::into_url::Error),
    Hpke(crate::hpke::HpkeError),
    OhttpEncapsulation(crate::ohttp::OhttpEncapsulationError),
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

impl std::error::Error for CreateRequestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use InternalCreateRequestError::*;

        match &self.0 {
            Url(error) => Some(error),
            Hpke(error) => Some(error),
            OhttpEncapsulation(error) => Some(error),
            Expired(_) => None,
        }
    }
}

impl From<InternalCreateRequestError> for CreateRequestError {
    fn from(value: InternalCreateRequestError) -> Self { CreateRequestError(value) }
}

impl CreateRequestError {
    /// Returns `true` if the request could not be created because the session
    /// has expired.
    pub fn is_expired(&self) -> bool { matches!(self.0, InternalCreateRequestError::Expired(_)) }
}

impl From<crate::into_url::Error> for CreateRequestError {
    fn from(value: crate::into_url::Error) -> Self {
        CreateRequestError(InternalCreateRequestError::Url(value))
    }
}

/// Error returned for v2-specific payload decapsulation errors.
#[derive(Debug)]
pub struct DecapsulationError(InternalDecapsulationError);

#[derive(Debug)]
pub(crate) enum InternalDecapsulationError {
    /// The HPKE failed.
    Hpke(crate::hpke::HpkeError),
    /// The directory returned a bad response
    DirectoryResponse(DirectoryResponseError),
    /// The key message was malformed or didn't match the URI's receiver key
    PqKeyMessage(crate::pq::KeyMessageError),
    /// The directory has no key message for the URI's receiver key
    PqKeyMailboxEmpty,
}

impl fmt::Display for DecapsulationError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use InternalDecapsulationError::*;

        match &self.0 {
            Hpke(_) => write!(f, "Decryption failed"),
            DirectoryResponse(_) => write!(f, "Directory response error"),
            PqKeyMessage(_) => write!(f, "Invalid post-quantum key message"),
            PqKeyMailboxEmpty =>
                write!(f, "The directory has no post-quantum key message for this URI"),
        }
    }
}

impl std::error::Error for DecapsulationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use InternalDecapsulationError::*;

        match &self.0 {
            Hpke(error) => Some(error),
            DirectoryResponse(e) => Some(e),
            PqKeyMessage(e) => Some(e),
            PqKeyMailboxEmpty => None,
        }
    }
}

impl DecapsulationError {
    /// Returns `true` if the directory's response failed OHTTP decapsulation,
    /// or was not the size of an encapsulated response.
    ///
    /// The OHTTP relay may have produced such a response, so the error is
    /// always transient. An error in a response that passed OHTTP
    /// decapsulation returns `false`.
    pub fn is_ohttp_decapsulation_failure(&self) -> bool {
        matches!(
            &self.0,
            InternalDecapsulationError::DirectoryResponse(e) if e.is_ohttp_decapsulation_failure()
        )
    }
}

impl From<InternalDecapsulationError> for DecapsulationError {
    fn from(value: InternalDecapsulationError) -> Self { DecapsulationError(value) }
}

impl From<InternalDecapsulationError> for super::ResponseError {
    fn from(value: InternalDecapsulationError) -> Self {
        super::InternalValidationError::V2Decapsulation(value.into()).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::error::format_chain;
    use crate::hpke::HpkeError;
    use crate::ohttp::{InvalidBhttpResponse, OhttpEncapsulationError};

    #[test]
    fn create_request_error_is_expired() {
        let expired = CreateRequestError(InternalCreateRequestError::Expired(Time::now()));
        assert!(expired.is_expired());

        let other =
            CreateRequestError(InternalCreateRequestError::Url(crate::into_url::Error::BadScheme));
        assert!(!other.is_expired());
    }

    #[test]
    fn create_request_errors_report_cause_once() {
        let error =
            CreateRequestError(InternalCreateRequestError::Url(crate::into_url::Error::BadScheme));
        assert_eq!(error.to_string(), "cannot parse url");
        assert_eq!(format_chain(&error), "cannot parse url: URL scheme is not allowed");

        let error = CreateRequestError(InternalCreateRequestError::Hpke(HpkeError::from(
            hpke::HpkeError::OpenError,
        )));
        assert_eq!(error.to_string(), "encryption failed");
        assert_eq!(
            format_chain(&error),
            "encryption failed: HPKE error: Failed to open ciphertext"
        );

        let error = CreateRequestError(InternalCreateRequestError::OhttpEncapsulation(
            OhttpEncapsulationError::from(ohttp::Error::Truncated),
        ));
        assert_eq!(error.to_string(), "encapsulation failed");
        assert_eq!(
            format_chain(&error),
            "encapsulation failed: OHTTP error: a field was truncated"
        );
    }

    #[test]
    fn decapsulation_errors_report_cause_once() {
        let hpke_err =
            InternalDecapsulationError::Hpke(HpkeError::from(hpke::HpkeError::OpenError));
        let error = DecapsulationError::from(hpke_err);
        assert_eq!(error.to_string(), "Decryption failed");
        assert_eq!(
            format_chain(&error),
            "Decryption failed: HPKE error: Failed to open ciphertext"
        );

        let dir_err = DirectoryResponseError::OhttpDecapsulation(ohttp::Error::Truncated);
        let error =
            DecapsulationError::from(InternalDecapsulationError::DirectoryResponse(dir_err));
        assert_eq!(error.to_string(), "Directory response error");
        assert_eq!(
            format_chain(&error),
            "Directory response error: OHTTP Decapsulation Error: a field was truncated"
        );

        let dir_err = DirectoryResponseError::InvalidBhttp(InvalidBhttpResponse::from(
            bhttp::Error::InvalidMode,
        ));
        let error =
            DecapsulationError::from(InternalDecapsulationError::DirectoryResponse(dir_err));
        assert_eq!(error.to_string(), "Directory response error");
        assert_eq!(
            format_chain(&error),
            "Directory response error: Invalid response: BHTTP error: the mode of the message was invalid"
        );

        let error = DecapsulationError::from(InternalDecapsulationError::PqKeyMessage(
            crate::pq::KeyMessageError::Decryption,
        ));
        assert_eq!(error.to_string(), "Invalid post-quantum key message");
        assert_eq!(
            format_chain(&error),
            "Invalid post-quantum key message: key message does not decrypt under the URI's receiver key"
        );
    }
}
