use std::error;

/// Format an error followed by each error in its source chain.
///
/// Bindings only see an error's `Display`, so this keeps the underlying cause
/// for errors whose `Display` describes only their own layer. A cause the
/// message already is, or ends with after a ": " separator, is skipped,
/// since some payjoin errors still include their source's message in their
/// own.
pub(crate) fn report(error: &dyn error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(error) = source {
        let cause = error.to_string();
        if message != cause && !message.ends_with(&format!(": {cause}")) {
            message.push_str(": ");
            message.push_str(&cause);
        }
        source = error.source();
    }
    message
}

/// Error arising due to the specific application implementation
///
/// e.g. database errors, network failures, wallet errors
#[derive(Debug, thiserror::Error, uniffi::Object)]
#[uniffi::export(Debug, Display)]
#[error(transparent)]
pub struct ImplementationError(#[from] payjoin::ImplementationError);

impl ImplementationError {
    pub fn new(e: impl error::Error + Send + Sync + 'static) -> Self {
        ImplementationError(payjoin::ImplementationError::new(e))
    }
}

impl From<ImplementationError> for payjoin::ImplementationError {
    fn from(value: ImplementationError) -> Self { value.0 }
}

#[derive(Debug, thiserror::Error, uniffi::Object)]
#[uniffi::export(Debug, Display)]
#[error("Error de/serializing JSON object: {0}")]
pub struct SerdeJsonError(#[from] serde_json::Error);

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiValidationError {
    #[error("Amount out of range: {amount_sat} sats (max {max_sat})")]
    AmountOutOfRange { amount_sat: u64, max_sat: u64 },
    #[error("{field} script is empty")]
    ScriptEmpty { field: String },
    #[error("{field} script too large: {len} bytes (max {max})")]
    ScriptTooLarge { field: String, len: u64, max: u64 },
    #[error("Witness stack has {count} items (max {max})")]
    WitnessItemsTooMany { count: u64, max: u64 },
    #[error("Witness item {index} too large: {len} bytes (max {max})")]
    WitnessItemTooLarge { index: u64, len: u64, max: u64 },
    #[error("Witness stack too large: {len} bytes (max {max})")]
    WitnessTooLarge { len: u64, max: u64 },
    #[error("Weight out of range: {weight_units} wu (max {max_wu})")]
    WeightOutOfRange { weight_units: u64, max_wu: u64 },
    #[error("Fee rate out of range: {value} {unit}")]
    FeeRateOutOfRange { value: u64, unit: String },
    #[error("Expiration out of range: {seconds} seconds (max {max})")]
    ExpirationOutOfRange { seconds: u64, max: u64 },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, uniffi::Error)]
pub enum ForeignError {
    #[error("Internal error: {0}")]
    InternalError(String),
}

impl From<uniffi::UnexpectedUniFFICallbackError> for ForeignError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::InternalError("Unexpected UniFFI callback error".to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use super::*;

    #[derive(Debug)]
    struct Layer {
        message: &'static str,
        source: Option<Box<Layer>>,
    }

    impl Layer {
        fn new(message: &'static str, source: Option<Layer>) -> Self {
            Self { message, source: source.map(Box::new) }
        }
    }

    impl fmt::Display for Layer {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str(self.message) }
    }

    impl error::Error for Layer {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            self.source.as_deref().map(|e| e as _)
        }
    }

    #[test]
    fn report_appends_each_cause() {
        let error =
            Layer::new("outer", Some(Layer::new("middle", Some(Layer::new("cause", None)))));
        assert_eq!(report(&error), "outer: middle: cause");
    }

    #[test]
    fn report_skips_a_cause_the_message_already_ends_with() {
        let error =
            Layer::new("outer: cause", Some(Layer::new("cause", Some(Layer::new("cause", None)))));
        assert_eq!(report(&error), "outer: cause");
    }

    #[test]
    fn report_skips_a_cause_the_message_is() {
        let error = Layer::new("cause", Some(Layer::new("cause", None)));
        assert_eq!(report(&error), "cause");
    }

    #[test]
    fn report_keeps_a_cause_that_only_ends_a_word() {
        let error = Layer::new("operation invalid", Some(Layer::new("valid", None)));
        assert_eq!(report(&error), "operation invalid: valid");
    }
}
