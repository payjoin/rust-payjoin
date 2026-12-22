#[derive(Debug, thiserror::Error, uniffi::Object)]
#[uniffi::export(Debug, Display)]
#[error(transparent)]
pub struct UriParseError(#[from] payjoin::UriParseError);

#[derive(Debug, PartialEq, Eq, thiserror::Error, uniffi::Object)]
#[uniffi::export(Debug, Display, Eq)]
#[error("URI doesn't support payjoin: {msg}")]
pub struct PjNotSupported {
    msg: String,
}

impl PjNotSupported {
    pub(crate) fn from_display(uri: impl std::fmt::Display) -> Self {
        Self { msg: uri.to_string() }
    }
}

#[derive(Debug, thiserror::Error, uniffi::Object)]
#[uniffi::export(Debug, Display)]
#[error(transparent)]
pub struct UrlParseError(#[from] payjoin::UrlParseError);

#[derive(Debug, thiserror::Error, uniffi::Object)]
#[uniffi::export(Debug, Display)]
#[error(transparent)]
pub struct IntoUrlError(#[from] payjoin::IntoUrlError);
