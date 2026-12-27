//! Errors from configuration parsing.
//!
//! Each message states one problem. Each message then states one fix.
//! A message contains no semicolon. The config domain messages follow
//! that two-sentence form and end with the fix sentence. The format
//! wrapper messages state the problem only. The YAML wrapper keeps
//! the parser message verbatim. That split is deliberate. The domain
//! messages are pinned by tests in their owning modules. A wrapper
//! must not add a second sentence after the parser text.

use super::cakwe::ConfigError;
use super::format::FormatError;

/// An error from the cakwe configuration.
///
/// The composing error wraps the format errors and the config
/// errors. The `code` method delegates each wrapped variant to the
/// inner code.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The format stage returned an error.
    #[error(transparent)]
    Format(#[from] FormatError),

    /// The config stage returned an error.
    #[error(transparent)]
    Config(#[from] ConfigError),
}

impl Error {
    /// Return a stable code for this error.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Format(error) => error.code(),
            Self::Config(error) => error.code(),
        }
    }
}

/// A result with [`Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::super::cakwe::ConfigError;
    use super::super::format::FormatError;
    use super::Error;

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn codes_delegate_to_the_inner_errors() {
        let format: Error = FormatError::MultipleDocuments.into();
        assert_eq!(format.code(), "config.multiple_documents");
        let config: Error = ConfigError::MissingImage.into();
        assert_eq!(config.code(), "config.missing_image");
        assert_ne!(format.code(), config.code());
    }
}
