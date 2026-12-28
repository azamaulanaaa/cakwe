//! Errors from configuration parsing.
//!
//! Each message states one problem. Each message then states one fix.
//! A message contains no semicolon. The config domain messages follow
//! that two-sentence form and end with the fix sentence. The format
//! wrapper messages state the problem only. The YAML wrapper keeps
//! the parser message verbatim. That split is deliberate. The domain
//! messages are pinned by tests in their owning modules. A wrapper
//! must not add a second sentence after the parser text.
//!
//! Shared validation text stays identical across layers.
//! A dependency direction can forbid one layer from reusing another.
//! Each layer then keeps the identical text.
//! Each layer pins the text with an exact-string test.
//! Change the shared text in all layers at the same time.

use super::cakwe::ConfigError;
use super::format::FormatError;

/// An error from the cakwe configuration.
///
/// The composing error wraps the format errors and the config
/// errors.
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
    fn wrapped_errors_keep_their_variant() {
        let format: Error = FormatError::MultipleDocuments.into();
        assert!(matches!(
            format,
            Error::Format(FormatError::MultipleDocuments)
        ));
        let config: Error = ConfigError::MissingImage.into();
        assert!(matches!(config, Error::Config(ConfigError::MissingImage)));
    }
}
