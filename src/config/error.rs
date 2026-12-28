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

    fn all_errors() -> Vec<Error> {
        vec![
            Error::Format(FormatError::MultipleDocuments),
            Error::Config(ConfigError::MissingImage),
        ]
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn all_errors_covers_each_variant() {
        assert_eq!(all_errors().len(), 2);
    }

    #[test]
    fn messages_have_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }

    #[test]
    fn composing_errors_keep_the_exact_child_text() {
        assert_eq!(
            Error::from(FormatError::MultipleDocuments).to_string(),
            "the YAML text has more than one document. Keep one document only."
        );
        assert_eq!(
            Error::from(ConfigError::MissingImage).to_string(),
            "the configuration has no image. Set `image` to an image reference."
        );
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
