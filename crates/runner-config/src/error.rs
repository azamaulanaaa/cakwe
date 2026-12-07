//! Errors from configuration parsing.

/// An error from the runner configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The YAML text is not a valid runner configuration.
    #[error("the runner configuration is not valid YAML: {0}")]
    Yaml(#[from] serde_norway::Error),
}

impl Error {
    /// Return a stable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Yaml(_) => "config.yaml",
        }
    }
}

/// A result with [`Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Error;
    use crate::runner::RunnerConfig;

    #[test]
    fn codes_are_unique() -> Result<(), Box<dyn std::error::Error>> {
        let yaml = RunnerConfig::from_yaml("version: [")
            .err()
            .ok_or("the yaml parse must fail")?;
        let errors = [yaml];
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }
}
