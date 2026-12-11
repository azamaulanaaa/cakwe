//! Errors from configuration parsing.
//!
//! Each message states one problem. Each message then states one fix.
//! A message contains no semicolon.

/// An error from the cakwe configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The YAML text is not a valid cakwe configuration.
    #[error("the cakwe configuration is not valid YAML: {0}")]
    Yaml(#[from] serde_norway::Error),
    /// The configuration has no image reference.
    #[error("the configuration has no image. Set `image` to an image reference.")]
    MissingImage,
    /// The platform text is not valid, or cakwe cannot run it as a workload.
    #[error(transparent)]
    Platform(#[from] cakwe_platform::Error),
    /// A step has no name.
    ///
    /// The `step` value is the 1-based position of the step in the list.
    #[error("step {step} has no name. Set `name` for step {step}.")]
    MissingStepName {
        /// The 1-based position of the step in the list.
        step: usize,
    },
    /// Two steps use the same name.
    #[error("step name `{0}` is a duplicate. Give each step a different name.")]
    DuplicateStepName(String),
    /// A step sets no command field.
    #[error("step `{step}` has no command. Set `cmd` or set `run`.")]
    MissingStepCommand {
        /// The name of the step.
        step: String,
    },
    /// A step sets both command fields.
    #[error(
        "step `{step}` has both `cmd` and `run`. Keep one of `cmd` and `run`. Remove the other one."
    )]
    ConflictingStepCommand {
        /// The name of the step.
        step: String,
    },
    /// A step sets an empty `cmd` list. A step can also set a list with
    /// an empty first value.
    #[error(
        "step `{step}` has an empty `cmd` list. Set `cmd` to a list with a program as the first value."
    )]
    EmptyStepCmd {
        /// The name of the step.
        step: String,
    },
    /// A step sets an empty `run` script.
    #[error(
        "step `{step}` has an empty `run` script. Set `run` to a script with at least one character."
    )]
    EmptyStepRun {
        /// The name of the step.
        step: String,
    },
    /// A timeout is zero.
    #[error("the timeout for {context} is zero. Set a timeout greater than zero.")]
    ZeroTimeout {
        /// The timeout location. The value is `every step` for the default
        /// timeout. The value names the step for a step timeout.
        context: String,
    },
    /// The environment variable name is not valid.
    #[error(
        "`{0}` is not a valid environment variable name. Use ASCII letters, digits, or `_`. Start the name with a letter or `_`."
    )]
    InvalidEnvironmentVariableName(String),
    /// The environment variable value contains a NUL byte.
    #[error(
        "the environment variable `{name}` has a value with a NUL byte. Remove the NUL byte from the value."
    )]
    InvalidEnvironmentVariableValue {
        /// The environment variable name.
        name: String,
    },
    /// One environment layer has a duplicate name.
    #[error("the environment variable `{0}` is a duplicate in one layer. List each name once.")]
    DuplicateEnvironmentVariable(String),
    /// One environment layer lists a name in `env` and in `env_unset`.
    #[error(
        "the environment variable `{0}` is in `env` and in `env_unset`. Keep the name in one list. Remove the name from the other list."
    )]
    ConflictingEnvironmentVariable(String),
    /// The working directory path is not valid.
    #[error(
        "`{0}` is not a valid working directory. Use an absolute path. Start the path with `/`."
    )]
    InvalidWorkingDirectory(String),
    /// The volume name is not valid.
    #[error(
        "`{0}` is not a valid volume name. Use 1 to 180 letters, digits, `-`, `_`, `.`, or `:`."
    )]
    InvalidVolumeName(String),
    /// The snapshot directory text is not valid.
    #[error(
        "`{0}` is not a valid snapshot directory. Set `dir` to a non-empty directory path. \
         The path must contain no NUL byte."
    )]
    InvalidSnapshotDir(String),
    /// The volume size is not valid.
    #[error("`{0}` is not a valid volume size. Use a multiple of 128 MiB, such as `1GiB`.")]
    InvalidVolumeSize(String),
    /// The mount path is not valid.
    #[error(
        "`{0}` is not a valid mount path. Use an absolute path of letters, digits, `/`, `.`, `-`, `_`, or `:`."
    )]
    InvalidMountPath(String),
    /// One list has a duplicate mount path.
    #[error("`{0}` is a duplicate mount path. Give each mount a different path.")]
    DuplicateMountPath(String),
    /// The `vcpus` value is zero.
    #[error("the `vcpus` value is zero. Set `vcpus` to a value greater than zero.")]
    ZeroVcpus,
    /// The `memory_mib` value is zero.
    #[error("the `memory_mib` value is zero. Set `memory_mib` to a value greater than zero.")]
    ZeroMemoryMib,
    /// One mapping has a duplicate key.
    #[error("`{0}` is a duplicate key in one mapping. List each key once.")]
    DuplicateKey(String),
    /// The YAML text has more than one document.
    #[error("the YAML text has more than one document. Keep one document only.")]
    MultipleDocuments,
    /// The indent width is outside the valid range.
    #[error("the indent width {0} is not valid. Use an indent width from 1 to 8.")]
    InvalidIndentWidth(usize),
    /// The print width is zero.
    #[error("the print width {0} is not valid. Use a print width greater than zero.")]
    InvalidPrintWidth(usize),
}

impl Error {
    /// Return a stable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Yaml(_) => "config.yaml",
            Self::MissingImage => "config.missing_image",
            Self::Platform(error) => error.code(),
            Self::MissingStepName { .. } => "config.missing_step_name",
            Self::DuplicateStepName(_) => "config.duplicate_step_name",
            Self::MissingStepCommand { .. } => "config.missing_step_command",
            Self::ConflictingStepCommand { .. } => "config.conflicting_step_command",
            Self::EmptyStepCmd { .. } => "config.empty_step_cmd",
            Self::EmptyStepRun { .. } => "config.empty_step_run",
            Self::ZeroTimeout { .. } => "config.zero_timeout",
            Self::InvalidEnvironmentVariableName(_) => "config.invalid_environment_variable_name",
            Self::InvalidEnvironmentVariableValue { .. } => {
                "config.invalid_environment_variable_value"
            }
            Self::DuplicateEnvironmentVariable(_) => "config.duplicate_environment_variable",
            Self::ConflictingEnvironmentVariable(_) => "config.conflicting_environment_variable",
            Self::InvalidWorkingDirectory(_) => "config.invalid_working_directory",
            Self::InvalidVolumeName(_) => "config.invalid_volume_name",
            Self::InvalidVolumeSize(_) => "config.invalid_volume_size",
            Self::InvalidSnapshotDir(_) => "config.invalid_snapshot_dir",
            Self::InvalidMountPath(_) => "config.invalid_mount_path",
            Self::DuplicateMountPath(_) => "config.duplicate_mount_path",
            Self::ZeroVcpus => "config.zero_vcpus",
            Self::ZeroMemoryMib => "config.zero_memory_mib",
            Self::DuplicateKey(_) => "config.duplicate_key",
            Self::MultipleDocuments => "config.multiple_documents",
            Self::InvalidIndentWidth(_) => "config.invalid_indent_width",
            Self::InvalidPrintWidth(_) => "config.invalid_print_width",
        }
    }
}

/// A result with [`Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Error;
    use crate::cakwe::CakweConfig;

    fn all_errors() -> Result<Vec<Error>, Box<dyn std::error::Error>> {
        let yaml = CakweConfig::from_yaml("version: [")
            .err()
            .ok_or("the yaml parse must fail")?;
        Ok(vec![
            yaml,
            Error::MissingImage,
            cakwe_platform::Error::InvalidPlatform {
                text: "linux".to_owned(),
                reason: cakwe_platform::PlatformError::PartCount { parts: 1 },
            }
            .into(),
            cakwe_platform::Error::UnsupportedPlatform {
                text: "windows/amd64".to_owned(),
            }
            .into(),
            Error::MissingStepName { step: 1 },
            Error::DuplicateStepName("test".to_owned()),
            Error::MissingStepCommand {
                step: "test".to_owned(),
            },
            Error::ConflictingStepCommand {
                step: "test".to_owned(),
            },
            Error::EmptyStepCmd {
                step: "test".to_owned(),
            },
            Error::EmptyStepRun {
                step: "test".to_owned(),
            },
            Error::ZeroTimeout {
                context: "every step".to_owned(),
            },
            Error::InvalidEnvironmentVariableName("1FOO".to_owned()),
            Error::InvalidEnvironmentVariableValue {
                name: "FOO".to_owned(),
            },
            Error::DuplicateEnvironmentVariable("FOO".to_owned()),
            Error::ConflictingEnvironmentVariable("FOO".to_owned()),
            Error::InvalidWorkingDirectory("relative".to_owned()),
            Error::InvalidVolumeName("bad/name".to_owned()),
            Error::InvalidVolumeSize("3MiB".to_owned()),
            Error::InvalidSnapshotDir(String::new()),
            Error::InvalidMountPath("relative".to_owned()),
            Error::DuplicateMountPath("/data".to_owned()),
            Error::ZeroVcpus,
            Error::ZeroMemoryMib,
            Error::DuplicateKey("version".to_owned()),
            Error::MultipleDocuments,
            Error::InvalidIndentWidth(0),
            Error::InvalidPrintWidth(0),
        ])
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn codes_are_unique() -> Result<(), Box<dyn std::error::Error>> {
        let errors = all_errors()?;
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
        Ok(())
    }

    #[test]
    fn messages_have_no_semicolon() -> Result<(), Box<dyn std::error::Error>> {
        for error in all_errors()? {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
        Ok(())
    }

    #[test]
    fn messages_state_the_fix() {
        assert_eq!(
            Error::MissingImage.to_string(),
            "the configuration has no image. Set `image` to an image reference."
        );
        assert_eq!(
            Error::ConflictingStepCommand {
                step: "test".to_owned(),
            }
            .to_string(),
            "step `test` has both `cmd` and `run`. Keep one of `cmd` and `run`. \
             Remove the other one."
        );
        assert_eq!(
            Error::InvalidEnvironmentVariableName("1FOO".to_owned()).to_string(),
            "`1FOO` is not a valid environment variable name. \
             Use ASCII letters, digits, or `_`. \
             Start the name with a letter or `_`."
        );
        assert_eq!(
            Error::InvalidEnvironmentVariableValue {
                name: "FOO".to_owned(),
            }
            .to_string(),
            "the environment variable `FOO` has a value with a NUL byte. \
             Remove the NUL byte from the value."
        );
        assert_eq!(
            Error::ZeroTimeout {
                context: "step `test`".to_owned(),
            }
            .code(),
            "config.zero_timeout"
        );
        assert_eq!(
            Error::DuplicateKey("version".to_owned()).to_string(),
            "`version` is a duplicate key in one mapping. List each key once."
        );
        assert_eq!(
            Error::DuplicateMountPath("/data".to_owned()).to_string(),
            "`/data` is a duplicate mount path. Give each mount a different path."
        );
        assert_eq!(
            Error::InvalidMountPath("relative".to_owned()).to_string(),
            "`relative` is not a valid mount path. \
             Use an absolute path of letters, digits, `/`, `.`, `-`, `_`, or `:`."
        );
        assert_eq!(
            Error::DuplicateStepName("test".to_owned()).to_string(),
            "step name `test` is a duplicate. Give each step a different name."
        );
        assert_eq!(
            Error::MultipleDocuments.to_string(),
            "the YAML text has more than one document. Keep one document only."
        );
    }
}
