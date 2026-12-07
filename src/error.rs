//! Errors returned by the `cakwe` command line interface.
//!
//! A validation message states one problem and one fix. A wrapped error
//! keeps the text of the wrapped error. A message contains no semicolon.

/// An error from the `cakwe` command line interface.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// A local file operation failed.
    #[error("cakwe could not read or write a local file: {0}")]
    Io(#[from] std::io::Error),
    /// The cakwe configuration returned an error.
    #[error(transparent)]
    Config(#[from] cakwe_config::Error),
    /// The job orchestration returned an error.
    #[error(transparent)]
    Core(#[from] cakwe_core::Error),
    /// The run command has no image and no configuration file.
    #[error(
        "the run command has no image. Add an image name after `run`. Or use `--file` to read a configuration file."
    )]
    MissingImage,
    /// The run command has no command to run in the guest.
    #[error("the run command has no command. Add a command after the image name.")]
    MissingRunCommand,
    /// The run command sets a configuration file and ad-hoc options.
    #[error(
        "the run command has both a configuration file and ad-hoc options. Use one mode. Remove the options from the other mode."
    )]
    ConflictingRunMode,
    /// The configuration version is not supported.
    #[error("the configuration version is not supported. Use version `1` in the configuration.")]
    UnsupportedConfigVersion,
    /// The configuration sets a resource limit that cakwe cannot apply yet.
    #[error(
        "the resource `{field}` has the value {value}. Cakwe cannot apply this value yet. Remove the field from `resources`."
    )]
    UnsupportedResource {
        /// The resource field name.
        field: String,
        /// The value from the configuration.
        value: String,
    },
    /// The environment assignment has no `=` separator.
    #[error("`{0}` is not a valid environment assignment. Set the value as `NAME=value`.")]
    InvalidEnvironmentAssignment(String),
    /// The environment variable name is not valid.
    #[error(
        "`{0}` is not a valid environment variable name. Use ASCII letters, digits, or `_`. Start the name with a letter or `_`."
    )]
    InvalidEnvironmentVariableName(String),
    /// The volume value is not valid.
    #[error(
        "`{0}` is not a valid volume value. Use `NAME:/path` as the value. Start the path with `/`."
    )]
    InvalidVolumeSpec(String),
    /// The data disk value is not valid.
    #[error(
        "`{0}` is not a valid data value. Use `NAME:/path`, `NAME:/path:ro`, or `NAME:/path:rw` as the value."
    )]
    InvalidDataSpec(String),
    /// The working directory path is not valid.
    #[error(
        "`{0}` is not a valid working directory. Use an absolute path. Start the path with `/`."
    )]
    InvalidWorkingDirectory(String),
    /// The size text is not valid.
    #[error(
        "`{0}` is not a valid size. Use a number with `KiB`, `MiB`, or `GiB`. Use a plain number for bytes."
    )]
    InvalidSize(String),
    /// The size is not a multiple of 128 MiB.
    #[error("`{0}` is not a multiple of 128 MiB. Set `--size` to a multiple of 128 MiB.")]
    SizeNotMultiple(String),
    /// The client cannot connect to the server.
    #[error("`{0}` is not a reachable server. Start the server or check the address.")]
    RemoteUnavailable(String),
    /// The server returned a structured error.
    ///
    /// The message is the server message. The code from the server is
    /// the code of this error.
    #[error("{message}")]
    Remote {
        /// The stable error code from the server.
        code: String,
        /// The error message from the server.
        message: String,
    },
    /// The server transport stopped with an error.
    #[error("the server transport stopped with an error: {0}")]
    Transport(String),
    /// The serve command conflicts with the client `--server` option.
    #[error(
        "the serve command conflicts with the `--server` option. Remove `--server` to start a server."
    )]
    ConflictingServeOptions,
    /// The server token is set in two places with two different values.
    #[error(
        "the server token is set two times. Use `--token` in one place. Remove the other token."
    )]
    ConflictingTokens,
    /// The live stats command has no server.
    #[error("live stats needs a server. Start a server and pass `--server`.")]
    LiveStatsNeedsServer,
    /// A remote listen address has no token.
    #[error(
        "the listen address `{0}` is not a loopback address. Set `--token` for a remote address. Or use a loopback address."
    )]
    InsecureServerBind(String),
}

impl Error {
    /// Return a stable code for this error.
    ///
    /// A remote error returns the code from the server.
    pub(crate) fn code(&self) -> String {
        match self {
            Self::Io(_) => "cli.io",
            Self::Config(error) => error.code(),
            Self::Core(error) => error.code(),
            Self::MissingImage => "cli.missing_image",
            Self::MissingRunCommand => "cli.missing_run_command",
            Self::ConflictingRunMode => "cli.conflicting_run_mode",
            Self::UnsupportedConfigVersion => "cli.unsupported_config_version",
            Self::UnsupportedResource { .. } => "cli.unsupported_resource",
            Self::InvalidEnvironmentAssignment(_) => "cli.invalid_environment_assignment",
            Self::InvalidEnvironmentVariableName(_) => "cli.invalid_environment_variable_name",
            Self::InvalidVolumeSpec(_) => "cli.invalid_volume_spec",
            Self::InvalidDataSpec(_) => "cli.invalid_data_spec",
            Self::InvalidWorkingDirectory(_) => "cli.invalid_working_directory",
            Self::InvalidSize(_) => "cli.invalid_size",
            Self::SizeNotMultiple(_) => "cli.size_not_multiple",
            Self::RemoteUnavailable(_) => "cli.remote_unavailable",
            Self::Remote { code, .. } => code.as_str(),
            Self::Transport(_) => "cli.transport",
            Self::ConflictingServeOptions => "cli.conflicting_serve_options",
            Self::ConflictingTokens => "cli.conflicting_tokens",
            Self::InsecureServerBind(_) => "cli.insecure_server_bind",
            Self::LiveStatsNeedsServer => "cli.live_stats_needs_server",
        }
        .to_owned()
    }
}

/// A result with [`Error`] as the error type.
pub(crate) type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Error;

    fn all_errors() -> Vec<Error> {
        vec![
            Error::Io(std::io::Error::other("test failure")),
            Error::MissingImage,
            Error::MissingRunCommand,
            Error::ConflictingRunMode,
            Error::UnsupportedConfigVersion,
            Error::UnsupportedResource {
                field: "vcpus".to_owned(),
                value: "4".to_owned(),
            },
            Error::InvalidEnvironmentAssignment("FOO".to_owned()),
            Error::InvalidEnvironmentVariableName("1FOO".to_owned()),
            Error::InvalidVolumeSpec("cache".to_owned()),
            Error::InvalidDataSpec("data".to_owned()),
            Error::InvalidWorkingDirectory("relative".to_owned()),
            Error::InvalidSize("large".to_owned()),
            Error::SizeNotMultiple("1KiB".to_owned()),
            Error::RemoteUnavailable("http://127.0.0.1:50051".to_owned()),
            Error::Remote {
                code: "core.missing_image".to_owned(),
                message: "the job image reference is empty".to_owned(),
            },
            Error::Transport("transport closed".to_owned()),
            Error::ConflictingServeOptions,
            Error::ConflictingTokens,
            Error::InsecureServerBind("0.0.0.0:50051".to_owned()),
            Error::LiveStatsNeedsServer,
        ]
    }

    #[test]
    fn error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<Error>();
    }

    #[test]
    fn codes_are_unique() {
        let errors = all_errors();
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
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
    fn messages_state_the_fix() {
        assert_eq!(
            Error::MissingImage.to_string(),
            "the run command has no image. Add an image name after `run`. \
             Or use `--file` to read a configuration file."
        );
        assert_eq!(
            Error::InvalidEnvironmentVariableName("1FOO".to_owned()).to_string(),
            "`1FOO` is not a valid environment variable name. \
             Use ASCII letters, digits, or `_`. \
             Start the name with a letter or `_`."
        );
        assert_eq!(
            Error::UnsupportedResource {
                field: "vcpus".to_owned(),
                value: "4".to_owned(),
            }
            .to_string(),
            "the resource `vcpus` has the value 4. Cakwe cannot apply this value yet. \
             Remove the field from `resources`."
        );
        assert_eq!(Error::MissingRunCommand.code(), "cli.missing_run_command");
        let remote = Error::Remote {
            code: "core.missing_image".to_owned(),
            message: "the job image reference is empty".to_owned(),
        };
        assert_eq!(remote.code(), "core.missing_image");
        assert_eq!(remote.to_string(), "the job image reference is empty");
    }
}
