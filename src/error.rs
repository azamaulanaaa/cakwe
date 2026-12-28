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
    Config(#[from] crate::config::Error),
    /// The disk stage returned an error.
    #[error(transparent)]
    Disk(#[from] cakwe_core::DiskError),
    /// The format stage returned an error.
    #[error(transparent)]
    Format(#[from] crate::config::FormatError),
    /// The disk export returned an error.
    #[error(transparent)]
    Export(#[from] cakwe_core::ExportError),
    /// The snapshot spool returned an error.
    #[error(transparent)]
    Snapshot(#[from] cakwe_core::SnapshotError),
    /// The job orchestration returned an error.
    #[error(transparent)]
    Core(#[from] cakwe_core::Error),
    /// A bundled payload could not be extracted or verified.
    #[error(transparent)]
    Payload(#[from] crate::payload::Error),
    /// The run command has no image and no configuration file.
    #[error("the run command has no image. Add an image name after `run`.")]
    MissingImage,
    /// The run command has no command to run in the guest.
    #[error("the run command has no command. Add a command after the image name.")]
    MissingRunCommand,
    /// The run command sets a configuration file and ad-hoc options.
    #[error("the run command has both a configuration file and ad-hoc options. Use one mode.")]
    ConflictingRunMode,
    /// The configuration version is not supported.
    #[error("the configuration version is not supported. Use version `1` in the configuration.")]
    UnsupportedConfigVersion,
    /// The platform text is not valid, or cakwe cannot run it as a workload.
    #[error(transparent)]
    Platform(#[from] cakwe_core::WorkloadError),
    /// A resource value is outside the range of its field.
    #[error("the resource `{field}` has the value {value}. Use a value from 1 to {max}.")]
    InvalidResource {
        /// The resource field name.
        field: &'static str,
        /// The value from the wire.
        value: u64,
        /// The largest accepted value.
        max: u64,
    },
    /// The `vcpus` value is zero and the host has no vCPU budget.
    #[error(
        "the `vcpus` value is zero and this host has no vCPU budget. Set `vcpus` to an explicit value."
    )]
    ZeroVcpusNoBudget,
    /// The environment assignment has no `=` separator.
    #[error("`{0}` is not a valid environment assignment. Set the value as `NAME=value`.")]
    InvalidEnvironmentAssignment(String),
    /// One environment file line is not valid.
    #[error(
        "`{text}` is not a valid environment line at {file}:{line}. Set the line as `NAME=value`."
    )]
    InvalidEnvironmentLine {
        /// The file path.
        file: String,
        /// The 1-based line number.
        line: usize,
        /// The line text.
        text: String,
    },
    /// The environment variable name is not valid.
    #[error(
        "`{0}` is not a valid environment variable name. Use ASCII letters, digits, or `_`, and start the name with a letter or `_`."
    )]
    InvalidEnvironmentVariableName(String),
    /// The volume value is not valid.
    #[error(
        "`{0}` is not a valid volume value. Use `NAME:/path` as the value. Start the path with `/`."
    )]
    InvalidVolumeSpec(String),
    /// The data directory value is not valid.
    #[error("`{0}` is not a valid data directory value. Use `HOSTDIR:/path` as the value.")]
    InvalidDataDirSpec(String),
    /// The snapshot directory does not exist.
    #[error(
        "the snapshot directory `{0}` does not exist. Create the directory or correct the `dir` value."
    )]
    SnapshotDirNotFound(std::path::PathBuf),
    /// The snapshot path is not a directory.
    #[error("the snapshot path `{0}` is not a directory. Set `dir` to a directory.")]
    SnapshotDirNotDirectory(std::path::PathBuf),
    /// The snapshot directory is not readable.
    #[error("the snapshot directory `{0}` is not readable. Check the directory permissions.")]
    SnapshotDirUnreadable(std::path::PathBuf),
    /// A snapshot spool file write failed.
    #[error("cakwe could not write the snapshot spool file `{path}`: {source}")]
    SnapshotSpoolWrite {
        /// The spool file path.
        path: std::path::PathBuf,
        /// The io error.
        #[source]
        source: std::io::Error,
    },
    /// The mount path is not valid.
    #[error(
        "`{0}` is not a valid mount path. Use an absolute path of letters, digits, `/`, `.`, `-`, `_`, or `:`."
    )]
    InvalidMountPath(String),
    /// One job has a duplicate mount path.
    #[error("`{0}` is a duplicate mount path. Give each mount a different path.")]
    DuplicateMountPath(String),
    /// The job stream holds data for an unknown snapshot id.
    #[error(
        "the job stream holds data for the unknown snapshot id `{0}`. Send data only for snapshot ids in the job."
    )]
    UnknownSnapshotId(String),
    /// The job stream has no data for one snapshot id.
    #[error(
        "the job stream has no data for the snapshot id `{0}`. Send the snapshot data for each snapshot in the job."
    )]
    MissingSnapshotId(String),
    /// The working directory path is not valid.
    #[error("`{0}` is not a valid working directory. Use an absolute path.")]
    InvalidWorkingDirectory(String),
    /// The size is not a multiple of 128 MiB.
    #[error("`{0}` is not a multiple of 128 MiB. Set `--size` to a multiple of 128 MiB.")]
    SizeNotMultiple(String),
    /// The client cannot connect to the server.
    #[error("`{endpoint}` is not a reachable server. Start the server or check the address.")]
    RemoteUnavailable {
        /// The endpoint text. A connect failure carries the endpoint
        /// and the transport error text together.
        endpoint: String,
        /// The transport failure, when the connect attempt made one.
        #[source]
        source: Option<tonic::transport::Error>,
    },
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
    #[error("the server transport stopped with an error: {message}")]
    Transport {
        /// The transport or protocol message.
        message: String,
        /// The transport failure, when a transport call made one.
        #[source]
        source: Option<tonic::transport::Error>,
    },
    /// The job task panicked on the server.
    #[error(
        "the job task panicked. The server stopped the job. Check the server log for the job image name."
    )]
    JobTaskPanicked,
    /// The serve command conflicts with the client `--server` option.
    #[error(
        "the serve command conflicts with the `--server` option. Remove `--server` to start a server."
    )]
    ConflictingServeOptions,
    /// The server token is set in two places with two different values.
    #[error(
        "the server token is set in two places with different values. Use `--token` in one place. Remove the other token."
    )]
    ConflictingTokens,
    /// The stats command has no server.
    #[error("stats needs a server. Start a server and pass `--server`, or set `CAKWE_ADDR`.")]
    StatsNeedsServer,
    /// A remote listen address has no token.
    #[error(
        "the listen address `{0}` is not a loopback address. Set `--token` for a remote address."
    )]
    InsecureServerBind(String),
    /// The `config fmt` command mixes `-` with file paths.
    #[error(
        "`-` is mixed with file paths. Use `-` as the only operand. Or remove the other operands."
    )]
    ConflictingConfigFiles,
    /// No bundled or external guest agent payload is available.
    #[error(
        "the `cakwe-agent` payload is missing. Set `CAKWE_AGENT_BIN`, place `cakwe-agent` next to the executable, or build cakwe with the `bundle-agent` feature."
    )]
    MissingAgentPayload,
    /// The configured guest agent payload path is not a non-empty file.
    #[error(
        "`{0}` is not a non-empty agent file. Set `CAKWE_AGENT_BIN` to a non-empty file, place `cakwe-agent` next to the executable, or build with the `bundle-agent` feature."
    )]
    InvalidAgentPayload(std::path::PathBuf),
    /// The configured libkrunfw payload path is not a non-empty file.
    #[error(
        "`{0}` is not a non-empty libkrunfw file. Set `CAKWE_LIBKRUNFW_BIN` to a non-empty shared library or build with the `bundle-libkrunfw` feature."
    )]
    InvalidLibkrunfwPayload(std::path::PathBuf),
}

impl Error {
    /// Return a stable code for this error.
    ///
    /// A remote error returns the code from the server.
    #[must_use]
    pub(crate) fn code(&self) -> String {
        match self {
            Self::Io(_) => "cli.io",
            Self::Config(error) => error.code(),
            Self::Format(error) => error.code(),
            Self::Disk(error) => error.code(),
            Self::Export(error) => error.code(),
            Self::Snapshot(error) => error.code(),
            Self::Core(error) => error.code(),
            Self::Payload(error) => error.code(),
            Self::MissingImage => "cli.missing_image",
            Self::MissingRunCommand => "cli.missing_run_command",
            Self::ConflictingRunMode => "cli.conflicting_run_mode",
            Self::UnsupportedConfigVersion => "cli.unsupported_config_version",
            Self::Platform(error) => error.code(),
            Self::InvalidResource { .. } => "cli.invalid_resource",
            Self::ZeroVcpusNoBudget => "cli.zero_vcpus_no_budget",
            Self::InvalidEnvironmentAssignment(_) => "cli.invalid_environment_assignment",
            Self::InvalidEnvironmentLine { .. } => "cli.invalid_environment_line",
            Self::InvalidEnvironmentVariableName(_) => "cli.invalid_environment_variable_name",
            Self::InvalidVolumeSpec(_) => "cli.invalid_volume_spec",
            Self::InvalidDataDirSpec(_) => "cli.invalid_data_dir_spec",
            Self::SnapshotDirNotFound(_) => "cli.snapshot_dir_not_found",
            Self::SnapshotDirNotDirectory(_) => "cli.snapshot_dir_not_directory",
            Self::SnapshotDirUnreadable(_) => "cli.snapshot_dir_unreadable",
            Self::SnapshotSpoolWrite { .. } => "cli.snapshot_spool_write",
            Self::InvalidMountPath(_) => "cli.invalid_mount_path",
            Self::DuplicateMountPath(_) => "cli.duplicate_mount_path",
            Self::UnknownSnapshotId(_) => "cli.unknown_snapshot_id",
            Self::MissingSnapshotId(_) => "cli.missing_snapshot_id",
            Self::InvalidWorkingDirectory(_) => "cli.invalid_working_directory",
            Self::SizeNotMultiple(_) => "cli.size_not_multiple",
            Self::RemoteUnavailable { .. } => "cli.remote_unavailable",
            Self::Remote { code, .. } => code.as_str(),
            Self::Transport { .. } => "cli.transport",
            Self::JobTaskPanicked => "cli.job_task_panicked",
            Self::ConflictingServeOptions => "cli.conflicting_serve_options",
            Self::ConflictingTokens => "cli.conflicting_tokens",
            Self::InsecureServerBind(_) => "cli.insecure_server_bind",
            Self::StatsNeedsServer => "cli.stats_needs_server",
            Self::ConflictingConfigFiles => "cli.conflicting_config_files",
            Self::MissingAgentPayload => "cli.missing_agent_payload",
            Self::InvalidAgentPayload(_) => "cli.invalid_agent_payload",
            Self::InvalidLibkrunfwPayload(_) => "cli.invalid_libkrunfw_payload",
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
            Error::Config(crate::config::ConfigError::InvalidSize("large".to_owned()).into()),
            Error::Disk(cakwe_core::DiskError::Io(std::io::Error::other(
                "test failure",
            ))),
            Error::Format(crate::config::FormatError::InvalidPrintWidth(0)),
            Error::Core(cakwe_core::Error::Cancelled),
            Error::Payload(crate::payload::Error::HashMismatch {
                cache: "cakwe-test",
                expected: "0".repeat(64),
                actual: "1".repeat(64),
            }),
            Error::Snapshot(cakwe_core::SnapshotError::InvalidSnapshotDir(
                std::path::PathBuf::from("missing"),
            )),
            Error::Export(cakwe_core::ExportError::InvalidExportEntry(
                "../evil".to_owned(),
            )),
            Error::MissingImage,
            Error::MissingRunCommand,
            Error::ConflictingRunMode,
            Error::UnsupportedConfigVersion,
            cakwe_core::WorkloadError::InvalidPlatform {
                text: "linux".to_owned(),
                reason: cakwe_platform::PlatformError::PartCount { parts: 1 },
            }
            .into(),
            cakwe_core::WorkloadError::UnsupportedPlatform {
                text: "windows/amd64".to_owned(),
            }
            .into(),
            Error::InvalidResource {
                field: "vcpus",
                value: 256,
                max: 255,
            },
            Error::ZeroVcpusNoBudget,
            Error::InvalidEnvironmentAssignment("FOO".to_owned()),
            Error::InvalidEnvironmentLine {
                file: "test.env".to_owned(),
                line: 1,
                text: "FOO".to_owned(),
            },
            Error::InvalidEnvironmentVariableName("1FOO".to_owned()),
            Error::InvalidVolumeSpec("cache".to_owned()),
            Error::InvalidDataDirSpec("data".to_owned()),
            Error::SnapshotDirNotFound(std::path::PathBuf::from("missing")),
            Error::SnapshotDirNotDirectory(std::path::PathBuf::from("file")),
            Error::SnapshotDirUnreadable(std::path::PathBuf::from("locked")),
            Error::SnapshotSpoolWrite {
                path: std::path::PathBuf::from("/cache/snapshot-0.tar"),
                source: std::io::Error::other("test failure"),
            },
            Error::InvalidMountPath("relative".to_owned()),
            Error::DuplicateMountPath("/data".to_owned()),
            Error::UnknownSnapshotId("snapshot-9".to_owned()),
            Error::MissingSnapshotId("snapshot-0".to_owned()),
            Error::InvalidWorkingDirectory("relative".to_owned()),
            Error::SizeNotMultiple("1KiB".to_owned()),
            Error::RemoteUnavailable {
                endpoint: "http://127.0.0.1:50051".to_owned(),
                source: None,
            },
            Error::Remote {
                code: "core.missing_image".to_owned(),
                message: "the job image reference is empty".to_owned(),
            },
            Error::Transport {
                message: "transport closed".to_owned(),
                source: None,
            },
            Error::JobTaskPanicked,
            Error::ConflictingServeOptions,
            Error::ConflictingTokens,
            Error::InsecureServerBind("0.0.0.0:50051".to_owned()),
            Error::StatsNeedsServer,
            Error::ConflictingConfigFiles,
            Error::MissingAgentPayload,
            Error::InvalidAgentPayload(std::path::PathBuf::from("/missing/cakwe-agent")),
            Error::InvalidLibkrunfwPayload(std::path::PathBuf::from("/missing/libkrunfw.so.6")),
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
        // 42 enum variants. `Platform` is sampled twice, once for each
        // platform error shape. The wrap variants carry one sample each.
        assert_eq!(errors.len(), 43);
        let codes: BTreeSet<_> = errors.iter().map(Error::code).collect();
        assert_eq!(codes.len(), errors.len());
    }

    /// Build one transport error from a bad endpoint.
    fn transport_error() -> std::result::Result<tonic::transport::Error, Box<dyn std::error::Error>>
    {
        tonic::transport::Endpoint::from_shared("http://exa mple.invalid")
            .err()
            .ok_or_else(|| "the bad endpoint must fail".into())
    }

    #[test]
    fn remote_unavailable_keeps_the_transport_source()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let source = transport_error()?;
        let error = Error::RemoteUnavailable {
            endpoint: format!("http://127.0.0.1:50051: {source}"),
            source: Some(source),
        };
        assert_eq!(error.code(), "cli.remote_unavailable");
        assert!(
            std::error::Error::source(&error).is_some(),
            "the transport error must stay the source"
        );
        Ok(())
    }

    #[test]
    fn transport_keeps_the_transport_source() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let source = transport_error()?;
        let error = Error::Transport {
            message: "transport closed".to_owned(),
            source: Some(source),
        };
        assert_eq!(error.code(), "cli.transport");
        assert_eq!(
            error.to_string(),
            "the server transport stopped with an error: transport closed"
        );
        assert!(
            std::error::Error::source(&error).is_some(),
            "the transport error must stay the source"
        );
        Ok(())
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
            "the run command has no image. Add an image name after `run`."
        );
        assert_eq!(
            Error::InvalidEnvironmentVariableName("1FOO".to_owned()).to_string(),
            "`1FOO` is not a valid environment variable name. \
             Use ASCII letters, digits, or `_`, and start the name with a letter or `_`."
        );
        assert_eq!(
            Error::InvalidResource {
                field: "vcpus",
                value: 256,
                max: 255,
            }
            .to_string(),
            "the resource `vcpus` has the value 256. Use a value from 1 to 255."
        );
        assert_eq!(
            Error::ZeroVcpusNoBudget.to_string(),
            "the `vcpus` value is zero and this host has no vCPU budget. \
             Set `vcpus` to an explicit value."
        );
        assert_eq!(Error::MissingRunCommand.code(), "cli.missing_run_command");
        assert_eq!(
            Error::MissingAgentPayload.to_string(),
            "the `cakwe-agent` payload is missing. \
             Set `CAKWE_AGENT_BIN`, place `cakwe-agent` next to the executable, \
             or build cakwe with the `bundle-agent` feature."
        );
        assert_eq!(
            Error::InvalidAgentPayload(std::path::PathBuf::from("/missing/cakwe-agent"))
                .to_string(),
            "`/missing/cakwe-agent` is not a non-empty agent file. \
             Set `CAKWE_AGENT_BIN` to a non-empty file, place `cakwe-agent` next to the executable, \
             or build with the `bundle-agent` feature."
        );
        assert_eq!(
            Error::InvalidLibkrunfwPayload(std::path::PathBuf::from("/missing/libkrunfw.so.6"))
                .to_string(),
            "`/missing/libkrunfw.so.6` is not a non-empty libkrunfw file. \
             Set `CAKWE_LIBKRUNFW_BIN` to a non-empty shared library \
             or build with the `bundle-libkrunfw` feature."
        );
        assert_eq!(
            Error::MissingAgentPayload.code(),
            "cli.missing_agent_payload"
        );
        assert_eq!(
            Error::SnapshotSpoolWrite {
                path: std::path::PathBuf::from("/cache/snapshot-0.tar"),
                source: std::io::Error::other("no space left on device"),
            }
            .to_string(),
            "cakwe could not write the snapshot spool file \
             `/cache/snapshot-0.tar`: no space left on device"
        );
        let remote = Error::Remote {
            code: "core.missing_image".to_owned(),
            message: "the job image reference is empty".to_owned(),
        };
        assert_eq!(remote.code(), "core.missing_image");
        assert_eq!(remote.to_string(), "the job image reference is empty");
    }

    #[test]
    fn shared_validation_messages_match_the_other_layers() {
        // The CLI, config, and core layers keep separate error types.
        // The shared texts stay identical. The core crate pins the same
        // literals in the `messages_state_the_fix` test in its error module.
        assert_eq!(
            Error::InvalidEnvironmentVariableName("1FOO".to_owned()).to_string(),
            crate::config::ConfigError::InvalidEnvironmentVariableName("1FOO".to_owned())
                .to_string()
        );
        assert_eq!(
            Error::InvalidMountPath("relative".to_owned()).to_string(),
            crate::config::ConfigError::InvalidMountPath("relative".to_owned()).to_string()
        );
        assert_eq!(
            Error::DuplicateMountPath("/data".to_owned()).to_string(),
            crate::config::ConfigError::DuplicateMountPath("/data".to_owned()).to_string()
        );
        assert_eq!(
            Error::UnknownSnapshotId("snapshot-9".to_owned()).to_string(),
            "the job stream holds data for the unknown snapshot id `snapshot-9`. \
             Send data only for snapshot ids in the job."
        );
        assert_eq!(
            Error::MissingSnapshotId("snapshot-0".to_owned()).to_string(),
            "the job stream has no data for the snapshot id `snapshot-0`. \
             Send the snapshot data for each snapshot in the job."
        );
        assert_eq!(
            Error::InvalidEnvironmentLine {
                file: "test.env".to_owned(),
                line: 1,
                text: "FOO".to_owned(),
            }
            .code(),
            "cli.invalid_environment_line"
        );
    }
}
