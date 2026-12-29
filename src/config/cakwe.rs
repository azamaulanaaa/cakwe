use std::collections::BTreeSet;
use std::time::Duration;

use serde::de::value::MapDeserializer;
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use super::error::Result as ComposedResult;

/// A result with [`ConfigError`] as the error type.
pub(crate) type Result<T> = std::result::Result<T, ConfigError>;

/// An error from configuration validation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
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
    #[error("step `{step}` has both `cmd` and `run`. Keep one of `cmd` and `run`.")]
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
        "`{0}` is not a valid environment variable name. Use ASCII letters, digits, or `_`, and start the name with a letter or `_`."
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
        "the environment variable `{0}` is in `env` and in `env_unset`. Keep the name in one list."
    )]
    ConflictingEnvironmentVariable(String),
    /// The working directory path is not valid.
    #[error("`{0}` is not a valid working directory. Use an absolute path.")]
    InvalidWorkingDirectory(String),
    /// The volume name is not valid.
    #[error(
        "`{0}` is not a valid volume name. Use 1 to 180 letters, digits, `-`, `_`, `.`, or `:`."
    )]
    InvalidVolumeName(String),
    /// The snapshot directory text is not valid.
    #[error(
        "`{0}` is not a valid snapshot directory. Set `dir` to a non-empty directory path with no NUL byte."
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
    /// The `memory` value is zero.
    #[error("the `memory` value is zero. Set `memory` to a value greater than zero.")]
    ZeroMemoryMib,
    /// The `memory` value is not a valid size.
    #[error(
        "`{0}` is not a valid memory size. Use a positive byte count in whole MiB such as `4294967296` or a size string such as `4GiB`."
    )]
    InvalidMemorySize(String),
    /// The `disk` value is not a valid size.
    #[error(
        "`{0}` is not a valid disk size. Use a byte count in whole MiB such as `8589934592` or a size string such as `8GiB`."
    )]
    InvalidDiskSize(String),
    /// The size text is not a valid size or is zero.
    #[error(
        "`{0}` is not a valid size. Use a number with `Ki`, `KiB`, `Mi`, `MiB`, `Gi`, `GiB`, `Ti`, or `TiB`, or a plain byte count."
    )]
    InvalidSize(String),
    /// The timeout text is not a valid timeout.
    #[error("`{0}` is not a valid timeout. Use a value such as `300s`, `5m`, or `1h`.")]
    InvalidTimeout(String),
}

/// The default number of vCPUs.
///
/// The value matches the `cakwe-vm` default. A caller that does not set
/// `resources.vcpus` receives the same limit that `cakwe-vm` uses today.
const DEFAULT_VCPUS: u8 = 2;

/// The default memory limit, in MiB.
///
/// The value matches the `cakwe-vm` default. A caller that does not set
/// `resources.memory` receives the same limit that `cakwe-vm` uses today.
const DEFAULT_MEMORY_MIB: u32 = 2048;

/// The number of bytes in one kibibyte.
const KIB: u64 = 1024;

/// The number of bytes in one mebibyte.
const MIB: u64 = 1024 * KIB;

/// The number of bytes in one gibibyte.
const GIB: u64 = 1024 * MIB;

/// The number of bytes in one tebibyte.
const TIB: u64 = 1024 * GIB;

/// The maximum length of a volume name, in bytes.
///
/// The limit matches the name rules in `cakwe-core`. Change the limit in
/// the config module and `cakwe-core` at the same time, or core rejects a
/// name that config accepts.
const MAX_NAME_LEN: usize = 180;

/// The maximum length of a mount path, in bytes.
///
/// The limit matches the mount path rules in `cakwe-core`. Change the limit
/// in the config module and `cakwe-core` at the same time, or core rejects a
/// path that config accepts.
const MAX_MOUNT_PATH_LEN: usize = 512;

/// The alignment of a volume size, in bytes.
///
/// The value matches the `GROUP_ALIGN` value in `cakwe-core`. Change the
/// value in the config module and `cakwe-core` at the same time.
const VOLUME_ALIGN: u64 = 128 * 1024 * 1024;

/// The cakwe configuration.
///
/// The `version` field selects the configuration variant.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CakweConfig {
    /// Configuration for version 1.
    V1 {
        /// The OCI (Open Container Initiative) image reference.
        image: String,
        /// The workload platform for image resolution, for example
        /// `linux/arm64` on an x86_64 host.
        ///
        /// The value is `None` for the guest platform, which is
        /// `linux/<host architecture>`. A different platform needs a static
        /// qemu-user binary on the host.
        platform: Option<String>,
        /// The environment variables for every step, in document order.
        ///
        /// This list is the job layer. The OCI image variables sit below
        /// this layer. The step variables sit above this layer. A step
        /// variable with the same name replaces the value from this list
        /// for that step only.
        env: Vec<(String, String)>,
        /// The environment variable names to remove from every step.
        ///
        /// Each name removes the image value and the job value for every
        /// step. A step can set the name again in its own `env` list. For
        /// `PATH`, the name also removes the default `PATH`.
        env_unset: Vec<String>,
        /// The default working directory inside the guest.
        ///
        /// A step uses this directory when the step does not set `cwd`.
        cwd: Option<String>,
        /// The default time limit for a step.
        ///
        /// A step uses this limit when the step does not set `timeout`.
        timeout: Option<Duration>,
        /// The VM resource limits.
        ///
        /// The vCPU count and the memory apply to the job VM. The network
        /// setting combines with the manager setting.
        resources: Resources,
        /// The directory snapshots to mount for the whole job.
        data: Vec<SnapshotMount>,
        /// The volumes to mount for the whole job.
        ///
        /// The manager mounts each volume once before the first step and
        /// unmounts it after the last step. A step can also mount a volume
        /// for its own duration.
        volumes: Vec<VolumeMount>,
        /// The steps to run, in order.
        steps: Vec<CakweConfigStep>,
    },
}

/// The field names of version 1, apart from `version`.
impl std::fmt::Debug for CakweConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V1 {
                image,
                platform,
                env,
                env_unset,
                cwd,
                timeout,
                resources,
                data,
                volumes,
                steps,
            } => formatter
                .debug_struct("CakweConfig::V1")
                .field("image", image)
                .field("platform", platform)
                .field(
                    "env_keys",
                    &env.iter().map(|(name, _value)| name).collect::<Vec<_>>(),
                )
                .field("env_unset", env_unset)
                .field("cwd", cwd)
                .field("timeout", timeout)
                .field("resources", resources)
                .field("data", data)
                .field("volumes", volumes)
                .field("steps", steps)
                .finish(),
        }
    }
}

const V1_FIELD_NAMES: &[&str] = &[
    "image",
    "platform",
    "env",
    "env_unset",
    "cwd",
    "timeout",
    "resources",
    "data",
    "volumes",
    "steps",
];

/// The version 1 fields as a plain struct.
///
/// Serde does not support `deny_unknown_fields` on an internally tagged
/// enum. The manual `Deserialize` impl for [`CakweConfig`] collects the
/// fields first. The impl then reads the fields through this struct. The
/// struct rejects a field that the manual impl does not reject first.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V1Fields {
    /// The OCI (Open Container Initiative) image reference.
    ///
    /// A missing field stays `None` here. Validation reports the
    /// missing field as [`ConfigError::MissingImage`].
    #[serde(default)]
    image: Option<String>,
    /// The workload platform for image resolution.
    #[serde(default)]
    platform: Option<String>,
    /// The environment variables for every step, in document order.
    #[serde(default, deserialize_with = "deserialize_env")]
    env: Vec<(String, String)>,
    /// The environment variable names to remove from every step.
    #[serde(default)]
    env_unset: Vec<String>,
    /// The default working directory inside the guest.
    #[serde(default)]
    cwd: Option<String>,
    /// The default time limit for a step.
    #[serde(default, deserialize_with = "deserialize_timeout")]
    timeout: Option<Duration>,
    /// The VM resource limits.
    #[serde(default)]
    resources: RawResources,
    /// The directory snapshots to mount for the whole job.
    #[serde(default)]
    data: Vec<SnapshotMount>,
    /// The volumes to mount for the whole job.
    #[serde(default)]
    volumes: Vec<VolumeMount>,
    /// The steps to run, in order.
    #[serde(default)]
    steps: Vec<CakweConfigStep>,
}

/// A parsed configuration with a typed resource size error kept separate.
///
/// `from_yaml` uses this wrapper to return [`ConfigError`] for an invalid
/// resource size, while the public [`Deserialize`] impl maps it to the
/// serde error type.
struct ParsedConfig(std::result::Result<CakweConfig, ConfigError>);

impl<'de> Deserialize<'de> for ParsedConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ConfigVisitor;

        impl<'de> Visitor<'de> for ConfigVisitor {
            type Value = std::result::Result<CakweConfig, ConfigError>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a cakwe configuration with a `version` field")
            }

            fn visit_map<A>(self, mut access: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut version: Option<serde_norway::Value> = None;
                let mut entries: Vec<(String, serde_norway::Value)> = Vec::new();
                let mut seen = BTreeSet::new();
                while let Some((key, value)) = access.next_entry::<String, serde_norway::Value>()? {
                    if key == "version" {
                        if version.replace(value).is_some() {
                            return Err(A::Error::custom(
                                "`version` is a duplicate field. List the field once.",
                            ));
                        }
                        continue;
                    }
                    if !V1_FIELD_NAMES.contains(&key.as_str()) {
                        return Err(A::Error::custom(format!(
                            "`{key}` is not a known field. Remove the field from the configuration."
                        )));
                    }
                    if !seen.insert(key.clone()) {
                        return Err(A::Error::custom(format!(
                            "`{key}` is a duplicate field. List the field once."
                        )));
                    }
                    entries.push((key, value));
                }

                let version = version.ok_or_else(|| A::Error::missing_field("version"))?;
                let version_text = match &version {
                    serde_norway::Value::String(text) => text.clone(),
                    serde_norway::Value::Number(number) => number.to_string(),
                    _ => {
                        return Err(A::Error::custom(
                            "`version` is not a valid version. Set `version` to `1`.",
                        ));
                    }
                };
                if version_text != "1" {
                    return Err(A::Error::unknown_variant(&version_text, &["1"]));
                }

                let fields = V1Fields::deserialize(MapDeserializer::new(entries.into_iter()))
                    .map_err(|error| A::Error::custom(error.to_string()))?;
                let V1Fields {
                    image,
                    platform,
                    env,
                    env_unset,
                    cwd,
                    timeout,
                    resources,
                    data,
                    volumes,
                    steps,
                } = fields;
                let resources = match resources.into_resources() {
                    Ok(resources) => resources,
                    Err(error) => return Ok(Err(error)),
                };

                Ok(Ok(CakweConfig::V1 {
                    image: image.unwrap_or_default(),
                    platform,
                    env,
                    env_unset,
                    cwd,
                    timeout,
                    resources,
                    data,
                    volumes,
                    steps,
                }))
            }
        }

        deserializer
            .deserialize_map(ConfigVisitor)
            .map(ParsedConfig)
    }
}

impl<'de> Deserialize<'de> for CakweConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let ParsedConfig(result) = ParsedConfig::deserialize(deserializer)?;
        result.map_err(D::Error::custom)
    }
}

impl CakweConfig {
    /// Parse a cakwe configuration from YAML text.
    ///
    /// Parse the text first. Then check the values. Return the first
    /// problem that the check finds.
    /// # Errors
    ///
    /// Returns [`crate::config::FormatError::Yaml`] when the YAML text is not valid.
    /// Returns another [`crate::config::Error`] variant when a value in the
    /// configuration is not valid.
    pub fn from_yaml(text: &str) -> ComposedResult<Self> {
        let ParsedConfig(result) =
            serde_norway::from_str(text).map_err(super::format::FormatError::from)?;
        let config = result?;
        config.validate()?;
        Ok(config)
    }

    /// Check the values in the configuration.
    fn validate(&self) -> Result<()> {
        let Self::V1 {
            image,
            platform,
            env,
            env_unset,
            cwd,
            timeout,
            resources,
            data,
            volumes,
            steps,
        } = self;

        if image.trim().is_empty() {
            return Err(ConfigError::MissingImage);
        }
        if let Some(platform) = platform {
            validate_platform(platform)?;
        }
        validate_env(env, env_unset)?;
        if let Some(cwd) = cwd {
            validate_cwd(cwd)?;
        }
        if let Some(timeout) = timeout
            && timeout.is_zero()
        {
            return Err(ConfigError::ZeroTimeout {
                context: "every step".to_owned(),
            });
        }
        if resources.memory_mib == 0 {
            return Err(ConfigError::ZeroMemoryMib);
        }
        validate_data(data)?;
        validate_volumes(volumes)?;
        validate_steps(steps)
    }
}

/// The VM resource limits for a job.
///
/// The YAML fields `memory` and `disk` accept a byte size string in the
/// [`parse_size`] syntax or a YAML integer byte count. The byte count must
/// be an exact multiple of 1 MiB and fit in `u32` MiB. A string must be
/// greater than zero. Use the integer `0` for an unset disk. The Rust
/// fields [`Resources::memory_mib`] and [`Resources::disk_mib`] store whole
/// MiB. A string without a suffix is a byte count, not MiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Resources {
    /// The number of virtual CPUs.
    ///
    /// Zero means the executing host vCPU budget. The binary resolves
    /// zero at run time. An omitted value defaults to 2.
    pub vcpus: u8,
    /// The guest memory size, in MiB.
    ///
    /// The YAML field `memory` sets this value. The default is 2048 MiB.
    /// A zero value fails validation.
    pub memory_mib: u32,
    /// Set to `true` to enable guest network access.
    ///
    /// Set to `false` to disable guest network access.
    /// The default is `true`.
    /// A caller transfers this value to the job
    /// network setting in `cakwe-core`. A VM gets network access only if
    /// the job setting and the manager setting are both `true`.
    pub network: bool,
    /// The minimum upper disk size, in MiB.
    ///
    /// The YAML field `disk` sets this value. The upper disk is the
    /// writable root disk of the job. The default is 0. Zero uses the
    /// rootfs base size (image payload plus slack). A nonzero value rounds
    /// up to a whole 128 MiB group. The larger of the base size and this
    /// minimum wins. The value never changes the cached rootfs disk.
    pub disk_mib: u32,
}

impl Default for Resources {
    fn default() -> Self {
        Self {
            vcpus: DEFAULT_VCPUS,
            memory_mib: DEFAULT_MEMORY_MIB,
            network: true,
            disk_mib: 0,
        }
    }
}

/// One parsed size field before the final MiB conversion.
enum ParsedMib {
    /// The value converted to whole MiB.
    Mib(u32),
    /// The original value text that did not convert to whole MiB.
    Invalid(String),
}

/// The deserialized form of [`Resources`]. The YAML field names differ
/// from the Rust field names.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawResources {
    /// The number of virtual CPUs.
    vcpus: u8,
    /// The guest memory size as a byte size string or byte count.
    #[serde(deserialize_with = "deserialize_resource_mib")]
    memory: ParsedMib,
    /// Enable guest network access.
    network: bool,
    /// The minimum upper disk size as a byte size string or byte count.
    #[serde(deserialize_with = "deserialize_resource_mib")]
    disk: ParsedMib,
}

impl Default for RawResources {
    fn default() -> Self {
        let defaults = Resources::default();
        Self {
            vcpus: defaults.vcpus,
            memory: ParsedMib::Mib(defaults.memory_mib),
            network: defaults.network,
            disk: ParsedMib::Mib(defaults.disk_mib),
        }
    }
}

impl RawResources {
    /// Convert the parsed YAML fields to [`Resources`].
    fn into_resources(self) -> std::result::Result<Resources, ConfigError> {
        let memory_mib = match self.memory {
            ParsedMib::Mib(memory_mib) => memory_mib,
            ParsedMib::Invalid(value) => return Err(ConfigError::InvalidMemorySize(value)),
        };
        let disk_mib = match self.disk {
            ParsedMib::Mib(disk_mib) => disk_mib,
            ParsedMib::Invalid(value) => return Err(ConfigError::InvalidDiskSize(value)),
        };
        Ok(Resources {
            vcpus: self.vcpus,
            memory_mib,
            network: self.network,
            disk_mib,
        })
    }
}

impl<'de> Deserialize<'de> for Resources {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawResources::deserialize(deserializer)?;
        raw.into_resources().map_err(D::Error::custom)
    }
}

/// Read one resource size as a YAML byte count or byte size string.
fn deserialize_resource_mib<'de, D>(deserializer: D) -> std::result::Result<ParsedMib, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_norway::Value::deserialize(deserializer)?;
    Ok(parse_resource_mib(&value))
}

/// Parse one resource value into whole MiB or keep its invalid text.
fn parse_resource_mib(value: &serde_norway::Value) -> ParsedMib {
    match value {
        serde_norway::Value::Number(number) => match number.as_u64().and_then(bytes_to_mib) {
            Some(mib) => ParsedMib::Mib(mib),
            None => ParsedMib::Invalid(number.to_string()),
        },
        serde_norway::Value::String(text) => match parse_size(text).ok().and_then(bytes_to_mib) {
            Some(mib) => ParsedMib::Mib(mib),
            None => ParsedMib::Invalid(text.clone()),
        },
        other => ParsedMib::Invalid(resource_value_text(other)),
    }
}

/// Convert a byte count to whole MiB when the count is exact and fits `u32`.
fn bytes_to_mib(bytes: u64) -> Option<u32> {
    if bytes.is_multiple_of(MIB) {
        u32::try_from(bytes / MIB).ok()
    } else {
        None
    }
}

/// Return a short text for a YAML value that is not a size scalar.
fn resource_value_text(value: &serde_norway::Value) -> String {
    match value {
        serde_norway::Value::String(text) => text.clone(),
        serde_norway::Value::Number(number) => number.to_string(),
        serde_norway::Value::Bool(flag) => flag.to_string(),
        serde_norway::Value::Null => "null".to_owned(),
        other => serde_norway::to_string(other)
            .unwrap_or_else(|_| "value".to_owned())
            .trim()
            .to_owned(),
    }
}

/// One directory snapshot that the job mounts for the whole session.
///
/// The snapshot holds the content of the host directory `dir` at the time
/// that the caller spools the directory. The guest sees the snapshot at
/// `path`. Host changes after the spool step are not visible in the guest.
/// Guest writes to the snapshot are discarded. The snapshot never writes
/// to the host directory.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SnapshotMount {
    /// The host directory to snapshot.
    ///
    /// A relative value resolves against the directory that contains the
    /// configuration file. For standard input, a relative value resolves
    /// against the current directory. An absolute value is valid.
    pub dir: String,
    /// The absolute path inside the guest.
    ///
    /// The snapshot mount is always writable in the guest. The guest
    /// writes to a private per-job copy. The manager discards the copy
    /// at the end of the job. The host directory never changes.
    pub path: String,
}

/// One volume that a job or a step mounts.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct VolumeMount {
    /// The volume name.
    pub name: String,
    /// The absolute path inside the guest.
    pub path: String,
    /// The virtual disk size in bytes.
    ///
    /// A string uses the [`parse_size`] syntax. A YAML integer is a byte
    /// count. The value must be a multiple of 128 MiB. A missing value
    /// keeps the size of an existing volume. A missing value uses the
    /// default size for a new volume.
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size: Option<u64>,
    /// Wipe the volume contents at mount time.
    ///
    /// Set to `true` to wipe the volume contents at mount time.
    /// Set to `false` to keep the volume contents.
    /// The default is `false`.
    #[serde(default)]
    pub fresh: bool,
    /// Mount the volume as an overlay instead of a plain directory.
    ///
    /// Set to `true` to mount the volume as an overlay.
    /// Set to `false` to mount the volume as a plain directory.
    /// The default is `false`.
    /// Guest writes persist in the volume.
    /// A fresh overlay mount wipes the volume before the overlay mount.
    #[serde(default)]
    pub overlay: bool,
}

/// One step in the cakwe configuration.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CakweConfigStep {
    /// The step name.
    ///
    /// The name is only for messages. The cakwe does not pass the name to
    /// the guest.
    pub name: String,
    /// The command to run in the step, as an argument list.
    ///
    /// The first value is the program. Set `cmd` or `run`. Do not set
    /// both fields.
    #[serde(default)]
    pub cmd: Option<Vec<String>>,
    /// The shell script to run in the step.
    ///
    /// The cakwe runs the script with `/bin/sh -c`. The image must
    /// contain `/bin/sh`. Set `cmd` or `run`. Do not set both fields.
    #[serde(default)]
    pub run: Option<String>,
    /// The environment variables for this step, in document order.
    ///
    /// This list is the step layer. A value in this list replaces the
    /// image value and the job value for this step only. The next step
    /// receives the image value and the job value again.
    #[serde(default, deserialize_with = "deserialize_env")]
    pub env: Vec<(String, String)>,
    /// The environment variable names to remove from this step.
    ///
    /// Each name removes the image value and the job value for this step
    /// only. For `PATH`, the name also removes the default `PATH`.
    #[serde(default)]
    pub env_unset: Vec<String>,
    /// The working directory inside the guest.
    ///
    /// The guest init working directory, usually `/`, is used when the
    /// step and the configuration set no directory.
    #[serde(default)]
    pub cwd: Option<String>,
    /// How long the step may run before the cakwe kills the step.
    ///
    /// The step receives `SIGKILL` when the deadline expires. `None`
    /// waits without a deadline, unless the configuration sets a default
    /// timeout.
    #[serde(default, deserialize_with = "deserialize_timeout")]
    pub timeout: Option<Duration>,
    /// The volumes to mount for this step.
    #[serde(default)]
    pub volumes: Vec<VolumeMount>,
    /// The guest network state for this step only.
    ///
    /// Set to `true` to enable guest network access for this step.
    /// Set to `false` to disable guest network access for this step.
    /// The value overrides the job network state for this step. The
    /// next step receives the job value again. A missing value keeps
    /// the job value for this step.
    #[serde(default)]
    pub network: Option<bool>,
}

impl std::fmt::Debug for CakweConfigStep {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CakweConfigStep")
            .field("name", &self.name)
            .field("cmd", &self.cmd)
            .field("run", &self.run)
            .field(
                "env_keys",
                &self
                    .env
                    .iter()
                    .map(|(name, _value)| name)
                    .collect::<Vec<_>>(),
            )
            .field("env_unset", &self.env_unset)
            .field("cwd", &self.cwd)
            .field("timeout", &self.timeout)
            .field("volumes", &self.volumes)
            .field("network", &self.network)
            .finish()
    }
}

/// Read an environment mapping as name and value pairs.
///
/// The function keeps the document order. The function also keeps a
/// repeated name in the list. The check in [`validate_env`] reports the
/// repeated name with a typed error.
fn deserialize_env<'de, D>(deserializer: D) -> std::result::Result<Vec<(String, String)>, D::Error>
where
    D: Deserializer<'de>,
{
    struct EnvVisitor;

    impl<'de> Visitor<'de> for EnvVisitor {
        type Value = Vec<(String, String)>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a mapping of environment variable names to values")
        }

        fn visit_map<A>(self, mut access: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut entries = Vec::new();
            while let Some((name, value)) = access.next_entry::<String, String>()? {
                entries.push((name, value));
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(EnvVisitor)
}

/// Read an optional timeout text as a duration.
fn deserialize_timeout<'de, D>(deserializer: D) -> std::result::Result<Option<Duration>, D::Error>
where
    D: Deserializer<'de>,
{
    let text = Option::<String>::deserialize(deserializer)?;
    text.map(|value| {
        parse_timeout(&value).map_err(|error| serde::de::Error::custom(error.to_string()))
    })
    .transpose()
}

/// Read an optional size value as a number of bytes.
///
/// A string uses the [`parse_size`] syntax. A YAML integer is a byte count.
fn deserialize_size<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<serde_norway::Value>::deserialize(deserializer)?;
    match value {
        None => Ok(None),
        Some(serde_norway::Value::String(text)) => parse_size(&text)
            .map(Some)
            .map_err(|error| serde::de::Error::custom(error.to_string())),
        Some(value) => parse_volume_size_value(value)
            .map(Some)
            .map_err(|error| serde::de::Error::custom(error.to_string())),
    }
}

/// Read one non-string volume size value as a number of bytes.
fn parse_volume_size_value(value: serde_norway::Value) -> Result<u64> {
    match value {
        serde_norway::Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| ConfigError::InvalidVolumeSize(number.to_string())),
        other => Err(ConfigError::InvalidVolumeSize(resource_value_text(&other))),
    }
}

/// Read a size text as a number of bytes.
///
/// The text is a plain byte count or a number with a size suffix. The
/// suffixes are `Ki`, `KiB`, `Mi`, `MiB`, `Gi`, `GiB`, `Ti`, and `TiB`.
/// Suffix matching ignores case. The value must be greater than zero.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidSize`] when the text is not a size,
/// when the value is zero, or when the value overflows `u64`.
pub fn parse_size(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let (digits, multiplier) = if let Some(digits) = lower.strip_suffix("kib") {
        (digits, KIB)
    } else if let Some(digits) = lower.strip_suffix("ki") {
        (digits, KIB)
    } else if let Some(digits) = lower.strip_suffix("mib") {
        (digits, MIB)
    } else if let Some(digits) = lower.strip_suffix("mi") {
        (digits, MIB)
    } else if let Some(digits) = lower.strip_suffix("gib") {
        (digits, GIB)
    } else if let Some(digits) = lower.strip_suffix("gi") {
        (digits, GIB)
    } else if let Some(digits) = lower.strip_suffix("tib") {
        (digits, TIB)
    } else if let Some(digits) = lower.strip_suffix("ti") {
        (digits, TIB)
    } else {
        (lower.as_str(), 1)
    };

    let invalid = || ConfigError::InvalidSize(text.to_owned());
    let amount: u64 = digits.parse().map_err(|_| invalid())?;
    if amount == 0 {
        return Err(invalid());
    }
    amount.checked_mul(multiplier).ok_or_else(invalid)
}

/// Read a timeout text such as `300s`, `5m`, or `1h` as a duration.
///
/// The text must contain one number and one suffix. The suffix `s` means
/// seconds. The suffix `m` means minutes. The suffix `h` means hours.
/// The suffixes match lowercase only. The size parser ignores case.
/// The timeout parser does not.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidTimeout`] when the text is not a
/// timeout.
pub fn parse_timeout(text: &str) -> Result<Duration> {
    let trimmed = text.trim();
    let invalid = || ConfigError::InvalidTimeout(text.to_owned());
    let (digits, multiplier) = if let Some(digits) = trimmed.strip_suffix('h') {
        (digits, 60 * 60)
    } else if let Some(digits) = trimmed.strip_suffix('m') {
        (digits, 60)
    } else if let Some(digits) = trimmed.strip_suffix('s') {
        (digits, 1)
    } else {
        return Err(invalid());
    };
    let amount: u64 = digits.parse().map_err(|_| invalid())?;
    amount
        .checked_mul(multiplier)
        .map(Duration::from_secs)
        .ok_or_else(invalid)
}

/// Check that the platform is a supported workload.
///
/// The parser and the architecture table live in [`cakwe_platform`], so the
/// configuration, CLI, and core layers accept exactly the same values.
fn validate_platform(text: &str) -> Result<()> {
    cakwe_platform::Platform::parse_workload(text)?;
    Ok(())
}

/// Check one environment layer.
///
/// The layer contains the `env` list and the `env_unset` list from one
/// level. A name must not be in both lists. A name must not repeat in one
/// list.
fn validate_env(env: &[(String, String)], env_unset: &[String]) -> Result<()> {
    let mut names = BTreeSet::new();
    for (name, value) in env {
        validate_env_name(name)?;
        if value.contains('\0') {
            return Err(ConfigError::InvalidEnvironmentVariableValue { name: name.clone() });
        }
        if !names.insert(name.clone()) {
            return Err(ConfigError::DuplicateEnvironmentVariable(name.clone()));
        }
    }

    let mut removed = BTreeSet::new();
    for name in env_unset {
        validate_env_name(name)?;
        if !removed.insert(name.clone()) {
            return Err(ConfigError::DuplicateEnvironmentVariable(name.clone()));
        }
        if names.contains(name) {
            return Err(ConfigError::ConflictingEnvironmentVariable(name.clone()));
        }
    }

    Ok(())
}

/// Check one environment variable name.
///
/// The check follows the name rules in `cakwe-core`. The name must start
/// with an ASCII letter or `_`. The rest of the name must contain ASCII
/// letters, digits, or `_`.
pub fn validate_env_name(name: &str) -> Result<()> {
    let mut characters = name.chars();
    let first_is_valid = matches!(
        characters.next(),
        Some(character) if character.is_ascii_alphabetic() || character == '_'
    );
    let rest_is_valid =
        characters.all(|character| character.is_ascii_alphanumeric() || character == '_');

    if first_is_valid && rest_is_valid {
        Ok(())
    } else {
        Err(ConfigError::InvalidEnvironmentVariableName(name.to_owned()))
    }
}

/// Check a working directory path.
pub fn validate_cwd(cwd: &str) -> Result<()> {
    if cwd.starts_with('/') && !cwd.contains('\0') {
        Ok(())
    } else {
        Err(ConfigError::InvalidWorkingDirectory(cwd.to_owned()))
    }
}

/// Check each snapshot mount in the list.
///
/// A guest path must not repeat in the list. The check does not compare a
/// snapshot path with a step volume path. A step can mount a volume over a
/// snapshot path for that step. The check validates the `dir` text only.
/// The check does not access the filesystem. The caller resolves the
/// directory and checks that the directory exists.
fn validate_data(data: &[SnapshotMount]) -> Result<()> {
    let mut paths = BTreeSet::new();
    for disk in data {
        if disk.dir.trim().is_empty() || disk.dir.contains('\0') {
            return Err(ConfigError::InvalidSnapshotDir(disk.dir.clone()));
        }
        validate_mount_path(&disk.path)?;
        if !paths.insert(disk.path.clone()) {
            return Err(ConfigError::DuplicateMountPath(disk.path.clone()));
        }
    }
    Ok(())
}

/// Check each step in the list. Return the first problem that the check
/// finds.
fn validate_steps(steps: &[CakweConfigStep]) -> Result<()> {
    let mut names = BTreeSet::new();
    for (index, step) in steps.iter().enumerate() {
        validate_step(index + 1, step)?;
        if !names.insert(step.name.clone()) {
            return Err(ConfigError::DuplicateStepName(step.name.clone()));
        }
    }
    Ok(())
}

/// Check one step. The `position` in the message is the 1-based step
/// position in the list.
fn validate_step(position: usize, step: &CakweConfigStep) -> Result<()> {
    if step.name.trim().is_empty() {
        return Err(ConfigError::MissingStepName { step: position });
    }
    validate_step_command(step)?;
    validate_env(&step.env, &step.env_unset)?;
    if let Some(cwd) = &step.cwd {
        validate_cwd(cwd)?;
    }
    if let Some(timeout) = step.timeout
        && timeout.is_zero()
    {
        return Err(ConfigError::ZeroTimeout {
            context: format!("step `{}`", step.name),
        });
    }
    validate_volumes(&step.volumes)
}

/// Check each volume mount in one list.
///
/// A path must not repeat in the list. The check does not compare a
/// volume path with a path from a different layer. The size, when set,
/// must be a multiple of 128 MiB.
fn validate_volumes(volumes: &[VolumeMount]) -> Result<()> {
    let mut paths = BTreeSet::new();
    for volume in volumes {
        if !valid_name(&volume.name) {
            return Err(ConfigError::InvalidVolumeName(volume.name.clone()));
        }
        validate_mount_path(&volume.path)?;
        if !paths.insert(volume.path.clone()) {
            return Err(ConfigError::DuplicateMountPath(volume.path.clone()));
        }
        if let Some(size) = volume.size {
            validate_volume_size(size)?;
        }
    }
    Ok(())
}

/// Check one volume size.
///
/// The size must be greater than zero and a multiple of 128 MiB.
fn validate_volume_size(size: u64) -> Result<()> {
    if size == 0 || !size.is_multiple_of(VOLUME_ALIGN) {
        return Err(ConfigError::InvalidVolumeSize(size.to_string()));
    }
    Ok(())
}

/// Check the command fields of one step.
///
/// Set `cmd` or `run`. Do not set both fields. Do not set no fields.
fn validate_step_command(step: &CakweConfigStep) -> Result<()> {
    match (&step.cmd, &step.run) {
        (Some(_), Some(_)) => Err(ConfigError::ConflictingStepCommand {
            step: step.name.clone(),
        }),
        (None, None) => Err(ConfigError::MissingStepCommand {
            step: step.name.clone(),
        }),
        (Some(cmd), None) => {
            let program_is_missing = cmd.first().is_none_or(|program| program.trim().is_empty());
            if program_is_missing {
                Err(ConfigError::EmptyStepCmd {
                    step: step.name.clone(),
                })
            } else {
                Ok(())
            }
        }
        (None, Some(run)) => {
            if run.trim().is_empty() {
                Err(ConfigError::EmptyStepRun {
                    step: step.name.clone(),
                })
            } else {
                Ok(())
            }
        }
    }
}

/// Check a mount path.
///
/// The check follows the mount path rules in `cakwe-core`. The path must
/// start with `/`. The path must contain no more than 512 bytes. Each byte
/// must be an ASCII letter, an ASCII digit, `/`, `.`, `-`, `_`, or `:`.
/// The check reserves the `.cakwe-lower` and `.cakwe-upper` suffixes.
///
/// The CLI module reuses the function. The CLI module maps the error to the
/// CLI error type. The message text stays in lockstep through the pin test in
/// the CLI error module.
pub fn validate_mount_path(path: &str) -> Result<()> {
    let trimmed = path.trim_end_matches('/');
    let valid = path.starts_with('/')
        && !trimmed.ends_with(".cakwe-lower")
        && !trimmed.ends_with(".cakwe-upper")
        && path.len() <= MAX_MOUNT_PATH_LEN
        && path
            .split('/')
            .all(|segment| segment != "." && segment != "..")
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_' | b':')
        });
    if valid {
        Ok(())
    } else {
        Err(ConfigError::InvalidMountPath(path.to_owned()))
    }
}

/// Return `true` when the text is a valid volume name.
///
/// The check follows the name rules in `cakwe-core`. The text must
/// contain 1 to 180 bytes. Each byte must be an ASCII letter, an ASCII
/// digit, `-`, `_`, `.`, or `:`.
fn valid_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_NAME_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<CakweConfig>();
    assert_send_sync::<CakweConfigStep>();
    assert_send_sync::<Resources>();
    assert_send_sync::<SnapshotMount>();
    assert_send_sync::<VolumeMount>();
};

#[cfg(test)]
mod tests {
    use super::{
        CakweConfig, CakweConfigStep, ConfigError, GIB, KIB, MIB, TIB, parse_size, parse_timeout,
        parse_volume_size_value, validate_mount_path,
    };

    fn all_config_errors() -> Vec<ConfigError> {
        vec![
            ConfigError::MissingImage,
            ConfigError::Platform(cakwe_platform::Error::InvalidPlatform {
                text: "linux".to_owned(),
                reason: cakwe_platform::PlatformError::PartCount { parts: 1 },
            }),
            ConfigError::MissingStepName { step: 1 },
            ConfigError::DuplicateStepName("test".to_owned()),
            ConfigError::MissingStepCommand {
                step: "test".to_owned(),
            },
            ConfigError::ConflictingStepCommand {
                step: "test".to_owned(),
            },
            ConfigError::EmptyStepCmd {
                step: "test".to_owned(),
            },
            ConfigError::EmptyStepRun {
                step: "test".to_owned(),
            },
            ConfigError::ZeroTimeout {
                context: "every step".to_owned(),
            },
            ConfigError::InvalidEnvironmentVariableName("1FOO".to_owned()),
            ConfigError::InvalidEnvironmentVariableValue {
                name: "FOO".to_owned(),
            },
            ConfigError::DuplicateEnvironmentVariable("FOO".to_owned()),
            ConfigError::ConflictingEnvironmentVariable("FOO".to_owned()),
            ConfigError::InvalidWorkingDirectory("relative".to_owned()),
            ConfigError::InvalidVolumeName("bad/name".to_owned()),
            ConfigError::InvalidVolumeSize("3MiB".to_owned()),
            ConfigError::InvalidSnapshotDir(String::new()),
            ConfigError::InvalidMountPath("relative".to_owned()),
            ConfigError::DuplicateMountPath("/data".to_owned()),
            ConfigError::ZeroMemoryMib,
            ConfigError::InvalidMemorySize("512KiB".to_owned()),
            ConfigError::InvalidDiskSize("512KiB".to_owned()),
            ConfigError::InvalidSize("nope".to_owned()),
            ConfigError::InvalidTimeout("nope".to_owned()),
        ]
    }

    #[test]
    fn config_error_is_send_and_sync() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<ConfigError>();
    }

    #[test]
    fn all_config_errors_covers_each_variant() {
        assert_eq!(all_config_errors().len(), 24);
    }

    #[test]
    fn config_messages_have_no_semicolon() {
        for error in all_config_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message must contain no semicolon: {message}"
            );
        }
    }

    #[test]
    fn config_domain_messages_end_with_a_period() {
        // The config domain messages end with the fix sentence. The
        // documented two-sentence exception in error.rs keeps that
        // form. The platform wrapper delegates to platform messages.
        // Those messages keep the platform form.
        for error in all_config_errors() {
            if matches!(error, ConfigError::Platform(_)) {
                continue;
            }
            let message = error.to_string();
            assert!(
                message.ends_with('.'),
                "the domain message must end with a period: {message}"
            );
        }
    }

    #[test]
    fn messages_state_the_fix() {
        assert_eq!(
            ConfigError::MissingImage.to_string(),
            "the configuration has no image. Set `image` to an image reference."
        );
        assert_eq!(
            ConfigError::ConflictingStepCommand {
                step: "test".to_owned(),
            }
            .to_string(),
            "step `test` has both `cmd` and `run`. Keep one of `cmd` and `run`."
        );
        assert_eq!(
            ConfigError::InvalidEnvironmentVariableName("1FOO".to_owned()).to_string(),
            "`1FOO` is not a valid environment variable name. \
             Use ASCII letters, digits, or `_`, and start the name with a letter or `_`."
        );
        assert_eq!(
            ConfigError::InvalidEnvironmentVariableValue {
                name: "FOO".to_owned(),
            }
            .to_string(),
            "the environment variable `FOO` has a value with a NUL byte. \
             Remove the NUL byte from the value."
        );
        assert_eq!(
            ConfigError::ConflictingEnvironmentVariable("FOO".to_owned()).to_string(),
            "the environment variable `FOO` is in `env` and in `env_unset`. \
             Keep the name in one list."
        );
        assert_eq!(
            ConfigError::InvalidWorkingDirectory("relative".to_owned()).to_string(),
            "`relative` is not a valid working directory. Use an absolute path."
        );
        assert_eq!(
            ConfigError::InvalidVolumeName("bad/name".to_owned()).to_string(),
            "`bad/name` is not a valid volume name. \
             Use 1 to 180 letters, digits, `-`, `_`, `.`, or `:`."
        );
        assert_eq!(
            ConfigError::InvalidSnapshotDir(String::new()).to_string(),
            "`` is not a valid snapshot directory. Set `dir` to a non-empty directory path with no NUL byte."
        );
        assert_eq!(
            ConfigError::ZeroTimeout {
                context: "step `test`".to_owned(),
            }
            .to_string(),
            "the timeout for step `test` is zero. Set a timeout greater than zero."
        );
        assert_eq!(
            ConfigError::DuplicateMountPath("/data".to_owned()).to_string(),
            "`/data` is a duplicate mount path. Give each mount a different path."
        );
        assert_eq!(
            ConfigError::InvalidMountPath("relative".to_owned()).to_string(),
            "`relative` is not a valid mount path. \
             Use an absolute path of letters, digits, `/`, `.`, `-`, `_`, or `:`."
        );
        assert_eq!(
            ConfigError::DuplicateStepName("test".to_owned()).to_string(),
            "step name `test` is a duplicate. Give each step a different name."
        );
        assert_eq!(
            ConfigError::ZeroMemoryMib.to_string(),
            "the `memory` value is zero. Set `memory` to a value greater than zero."
        );
        assert_eq!(
            ConfigError::InvalidMemorySize("512KiB".to_owned()).to_string(),
            "`512KiB` is not a valid memory size. \
             Use a positive byte count in whole MiB such as `4294967296` or a size string such as `4GiB`."
        );
        assert_eq!(
            ConfigError::InvalidDiskSize("512KiB".to_owned()).to_string(),
            "`512KiB` is not a valid disk size. \
             Use a byte count in whole MiB such as `8589934592` or a size string such as `8GiB`."
        );
    }

    #[test]
    fn remaining_messages_state_the_fix() {
        let cases = [
            (
                ConfigError::MissingStepName { step: 1 },
                "step 1 has no name. Set `name` for step 1.",
            ),
            (
                ConfigError::MissingStepCommand {
                    step: "test".to_owned(),
                },
                "step `test` has no command. Set `cmd` or set `run`.",
            ),
            (
                ConfigError::EmptyStepCmd {
                    step: "test".to_owned(),
                },
                "step `test` has an empty `cmd` list. Set `cmd` to a list with a program as the first value.",
            ),
            (
                ConfigError::EmptyStepRun {
                    step: "test".to_owned(),
                },
                "step `test` has an empty `run` script. Set `run` to a script with at least one character.",
            ),
            (
                ConfigError::ZeroTimeout {
                    context: "every step".to_owned(),
                },
                "the timeout for every step is zero. Set a timeout greater than zero.",
            ),
            (
                ConfigError::ZeroTimeout {
                    context: "step `test`".to_owned(),
                },
                "the timeout for step `test` is zero. Set a timeout greater than zero.",
            ),
            (
                ConfigError::DuplicateEnvironmentVariable("FOO".to_owned()),
                "the environment variable `FOO` is a duplicate in one layer. List each name once.",
            ),
            (
                ConfigError::InvalidVolumeName("bad/name".to_owned()),
                "`bad/name` is not a valid volume name. Use 1 to 180 letters, digits, `-`, `_`, `.`, or `:`.",
            ),
            (
                ConfigError::InvalidVolumeSize("3MiB".to_owned()),
                "`3MiB` is not a valid volume size. Use a multiple of 128 MiB, such as `1GiB`.",
            ),
            (
                ConfigError::InvalidSize("nope".to_owned()),
                "`nope` is not a valid size. Use a number with `Ki`, `KiB`, `Mi`, `MiB`, `Gi`, `GiB`, `Ti`, or `TiB`, or a plain byte count.",
            ),
            (
                ConfigError::InvalidTimeout("nope".to_owned()),
                "`nope` is not a valid timeout. Use a value such as `300s`, `5m`, or `1h`.",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn parse_size_accepts_human_suffixes() -> Result<(), Box<dyn std::error::Error>> {
        for (text, bytes) in [
            ("1024", 1024),
            ("1Ki", KIB),
            ("1KiB", KIB),
            ("1ki", KIB),
            ("1kiB", KIB),
            ("512Mi", 512 * MIB),
            ("512MiB", 512 * MIB),
            ("4Gi", 4 * GIB),
            ("4gi", 4 * GIB),
            ("4gib", 4 * GIB),
            ("4GiB", 4 * GIB),
            ("1Ti", TIB),
            ("1tib", TIB),
            ("1TiB", TIB),
        ] {
            assert_eq!(parse_size(text)?, bytes, "the size must parse: {text}");
        }
        Ok(())
    }

    #[test]
    fn parse_size_rejects_malformed_text() -> Result<(), Box<dyn std::error::Error>> {
        for text in [
            "", "0", "-1", "1.5GiB", "large", "1KB", "1g", "1m", "1b", "1GiBB",
        ] {
            let error = parse_size(text).err().ok_or("the invalid size must fail")?;
            assert!(
                matches!(error, ConfigError::InvalidSize(value) if value == text),
                "the error keeps the input: {text}"
            );
        }
        Ok(())
    }

    #[test]
    fn parse_size_overflow_is_a_typed_error() -> Result<(), Box<dyn std::error::Error>> {
        let error = parse_size("18446744073709551615GiB")
            .err()
            .ok_or("the overflowing size must fail")?;
        assert!(matches!(&error, ConfigError::InvalidSize(_)));
        assert_eq!(
            error.to_string(),
            "`18446744073709551615GiB` is not a valid size. \
             Use a number with `Ki`, `KiB`, `Mi`, `MiB`, `Gi`, `GiB`, `Ti`, or `TiB`, or a plain byte count."
        );
        Ok(())
    }

    #[test]
    fn parse_timeout_uppercase_suffix_is_a_typed_error() -> Result<(), Box<dyn std::error::Error>> {
        let error = parse_timeout("5M")
            .err()
            .ok_or("the uppercase timeout must fail")?;
        assert!(matches!(error, ConfigError::InvalidTimeout(_)));
        Ok(())
    }

    #[test]
    fn volume_size_value_errors_match_the_exact_text() -> Result<(), Box<dyn std::error::Error>> {
        let negative = parse_volume_size_value(serde_norway::Value::Number((-1_i64).into()))
            .err()
            .ok_or("the negative volume size must fail")?;
        assert!(matches!(&negative, ConfigError::InvalidVolumeSize(value) if value == "-1"));
        assert_eq!(
            negative.to_string(),
            "`-1` is not a valid volume size. Use a multiple of 128 MiB, such as `1GiB`."
        );

        let boolean = parse_volume_size_value(serde_norway::Value::Bool(true))
            .err()
            .ok_or("the boolean volume size must fail")?;
        assert!(matches!(&boolean, ConfigError::InvalidVolumeSize(value) if value == "true"));
        assert_eq!(
            boolean.to_string(),
            "`true` is not a valid volume size. Use a multiple of 128 MiB, such as `1GiB`."
        );
        Ok(())
    }

    #[test]
    fn zero_vcpus_parses_and_omitted_vcpus_defaults_to_two()
    -> Result<(), Box<dyn std::error::Error>> {
        let zero = CakweConfig::from_yaml(
            "version: \"1\"\nimage: alpine\nresources:\n  vcpus: 0\nsteps:\n  - name: test\n    cmd: [\"true\"]\n",
        )?;
        let CakweConfig::V1 { resources, .. } = zero;
        assert_eq!(resources.vcpus, 0);

        let omitted = CakweConfig::from_yaml(
            "version: \"1\"\nimage: alpine\nsteps:\n  - name: test\n    cmd: [\"true\"]\n",
        )?;
        let CakweConfig::V1 { resources, .. } = omitted;
        assert_eq!(resources.vcpus, 2);
        Ok(())
    }

    #[test]
    fn a_missing_image_field_is_missing_image() -> Result<(), Box<dyn std::error::Error>> {
        let error = CakweConfig::from_yaml("version: 1\nsteps: []\n")
            .err()
            .ok_or("the missing image must fail")?;
        assert!(matches!(
            error,
            crate::config::Error::Config(ConfigError::MissingImage)
        ));
        Ok(())
    }

    #[test]
    fn a_duplicate_version_key_fails() -> Result<(), Box<dyn std::error::Error>> {
        let error = CakweConfig::from_yaml("version: 1\nversion: 1\nimage: alpine\n")
            .err()
            .ok_or("the duplicate version must fail")?;
        assert!(matches!(error, crate::config::Error::Format(_)));
        Ok(())
    }

    #[test]
    fn mount_paths_reject_dot_segments() {
        assert!(validate_mount_path("/a/../escape").is_err());
        assert!(validate_mount_path("/a/./b").is_err());
        assert!(validate_mount_path("/data.cakwe-lower").is_err());
        assert!(validate_mount_path("/data.cakwe-upper/").is_err());
        assert!(validate_mount_path("/").is_ok());
        assert!(validate_mount_path("/a/b").is_ok());
    }

    #[test]
    fn deeply_nested_yaml_fails_gracefully() -> Result<(), Box<dyn std::error::Error>> {
        let text = "[".repeat(10_000);
        let error = CakweConfig::from_yaml(&text)
            .err()
            .ok_or("the deeply nested text must fail")?;
        assert!(matches!(error, crate::config::Error::Format(_)));
        Ok(())
    }

    #[test]
    fn step_debug_output_redacts_environment_values() {
        let step = CakweConfigStep {
            name: "test".to_owned(),
            cmd: None,
            run: Some("cargo test".to_owned()),
            env: vec![("TOKEN".to_owned(), "super-secret-value".to_owned())],
            env_unset: Vec::new(),
            cwd: None,
            timeout: None,
            volumes: Vec::new(),
            network: None,
        };
        let text = format!("{step:?}");
        assert!(
            !text.contains("super-secret-value"),
            "the debug output must not contain the secret: {text}"
        );
        assert!(
            text.contains("TOKEN"),
            "the debug output keeps the key: {text}"
        );
    }

    #[test]
    fn config_debug_output_redacts_environment_values() {
        let config = CakweConfig::V1 {
            image: "alpine".to_owned(),
            platform: None,
            env: vec![("TOKEN".to_owned(), "super-secret-value".to_owned())],
            env_unset: Vec::new(),
            cwd: None,
            timeout: None,
            resources: super::Resources::default(),
            data: Vec::new(),
            volumes: Vec::new(),
            steps: Vec::new(),
        };
        let text = format!("{config:?}");
        assert!(
            !text.contains("super-secret-value"),
            "the debug output must not contain the secret: {text}"
        );
        assert!(
            text.contains("TOKEN"),
            "the debug output keeps the key: {text}"
        );
    }
}
