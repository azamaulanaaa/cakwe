use std::collections::BTreeSet;
use std::time::Duration;

use serde::de::value::MapDeserializer;
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::error::{Error, Result};

/// The default number of vCPUs.
///
/// The value matches the `cakwe-vm` default. A caller that does not set
/// `resources.vcpus` receives the same limit that `cakwe-vm` uses today.
const DEFAULT_VCPUS: u8 = 2;

/// The default memory limit, in MiB.
///
/// The value matches the `cakwe-vm` default. A caller that does not set
/// `resources.memory_mib` receives the same limit that `cakwe-vm` uses today.
const DEFAULT_MEMORY_MIB: u32 = 2048;

/// The maximum length of a volume name, in bytes.
///
/// The limit matches the name rules in `cakwe-core`. Change the limit in
/// both crates at the same time, or core rejects a name that config accepts.
const MAX_NAME_LEN: usize = 180;

/// The maximum length of a mount path, in bytes.
///
/// The limit matches the mount path rules in `cakwe-core`. Change the limit
/// in both crates at the same time, or core rejects a path that config accepts.
const MAX_MOUNT_PATH_LEN: usize = 512;

/// The alignment of a volume size, in bytes.
///
/// The value matches the `GROUP_ALIGN` value in `cakwe-core`. Change the
/// value in both crates at the same time.
const VOLUME_ALIGN: u64 = 128 * 1024 * 1024;

/// The cakwe configuration.
///
/// The `version` field selects the configuration variant.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    image: String,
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
    resources: Resources,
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

impl<'de> Deserialize<'de> for CakweConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ConfigVisitor;

        impl<'de> Visitor<'de> for ConfigVisitor {
            type Value = CakweConfig;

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

                Ok(CakweConfig::V1 {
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
                })
            }
        }

        deserializer.deserialize_map(ConfigVisitor)
    }
}

impl CakweConfig {
    /// Parse a cakwe configuration from YAML text.
    ///
    /// Parse the text first. Then check the values. Return the first
    /// problem that the check finds.
    /// # Errors
    ///
    /// Returns [`Error::Yaml`] when the YAML text is not valid.
    /// Returns another [`Error`] variant when a value in the configuration
    /// is not valid.
    pub fn from_yaml(text: &str) -> Result<Self> {
        let config: Self = serde_norway::from_str(text)?;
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
            return Err(Error::MissingImage);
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
            return Err(Error::ZeroTimeout {
                context: "every step".to_owned(),
            });
        }
        if resources.vcpus == 0 {
            return Err(Error::ZeroVcpus);
        }
        if resources.memory_mib == 0 {
            return Err(Error::ZeroMemoryMib);
        }
        validate_data(data)?;
        validate_volumes(volumes)?;
        validate_steps(steps)
    }
}

/// The VM resource limits for a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct Resources {
    /// The number of virtual CPUs.
    pub vcpus: u8,
    /// The guest memory size, in MiB.
    pub memory_mib: u32,
    /// Set to `true` to enable guest network access.
    ///
    /// The default is `true`. A caller transfers this value to the job
    /// network setting in `cakwe-core`. A VM gets network access only if
    /// the job setting and the manager setting are both `true`.
    pub network: bool,
    /// The minimum upper disk size, in MiB.
    ///
    /// The upper disk is the writable root disk of the job. Zero uses
    /// the rootfs base size (image payload plus slack). A nonzero value
    /// rounds up to a whole 128 MiB group. The larger of the base size
    /// and this minimum wins. The value never changes the cached
    /// rootfs disk.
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
    /// The value must be a multiple of 128 MiB. A missing value keeps the
    /// size of an existing volume. A missing value uses the default size
    /// for a new volume.
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size: Option<u64>,
}

/// One step in the cakwe configuration.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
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
    /// The value overrides the job network state for this step. The
    /// next step receives the job value again. A missing value keeps
    /// the job value for this step.
    #[serde(default)]
    pub network: Option<bool>,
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
    text.map(|value| parse_timeout(&value).map_err(serde::de::Error::custom))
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
            .map_err(serde::de::Error::custom),
        Some(serde_norway::Value::Number(number)) => number.as_u64().map(Some).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "`{number}` is not a valid volume size. Use a whole number of bytes."
            ))
        }),
        Some(_) => Err(serde::de::Error::custom(
            "the volume size is not valid. Use a size such as `1GiB`.",
        )),
    }
}

/// Read a size text as a number of bytes.
///
/// The text is a plain number for bytes, or a number with a `KiB`, `MiB`,
/// or `GiB` suffix. The suffix match ignores case.
///
/// # Errors
///
/// Returns a message when the text is not a size, or when the size is zero.
pub fn parse_size(text: &str) -> std::result::Result<u64, String> {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let (digits, multiplier) = if let Some(digits) = lower.strip_suffix("kib") {
        (digits, 1024)
    } else if let Some(digits) = lower.strip_suffix("mib") {
        (digits, 1024 * 1024)
    } else if let Some(digits) = lower.strip_suffix("gib") {
        (digits, 1024 * 1024 * 1024)
    } else {
        (lower.as_str(), 1)
    };

    let message = format!(
        "`{text}` is not a valid size. Use a number with `KiB`, `MiB`, or `GiB`, or a plain byte count."
    );
    let amount: u64 = digits.parse().map_err(|_| message.clone())?;
    if amount == 0 {
        return Err(message);
    }
    amount.checked_mul(multiplier).ok_or(message)
}

/// Read a timeout text such as `300s`, `5m`, or `1h` as a duration.
///
/// The text must contain one number and one suffix. The suffix `s` means
/// seconds. The suffix `m` means minutes. The suffix `h` means hours.
pub fn parse_timeout(text: &str) -> std::result::Result<Duration, String> {
    let trimmed = text.trim();
    let message =
        format!("`{text}` is not a valid timeout. Use a value such as `300s`, `5m`, or `1h`.");
    let (digits, multiplier) = if let Some(digits) = trimmed.strip_suffix('h') {
        (digits, 60 * 60)
    } else if let Some(digits) = trimmed.strip_suffix('m') {
        (digits, 60)
    } else if let Some(digits) = trimmed.strip_suffix('s') {
        (digits, 1)
    } else {
        return Err(message);
    };
    let amount: u64 = digits.parse().map_err(|_| message.clone())?;
    amount
        .checked_mul(multiplier)
        .map(Duration::from_secs)
        .ok_or(message)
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
            return Err(Error::InvalidEnvironmentVariableValue { name: name.clone() });
        }
        if !names.insert(name.clone()) {
            return Err(Error::DuplicateEnvironmentVariable(name.clone()));
        }
    }

    let mut removed = BTreeSet::new();
    for name in env_unset {
        validate_env_name(name)?;
        if !removed.insert(name.clone()) {
            return Err(Error::DuplicateEnvironmentVariable(name.clone()));
        }
        if names.contains(name) {
            return Err(Error::ConflictingEnvironmentVariable(name.clone()));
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
        Err(Error::InvalidEnvironmentVariableName(name.to_owned()))
    }
}

/// Check a working directory path.
pub fn validate_cwd(cwd: &str) -> Result<()> {
    if cwd.starts_with('/') && !cwd.contains('\0') {
        Ok(())
    } else {
        Err(Error::InvalidWorkingDirectory(cwd.to_owned()))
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
            return Err(Error::InvalidSnapshotDir(disk.dir.clone()));
        }
        validate_mount_path(&disk.path)?;
        if !paths.insert(disk.path.clone()) {
            return Err(Error::DuplicateMountPath(disk.path.clone()));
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
            return Err(Error::DuplicateStepName(step.name.clone()));
        }
    }
    Ok(())
}

/// Check one step. The `position` in the message is the 1-based step
/// position in the list.
fn validate_step(position: usize, step: &CakweConfigStep) -> Result<()> {
    if step.name.trim().is_empty() {
        return Err(Error::MissingStepName { step: position });
    }
    validate_step_command(step)?;
    validate_env(&step.env, &step.env_unset)?;
    if let Some(cwd) = &step.cwd {
        validate_cwd(cwd)?;
    }
    if let Some(timeout) = step.timeout
        && timeout.is_zero()
    {
        return Err(Error::ZeroTimeout {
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
            return Err(Error::InvalidVolumeName(volume.name.clone()));
        }
        validate_mount_path(&volume.path)?;
        if !paths.insert(volume.path.clone()) {
            return Err(Error::DuplicateMountPath(volume.path.clone()));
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
        return Err(Error::InvalidVolumeSize(size.to_string()));
    }
    Ok(())
}

/// Check the command fields of one step.
///
/// Set `cmd` or `run`. Do not set both fields. Do not set no fields.
fn validate_step_command(step: &CakweConfigStep) -> Result<()> {
    match (&step.cmd, &step.run) {
        (Some(_), Some(_)) => Err(Error::ConflictingStepCommand {
            step: step.name.clone(),
        }),
        (None, None) => Err(Error::MissingStepCommand {
            step: step.name.clone(),
        }),
        (Some(cmd), None) => {
            let program_is_missing = cmd.first().is_none_or(|program| program.trim().is_empty());
            if program_is_missing {
                Err(Error::EmptyStepCmd {
                    step: step.name.clone(),
                })
            } else {
                Ok(())
            }
        }
        (None, Some(run)) => {
            if run.trim().is_empty() {
                Err(Error::EmptyStepRun {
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
///
/// The CLI reuses the function. The CLI maps the error to the CLI error type.
/// The message text stays in lockstep through the pin test in the CLI crate.
pub fn validate_mount_path(path: &str) -> Result<()> {
    let valid = path.starts_with('/')
        && path.len() <= MAX_MOUNT_PATH_LEN
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_' | b':')
        });
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidMountPath(path.to_owned()))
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
