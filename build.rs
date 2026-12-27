//! Build the optional `cakwe` CLI payloads.
//!
//! A default build bundles no payloads. Each payload has its own additive
//! feature: `bundle-libkrunfw`, `bundle-qemu`, `bundle-gvproxy`,
//! `bundle-agent`, and `bundle-kernel`. The build skips every payload source
//! step for a disabled feature.
//!
//! `bundle-libkrunfw` bundles the libkrunfw shared library. The libkrunfw
//! source is selected in this order:
//!
//! 1. `CAKWE_LIBKRUNFW_BIN` names a libkrunfw shared library for the target.
//! 2. Otherwise the build calls the published Rust driver crate
//!    `cakwe-libkrunfw` for the target. The driver builds natively
//!    or cross-builds from a Linux host. A macOS target builds only
//!    natively on a macOS host.
//! 3. Docs.rs builds bundle nothing unless an explicit file is set.
//!
//! `bundle-qemu` bundles the static qemu-user binary for the opposite
//! architecture: an x86_64 build bundles `qemu-aarch64-static` and an aarch64
//! build bundles `qemu-x86_64-static`. The source is selected in this order:
//!
//! 1. `CAKWE_QEMU_<TARGET>_BIN`, for example `CAKWE_QEMU_AARCH64_BIN`.
//! 2. `qemu-<target>-static` in `CAKWE_QEMU_DIR`.
//! 3. A cached copy under `CAKWE_QEMU_CACHE_DIR`, else
//!    `target/qemu/<target>/release`.
//! 4. A verified download of the Debian `qemu-user-static` package.
//!
//! An x86_64 or aarch64 build fails when it cannot obtain qemu. Docs.rs
//! builds bundle none.
//!
//! `bundle-gvproxy` bundles the gvproxy network proxy for the build target.
//! The supervisor spawns it for each VM with guest network access. The
//! source is selected in this order:
//!
//! 1. `CAKWE_GVPROXY_BIN` names a gvproxy binary for the target.
//! 2. A cached copy under `CAKWE_GVPROXY_CACHE_DIR`, else
//!    `target/gvproxy/<target>/release`.
//! 3. A verified download of the pinned gvproxy release binary.
//!
//! A build for a mapped target fails when it cannot obtain gvproxy.
//! Docs.rs builds bundle none.
//!
//! `bundle-agent` bundles the static guest agent. The source is selected in
//! this order:
//!
//! 1. `CAKWE_AGENT_BIN` names a static guest agent binary.
//! 2. Otherwise, on a Linux host, the build compiles the static guest agent
//!    for the target architecture GNU triple from the `cakwe-agent` build
//!    dependency source. The accepted guest triples are
//!    `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`.
//!
//! A non-Linux build without `CAKWE_AGENT_BIN` fails.
//! Docs.rs builds bundle no agent payload.
//!
//! The pinned versions and the licenses live in `versions.toml` at
//! the workspace root. The build reads the pins only when a pinned payload
//! feature needs them: `bundle-libkrunfw` reads libkrunfw and kernel pins,
//! `bundle-qemu` reads qemu pins, and `bundle-gvproxy` reads gvproxy pins.
//! `bundle-agent` and `bundle-kernel` read no root pin file.
//!
//! Every bundled CLI payload uses the `cakwe-versions` bundled prebuild
//! container. The container pairs version, SHA-256, and license metadata
//! with zstd-compressed payload bytes. The build writes the payload list
//! into `payload_data.rs` and writes one payload binary per record. The
//! agent metadata comes from the `cakwe-agent` package version and license.
//!
//! The build sets `CAKWE_VERSION` for the binary crate.
//! A publish build checks the value `1` or `true` in `CAKWE_PUBLISH`.
//! A publish build holds the plain package version.
//! A clean git build adds `+git.<short commit>`.
//! A dirty git build adds `+git.<short commit>.dirty`.
//! A build with no git source adds `+nogit`.
//! The `-V` flag prints the plain package version always.
//! The `version` command and the server print `CAKWE_VERSION`.
//!
//! The optional `bundle-kernel` CLI feature enables the
//! `cakwe-libkrunfw/bundle-kernel` feature. The build then uses
//! `cakwe_libkrunfw::BundledKernel` to bundle the pinned guest kernel as the
//! `cakwe-kernel` payload with the file name `kernel-image`. The bundled
//! metadata gives the kernel version record. The build skips the bundled
//! kernel payload on a docs build. The feature is off by default.
//!
//! The driver crate is a build dependency. Use target-specific flags such as
//! `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` for cross builds. A global `RUSTFLAGS`
//! value also applies to this host build dependency.
//!
//! The build generates the gRPC types for `proto/cakwe.proto` with
//! `tonic-prost-build`. The build uses the vendored `protoc` binary unless
//! `PROTOC` names another compiler.
//!
//! The `BuildError` type is private to this build script.
//! The `main` function prints each error once and then exits.
//! No caller reads a stable error code from this type.
//! The hand-written `Display` impl gives each message one problem and one fix.
//! The Cargo-owned environment errors state the problem only.
//! The reader cannot set the Cargo-owned variables.

use std::env;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};
#[cfg(feature = "bundle-agent")]
use std::process::Command;

#[cfg(feature = "bundle-agent")]
#[path = "src/agent_build.rs"]
mod agent_build;
#[path = "src/payload.rs"]
mod payload;
#[path = "src/source_version.rs"]
mod source_version;

#[cfg(feature = "bundle-agent")]
use agent_build::{
    AgentArch, AgentSource, AgentSourceError, detach_workspace_manifest, select_agent_source,
};
// Cargo warns when a declared build dependency is unused under the default
// feature set. Keep both declared dependencies referenced so every feature
// combination builds without Cargo warnings.
use cakwe_agent as _;
use cakwe_libkrunfw as _;
use cakwe_versions::{LicenseError, Licenses};
#[cfg(any(
    feature = "bundle-libkrunfw",
    feature = "bundle-qemu",
    feature = "bundle-gvproxy"
))]
use cakwe_versions::{Versions, read_versions_file};

/// The URL prefix for the Debian qemu-user-static packages.
#[cfg(feature = "bundle-qemu")]
const QEMU_URL_PREFIX: &str = "https://deb.debian.org/debian/pool/main/q/qemu";
/// The URL prefix for the gvproxy release binaries.
#[cfg(feature = "bundle-gvproxy")]
const GVPROXY_URL_PREFIX: &str = "https://github.com/containers/gvisor-tap-vsock/releases/download";

/// The pinned payload values that this build script uses.
#[cfg(any(
    feature = "bundle-libkrunfw",
    feature = "bundle-qemu",
    feature = "bundle-gvproxy"
))]
struct Pins {
    /// The libkrunfw reference value.
    #[cfg(feature = "bundle-libkrunfw")]
    libkrunfw_ref: String,
    /// The libkrunfw commit value.
    #[cfg(feature = "bundle-libkrunfw")]
    libkrunfw_commit: String,
    /// The libkrunfw license value.
    #[cfg(feature = "bundle-libkrunfw")]
    libkrunfw_license: Licenses,
    /// The guest kernel archive SHA-256 value.
    #[cfg(feature = "bundle-libkrunfw")]
    kernel_sha256: String,
    /// The guest kernel license value.
    #[cfg(feature = "bundle-libkrunfw")]
    kernel_license: Licenses,
    /// The qemu-user version value.
    #[cfg(feature = "bundle-qemu")]
    qemu_version: String,
    /// The qemu-user amd64 package SHA-256 value.
    #[cfg(feature = "bundle-qemu")]
    qemu_amd64_sha256: String,
    /// The qemu-user arm64 package SHA-256 value.
    #[cfg(feature = "bundle-qemu")]
    qemu_arm64_sha256: String,
    /// The qemu-user license value.
    #[cfg(feature = "bundle-qemu")]
    qemu_license: Licenses,
    /// The gvproxy version value.
    #[cfg(feature = "bundle-gvproxy")]
    gvproxy_version: String,
    /// The gvproxy linux amd64 SHA-256 value.
    #[cfg(feature = "bundle-gvproxy")]
    gvproxy_linux_amd64_sha256: String,
    /// The gvproxy linux arm64 SHA-256 value.
    #[cfg(feature = "bundle-gvproxy")]
    gvproxy_linux_arm64_sha256: String,
    /// The gvproxy darwin SHA-256 value.
    #[cfg(feature = "bundle-gvproxy")]
    gvproxy_darwin_sha256: String,
    /// The gvproxy windows amd64 SHA-256 value.
    #[cfg(feature = "bundle-gvproxy")]
    gvproxy_windows_amd64_sha256: String,
    /// The gvproxy windows arm64 SHA-256 value.
    #[cfg(feature = "bundle-gvproxy")]
    gvproxy_windows_arm64_sha256: String,
    /// The gvproxy license value.
    #[cfg(feature = "bundle-gvproxy")]
    gvproxy_license: Licenses,
}

#[cfg(any(
    feature = "bundle-libkrunfw",
    feature = "bundle-qemu",
    feature = "bundle-gvproxy"
))]
impl Pins {
    /// Read the pin file and load the values that this build script uses.
    ///
    /// # Errors
    ///
    /// The function returns the pin parser error when a required value is
    /// absent or the file cannot be read.
    fn load(path: &Path) -> Result<Self, BuildError> {
        let versions = read_versions_file(path)?;
        Self::from_versions(&versions)
    }

    /// Build the typed pins from one parsed pin file.
    ///
    /// The function requires only the values for the enabled pinned features.
    ///
    /// # Errors
    ///
    /// The function returns `MissingVersionValue` when a required value is
    /// absent. The function returns `InvalidLicense` when a license pin is
    /// empty.
    fn from_versions(versions: &Versions) -> Result<Self, BuildError> {
        Ok(Self {
            #[cfg(feature = "bundle-libkrunfw")]
            libkrunfw_ref: versions.require("libkrunfw", "ref")?.to_owned(),
            #[cfg(feature = "bundle-libkrunfw")]
            libkrunfw_commit: versions.require("libkrunfw", "commit")?.to_owned(),
            #[cfg(feature = "bundle-libkrunfw")]
            libkrunfw_license: versions
                .require("libkrunfw", "license")?
                .parse::<Licenses>()?,
            #[cfg(feature = "bundle-libkrunfw")]
            kernel_sha256: versions.require("kernel", "sha256")?.to_owned(),
            #[cfg(feature = "bundle-libkrunfw")]
            kernel_license: versions.require("kernel", "license")?.parse::<Licenses>()?,
            #[cfg(feature = "bundle-qemu")]
            qemu_version: versions.require("qemu", "version")?.to_owned(),
            #[cfg(feature = "bundle-qemu")]
            qemu_amd64_sha256: versions.require("qemu", "amd64_sha256")?.to_owned(),
            #[cfg(feature = "bundle-qemu")]
            qemu_arm64_sha256: versions.require("qemu", "arm64_sha256")?.to_owned(),
            #[cfg(feature = "bundle-qemu")]
            qemu_license: versions.require("qemu", "license")?.parse::<Licenses>()?,
            #[cfg(feature = "bundle-gvproxy")]
            gvproxy_version: versions.require("gvproxy", "version")?.to_owned(),
            #[cfg(feature = "bundle-gvproxy")]
            gvproxy_linux_amd64_sha256: versions
                .require("gvproxy", "linux_amd64_sha256")?
                .to_owned(),
            #[cfg(feature = "bundle-gvproxy")]
            gvproxy_linux_arm64_sha256: versions
                .require("gvproxy", "linux_arm64_sha256")?
                .to_owned(),
            #[cfg(feature = "bundle-gvproxy")]
            gvproxy_darwin_sha256: versions.require("gvproxy", "darwin_sha256")?.to_owned(),
            #[cfg(feature = "bundle-gvproxy")]
            gvproxy_windows_amd64_sha256: versions
                .require("gvproxy", "windows_amd64_sha256")?
                .to_owned(),
            #[cfg(feature = "bundle-gvproxy")]
            gvproxy_windows_arm64_sha256: versions
                .require("gvproxy", "windows_arm64_sha256")?
                .to_owned(),
            #[cfg(feature = "bundle-gvproxy")]
            gvproxy_license: versions
                .require("gvproxy", "license")?
                .parse::<Licenses>()?,
        })
    }
}

/// Read the guest kernel version from the driver output file.
///
/// # Errors
///
/// The function returns `MissingKernelVersion` when the file is missing or empty.
#[cfg(feature = "bundle-libkrunfw")]
fn read_kernel_version(path: &Path) -> Result<String, BuildError> {
    let text =
        std::fs::read_to_string(path).map_err(|source| BuildError::MissingKernelVersion {
            path: path.to_path_buf(),
            source,
        })?;
    let version = text.trim().to_owned();
    if version.is_empty() {
        return Err(BuildError::MissingKernelVersion {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the kernel version file is empty",
            ),
        });
    }
    Ok(version)
}

fn main() {
    if let Err(error) = try_main() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

/// Run the build script.
///
/// # Errors
///
/// Each failure returns one `BuildError` variant.
/// Cargo prints the returned error text.
fn try_main() -> Result<(), BuildError> {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").ok_or(BuildError::MissingOutputDirectory)?);
    let manifest =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").ok_or(BuildError::MissingManifest)?);

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(cakwe_runtime)");
    println!("cargo:rustc-cfg=cakwe_runtime");
    println!("cargo:rerun-if-env-changed=CAKWE_LIBKRUNFW_BIN");
    println!("cargo:rerun-if-env-changed=CAKWE_QEMU_AARCH64_BIN");
    println!("cargo:rerun-if-env-changed=CAKWE_QEMU_X86_64_BIN");
    println!("cargo:rerun-if-env-changed=CAKWE_QEMU_DIR");
    println!("cargo:rerun-if-env-changed=CAKWE_QEMU_CACHE_DIR");
    println!("cargo:rerun-if-env-changed=CAKWE_GVPROXY_BIN");
    println!("cargo:rerun-if-env-changed=CAKWE_GVPROXY_CACHE_DIR");
    println!("cargo:rerun-if-env-changed=CAKWE_AGENT_BIN");
    println!("cargo:rerun-if-env-changed=DOCS_RS");
    #[cfg(any(
        feature = "bundle-libkrunfw",
        feature = "bundle-qemu",
        feature = "bundle-gvproxy"
    ))]
    println!("cargo:rerun-if-changed=versions.toml");

    emit_source_version(&manifest);
    generate_proto(&out_dir)?;

    let docs_build =
        env::var_os("DOCS_RS").is_some() && env::var_os("CAKWE_LIBKRUNFW_BIN").is_none();
    #[cfg_attr(
        not(any(
            feature = "bundle-libkrunfw",
            feature = "bundle-qemu",
            feature = "bundle-gvproxy",
            feature = "bundle-agent",
            feature = "bundle-kernel"
        )),
        allow(unused_mut)
    )]
    let mut payloads: Vec<BundledPayloadBuild> = Vec::new();
    #[cfg_attr(
        not(any(
            feature = "bundle-libkrunfw",
            feature = "bundle-qemu",
            feature = "bundle-gvproxy",
            feature = "bundle-kernel"
        )),
        allow(unused_mut)
    )]
    let mut version_infos: Vec<VersionInfo> = Vec::new();
    if !docs_build {
        #[cfg(any(
            feature = "bundle-libkrunfw",
            feature = "bundle-qemu",
            feature = "bundle-gvproxy",
            feature = "bundle-agent"
        ))]
        let target_text = env::var("TARGET").map_err(|_| BuildError::MissingTarget)?;
        #[cfg(any(
            feature = "bundle-libkrunfw",
            feature = "bundle-qemu",
            feature = "bundle-gvproxy",
            feature = "bundle-agent"
        ))]
        let target = BuildTarget::parse(&target_text);
        #[cfg(any(
            feature = "bundle-libkrunfw",
            feature = "bundle-qemu",
            feature = "bundle-gvproxy"
        ))]
        let pins = Pins::load(&manifest.join("versions.toml"))?;

        #[cfg(feature = "bundle-libkrunfw")]
        {
            let source = Source::from_env(&target, &manifest, &out_dir)?;
            let data = source.load(&target)?;
            if data.is_empty() {
                return Err(BuildError::EmptyArtifact(source.origin().to_owned()));
            }
            let version_info = match &source {
                Source::Explicit(_) => VersionInfo {
                    kind: BundledKind::Libkrunfw,
                    target: None,
                    provenance: Provenance::Explicit {
                        detail: format!("sha256 {}", short_sha256(&data)),
                    },
                    license: pins.libkrunfw_license.clone(),
                },
                Source::Build { .. } => {
                    let version = pins
                        .libkrunfw_ref
                        .strip_prefix('v')
                        .unwrap_or(&pins.libkrunfw_ref)
                        .to_owned();
                    VersionInfo {
                        kind: BundledKind::Libkrunfw,
                        target: None,
                        provenance: Provenance::Pinned {
                            detail: Some(format!(
                                "commit {}",
                                prefix_text(&pins.libkrunfw_commit, 7)
                            )),
                            version,
                        },
                        license: pins.libkrunfw_license.clone(),
                    }
                }
            };
            let payload = payload::build::BuildPayloadBuilder::new().build(
                "cakwe-libkrunfw",
                libkrunfw_file_name(&target),
                payload::build::Source::Bytes(data),
            )?;
            payloads.push(bundled_payload_build(payload, &version_info));
            version_infos.push(version_info);
            if let Source::Build { out, .. } = &source {
                let kernel_version = read_kernel_version(&out.join("kernel-version.txt"))?;
                version_infos.push(VersionInfo {
                    kind: BundledKind::Kernel,
                    target: None,
                    provenance: Provenance::Pinned {
                        detail: Some(format!(
                            "guest, sha256 {}",
                            prefix_text(&pins.kernel_sha256, 12)
                        )),
                        version: kernel_version,
                    },
                    license: pins.kernel_license.clone(),
                });
            }
        }
        #[cfg(feature = "bundle-qemu")]
        if let Some((payload, version_info)) = qemu_payload(&target, &manifest, &out_dir, &pins)? {
            payloads.push(bundled_payload_build(payload, &version_info));
            version_infos.push(version_info);
        }
        #[cfg(feature = "bundle-gvproxy")]
        if let Some((payload, version_info)) = gvproxy_payload(&target, &manifest, &out_dir, &pins)?
        {
            payloads.push(bundled_payload_build(payload, &version_info));
            version_infos.push(version_info);
        }
        #[cfg(feature = "bundle-agent")]
        payloads.push(agent_payload(&target, &out_dir)?);
        #[cfg(feature = "bundle-kernel")]
        {
            let (record, version_info) = bundled_kernel_payload()?;
            payloads.push(record);
            version_infos.push(version_info);
        }
    }

    write_payload_data(&out_dir, &payloads, &version_infos)
}

/// Generate the Rust gRPC types for `proto/cakwe.proto`.
///
/// # Errors
///
/// Returns [`BuildError::MissingProtoc`] when the vendored `protoc` binary
/// has no build for this host.
/// Returns [`BuildError::ProtobufCodegen`] when the protobuf compiler fails.
fn generate_proto(out_dir: &Path) -> Result<(), BuildError> {
    println!("cargo:rerun-if-env-changed=PROTOC");
    println!("cargo:rerun-if-changed=proto/cakwe.proto");
    let mut config = tonic_prost_build::Config::new();
    // A build must not require a system `protoc` install. Use the vendored
    // binary unless the builder sets `PROTOC` to another compiler.
    if env::var_os("PROTOC").is_none() {
        let protoc = protoc_bin_vendored::protoc_bin_path().map_err(BuildError::MissingProtoc)?;
        config.protoc_executable(protoc);
    }
    tonic_prost_build::configure()
        .out_dir(out_dir)
        .compile_with_config(config, &["proto/cakwe.proto"], &["proto"])
        .map_err(BuildError::ProtobufCodegen)?;
    Ok(())
}

/// Build the bundled guest kernel payload and its version record.
///
/// # Errors
///
/// Returns [`BuildError::BundledKernel`] when the payload cannot be loaded
/// or verified.
/// Returns [`BuildError::BundledKernelUnavailable`] when the build bundles no
/// kernel payload.
/// Returns [`BuildError::BundledKernelDecompress`] when the bundled
/// compressed payload cannot be decompressed.
/// Returns [`BuildError::Payload`] when the payload cannot be compressed.
#[cfg(feature = "bundle-kernel")]
fn bundled_kernel_payload() -> Result<(BundledPayloadBuild, VersionInfo), BuildError> {
    let kernel = cakwe_libkrunfw::BundledKernel::try_new().map_err(BuildError::BundledKernel)?;
    if !kernel.is_available() {
        return Err(BuildError::BundledKernelUnavailable);
    }
    kernel.verify().map_err(BuildError::BundledKernel)?;
    let metadata = kernel
        .metadata()
        .ok_or(BuildError::BundledKernelUnavailable)?;
    let version = metadata.version().to_owned();
    let sha256 = metadata.sha256();
    let license = metadata.licenses().clone();
    let kernel_bytes =
        zstd::stream::decode_all(kernel.bytes()).map_err(BuildError::BundledKernelDecompress)?;
    let payload = payload::build::BuildPayloadBuilder::new().build(
        "cakwe-kernel",
        "kernel-image",
        payload::build::Source::Bytes(kernel_bytes),
    )?;
    let record = BundledPayloadBuild {
        payload,
        metadata_version: version.clone(),
        licenses: license.clone(),
    };
    let version_info = VersionInfo {
        kind: BundledKind::Kernel,
        target: None,
        provenance: Provenance::Pinned {
            version,
            detail: Some(format!("guest, sha256 {}", prefix_text(sha256, 12))),
        },
        license,
    };
    Ok((record, version_info))
}

/// Return the libkrunfw file name for the target.
#[cfg(feature = "bundle-libkrunfw")]
fn libkrunfw_file_name(target: &BuildTarget) -> &'static str {
    match target.os {
        TargetOs::Windows => "libkrunfw.dll",
        TargetOs::Apple => "libkrunfw.6.dylib",
        TargetOs::Linux | TargetOs::Other => "libkrunfw.so.6",
    }
}

/// The kind of one bundled payload.
#[derive(Clone, Copy)]
enum BundledKind {
    /// The libkrunfw shared library.
    #[cfg_attr(not(feature = "bundle-libkrunfw"), allow(dead_code))]
    Libkrunfw,
    /// The guest kernel inside the driver-built libkrunfw.
    #[cfg_attr(
        not(any(feature = "bundle-libkrunfw", feature = "bundle-kernel")),
        allow(dead_code)
    )]
    Kernel,
    /// One qemu-user binary for the opposite architecture.
    #[cfg_attr(not(feature = "bundle-qemu"), allow(dead_code))]
    QemuUser,
    /// The gvproxy network proxy.
    #[cfg_attr(not(feature = "bundle-gvproxy"), allow(dead_code))]
    Gvproxy,
}

/// The source of one bundled payload.
#[derive(Clone)]
enum Provenance {
    /// The build pinned the payload version.
    #[cfg_attr(
        not(any(
            feature = "bundle-libkrunfw",
            feature = "bundle-qemu",
            feature = "bundle-gvproxy",
            feature = "bundle-kernel"
        )),
        allow(dead_code)
    )]
    Pinned {
        /// The pinned version text.
        version: String,
        /// The extra pinned detail text. `None` holds no detail text.
        detail: Option<String>,
    },
    /// The build read the payload from an explicit file.
    #[cfg_attr(
        not(any(
            feature = "bundle-libkrunfw",
            feature = "bundle-qemu",
            feature = "bundle-gvproxy"
        )),
        allow(dead_code)
    )]
    Explicit {
        /// The explicit source detail text.
        detail: String,
    },
}

/// The version record for one bundled payload.
#[derive(Clone)]
struct VersionInfo {
    /// The payload kind.
    kind: BundledKind,
    /// The emulated architecture for qemu-user. `None` for other kinds.
    target: Option<String>,
    /// The payload source.
    provenance: Provenance,
    /// The license metadata for the payload kind.
    license: Licenses,
}

/// One bundled payload with its container metadata.
struct BundledPayloadBuild {
    /// The prepared payload bytes.
    payload: payload::build::BuildPayload,
    /// The version text for the container metadata.
    metadata_version: String,
    /// The license metadata for the container metadata.
    licenses: Licenses,
}

/// Pair one prepared payload with the metadata from its version record.
#[cfg(any(
    feature = "bundle-libkrunfw",
    feature = "bundle-qemu",
    feature = "bundle-gvproxy"
))]
fn bundled_payload_build(
    payload: payload::build::BuildPayload,
    version_info: &VersionInfo,
) -> BundledPayloadBuild {
    BundledPayloadBuild {
        payload,
        metadata_version: provenance_version_text(&version_info.provenance),
        licenses: version_info.license.clone(),
    }
}

/// Return the first `count` characters of `text`.
fn prefix_text(text: &str, count: usize) -> String {
    text.chars().take(count).collect()
}

/// Return the first 12 hex characters of the SHA-256 of `bytes`.
#[cfg(any(
    feature = "bundle-libkrunfw",
    feature = "bundle-qemu",
    feature = "bundle-gvproxy"
))]
fn short_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(12);
    for byte in digest.iter().take(6) {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The state of the git work tree for one build.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GitState {
    /// The work tree holds no change.
    Clean,
    /// The work tree holds a change.
    Dirty,
}

/// One checked git source for the manifest tree.
struct GitSource {
    /// The short commit text from git.
    commit: String,
    /// The git state of the work tree.
    state: GitState,
    /// The git directory for build rerun watches.
    git_dir: PathBuf,
}

/// Set `CAKWE_VERSION` for the binary crate.
///
/// The function reads `CAKWE_PUBLISH` from the environment.
/// The function checks the git state of `manifest_dir`.
/// The function prints one warning for a publish build with no clean git source.
/// The function prints no error.
/// Each probe failure falls back to the no-git source.
fn emit_source_version(manifest_dir: &Path) {
    println!("cargo:rerun-if-env-changed=CAKWE_PUBLISH");
    let publish_value = env::var("CAKWE_PUBLISH").ok();
    let publish = source_version::is_publish_enabled(publish_value.as_deref());
    let git_source = check_git_source(manifest_dir);
    if let Some(source) = &git_source {
        for name in ["HEAD", "index", "packed-refs"] {
            let watched = source.git_dir.join(name);
            if watched.exists() {
                println!("cargo:rerun-if-changed={}", watched.display());
            }
        }
    }
    if publish {
        match &git_source {
            Some(source) if source.state == GitState::Dirty => {
                println!(
                    "cargo:warning=`CAKWE_PUBLISH` is set for a dirty tree. \
                     Commit the tree for a clean publish build."
                );
            }
            Some(_) => {}
            None => {
                println!(
                    "cargo:warning=`CAKWE_PUBLISH` is set for a tree with no git source. \
                     Build from a git checkout for a clean publish build."
                );
            }
        }
    }
    let source = if publish {
        source_version::BuildSource::Published
    } else if let Some(source) = git_source {
        match source.state {
            GitState::Dirty => source_version::BuildSource::DirtyGit {
                commit: source.commit,
            },
            GitState::Clean => source_version::BuildSource::CleanGit {
                commit: source.commit,
            },
        }
    } else {
        source_version::BuildSource::NoGit
    };
    let version = source_version::format_version(env!("CARGO_PKG_VERSION"), &source);
    println!("cargo:rustc-env=CAKWE_VERSION={version}");
}

/// Check the git source of `manifest_dir`.
///
/// The function discovers the repository at `manifest_dir`.
/// The function reads the head commit from the repository.
/// The function checks each path status in the work tree.
/// The function returns `None` on each probe failure.
/// A failure covers a tree with no git repository.
/// A failure covers a tree with no commit.
/// A failure covers a short commit text under seven characters.
/// A failure covers a commit text with a non-hex character.
/// A failure covers a status read failure.
fn check_git_source(manifest_dir: &Path) -> Option<GitSource> {
    let repository = git2::Repository::discover(manifest_dir).ok()?;
    let head = repository.head().ok()?;
    let commit_text = head.peel_to_commit().ok()?.id().to_string();
    let commit = prefix_text(&commit_text, 7);
    if commit.len() < 7
        || !commit
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return None;
    }
    let mut options = git2::StatusOptions::new();
    options.include_untracked(true).recurse_untracked_dirs(true);
    let statuses = repository.statuses(Some(&mut options)).ok()?;
    let state = if statuses.is_empty() {
        GitState::Clean
    } else {
        GitState::Dirty
    };
    Some(GitSource {
        commit,
        state,
        git_dir: repository.path().to_path_buf(),
    })
}

/// Write the bundled payload data and the generated manifest.
///
/// The function writes one payload binary and one container record for each
/// bundled payload. The function writes `versions_data.rs` from `versions`.
///
/// # Errors
///
/// Each write failure returns `CopyToOutputDirectory` or `WriteGenerated`.
fn write_payload_data(
    out_dir: &Path,
    payloads: &[BundledPayloadBuild],
    versions: &[VersionInfo],
) -> Result<(), BuildError> {
    let mut body = String::new();
    if payloads.is_empty() {
        body.push_str("#[allow(clippy::redundant_closure)]\n");
    }
    body.push_str(
        "pub(crate) static BUNDLED_PAYLOADS: std::sync::LazyLock<Vec<BundledPayload>> =
    std::sync::LazyLock::new(|| vec![
",
    );
    for (index, record) in payloads.iter().enumerate() {
        let file = format!("payload-{index}.bin");
        std::fs::write(out_dir.join(&file), &record.payload.compressed)
            .map_err(BuildError::CopyToOutputDirectory)?;
        let _ = writeln!(
            body,
            "        BundledPayload::new({:?}, {:?}, {:?}, {:?}, parse_licenses({:?}), include_bytes!({:?})),",
            record.payload.cache,
            record.payload.file_name,
            record.metadata_version,
            record.payload.sha256,
            record.licenses.raw(),
            file,
        );
    }
    body.push_str("    ]);\n");
    std::fs::write(out_dir.join("payload_data.rs"), body).map_err(BuildError::WriteGenerated)?;

    let mut versions_body =
        String::from("pub(crate) static BUNDLED_VERSIONS: &[BundledVersionInfo] = &[\n");
    for version in versions {
        let kind = match version.kind {
            BundledKind::Libkrunfw => "Libkrunfw",
            BundledKind::Kernel => "Kernel",
            BundledKind::QemuUser => "QemuUser",
            BundledKind::Gvproxy => "Gvproxy",
        };
        let provenance = match &version.provenance {
            Provenance::Pinned { version, detail } => {
                format!("Provenance::Pinned {{ version: {version:?}, detail: {detail:?} }}")
            }
            Provenance::Explicit { detail } => {
                format!("Provenance::Explicit {{ detail: {detail:?} }}")
            }
        };
        let _ = writeln!(
            versions_body,
            "    BundledVersionInfo {{ kind: BundledKind::{kind}, target: {:?}, license: {:?}, provenance: {provenance} }},",
            version.target,
            version.license.raw()
        );
    }
    versions_body.push_str("];\n");
    std::fs::write(out_dir.join("versions_data.rs"), versions_body)
        .map_err(BuildError::WriteGenerated)
}

/// Return the payload version text for one provenance value.
#[cfg(any(
    feature = "bundle-libkrunfw",
    feature = "bundle-qemu",
    feature = "bundle-gvproxy"
))]
fn provenance_version_text(provenance: &Provenance) -> String {
    match provenance {
        Provenance::Pinned { version, .. } => version.clone(),
        Provenance::Explicit { detail } => detail.clone(),
    }
}

/// Build the qemu payload for the opposite architecture.
///
/// The function returns `None` for a target with no opposite architecture.
///
/// # Errors
///
/// Each payload failure returns `Payload`.
/// Each binary defect returns `EmptyQemu`, `QemuArtifactMismatch`, or `QemuNotStatic`.
#[cfg(feature = "bundle-qemu")]
fn qemu_payload(
    target: &BuildTarget,
    manifest: &Path,
    out_dir: &Path,
    pins: &Pins,
) -> Result<Option<(payload::build::BuildPayload, VersionInfo)>, BuildError> {
    let Some(qemu_target) = target.opposite_arch() else {
        return Ok(None);
    };
    let file_name = format!("qemu-{qemu_target}-static");
    let explicit = explicit_qemu(qemu_target, &file_name);
    let source = match &explicit {
        Some(path) => payload::build::Source::File(path.clone()),
        None => {
            let package = qemu_package(target, pins);
            let deb_name = format!(
                "qemu-user-static_{}_{}.deb",
                pins.qemu_version, package.arch
            );
            let url = format!("{QEMU_URL_PREFIX}/{deb_name}");
            payload::build::Source::Deb {
                url,
                sha256: package.sha256.to_owned(),
                member: file_name.clone(),
            }
        }
    };
    let payload = payload::build::BuildPayloadBuilder::new()
        .cache_root(qemu_cache_dir(manifest, out_dir, target))
        .build("cakwe-qemu", file_name, source)?;
    validate_qemu_binary(&payload.bytes, Path::new(&payload.file_name), target)?;
    let version_info = VersionInfo {
        kind: BundledKind::QemuUser,
        target: Some(qemu_target.to_owned()),
        provenance: match &explicit {
            Some(_) => Provenance::Explicit {
                detail: format!("sha256 {}", short_sha256(&payload.bytes)),
            },
            None => Provenance::Pinned {
                version: pins.qemu_version.clone(),
                detail: None,
            },
        },
        license: pins.qemu_license.clone(),
    };
    Ok(Some((payload, version_info)))
}

/// One gvproxy release binary for a build target.
#[cfg(feature = "bundle-gvproxy")]
struct GvproxyAsset<'a> {
    /// The release asset name.
    asset: &'static str,
    /// The expected SHA-256 of the asset.
    sha256: &'a str,
    /// The file name in the extracted payload directory.
    file_name: &'static str,
}

/// Return the gvproxy release binary for `target`, if one exists.
#[cfg(feature = "bundle-gvproxy")]
fn gvproxy_asset<'a>(target: &BuildTarget, pins: &'a Pins) -> Option<GvproxyAsset<'a>> {
    let arch = target.arch?;
    if target.os == TargetOs::Windows {
        return Some(match arch {
            Arch::X86_64 => GvproxyAsset {
                asset: "gvproxy-windows.exe",
                sha256: &pins.gvproxy_windows_amd64_sha256,
                file_name: "gvproxy.exe",
            },
            Arch::Aarch64 => GvproxyAsset {
                asset: "gvproxy-windows-arm64.exe",
                sha256: &pins.gvproxy_windows_arm64_sha256,
                file_name: "gvproxy.exe",
            },
        });
    }
    if target.os == TargetOs::Apple {
        return Some(GvproxyAsset {
            asset: "gvproxy-darwin",
            sha256: &pins.gvproxy_darwin_sha256,
            file_name: "gvproxy",
        });
    }
    Some(match arch {
        Arch::X86_64 => GvproxyAsset {
            asset: "gvproxy-linux-amd64",
            sha256: &pins.gvproxy_linux_amd64_sha256,
            file_name: "gvproxy",
        },
        Arch::Aarch64 => GvproxyAsset {
            asset: "gvproxy-linux-arm64",
            sha256: &pins.gvproxy_linux_arm64_sha256,
            file_name: "gvproxy",
        },
    })
}

/// Build the gvproxy payload for the build target.
///
/// The file named by `CAKWE_GVPROXY_BIN` wins. Otherwise the build
/// downloads the pinned release binary and checks its SHA-256.
/// The function returns `None` for a target with no gvproxy asset.
///
/// # Errors
///
/// Each payload failure returns `Payload`.
/// Each binary defect returns `EmptyGvproxy` or `GvproxyArtifactMismatch`.
#[cfg(feature = "bundle-gvproxy")]
fn gvproxy_payload(
    target: &BuildTarget,
    manifest: &Path,
    out_dir: &Path,
    pins: &Pins,
) -> Result<Option<(payload::build::BuildPayload, VersionInfo)>, BuildError> {
    let Some(asset) = gvproxy_asset(target, pins) else {
        return Ok(None);
    };
    let explicit = env::var_os("CAKWE_GVPROXY_BIN").map(PathBuf::from);
    let source = match &explicit {
        Some(path) => payload::build::Source::File(path.clone()),
        None => {
            let url = format!(
                "{GVPROXY_URL_PREFIX}/v{}/{}",
                pins.gvproxy_version, asset.asset
            );
            payload::build::Source::Download {
                url,
                sha256: asset.sha256.to_owned(),
            }
        }
    };
    let payload = payload::build::BuildPayloadBuilder::new()
        .cache_root(gvproxy_cache_dir(manifest, out_dir, target))
        .build("cakwe-gvproxy", asset.file_name, source)?;
    validate_gvproxy_binary(&payload.bytes, Path::new(&payload.file_name), target)?;
    let version_info = VersionInfo {
        kind: BundledKind::Gvproxy,
        target: None,
        provenance: match &explicit {
            Some(_) => Provenance::Explicit {
                detail: format!("sha256 {}", short_sha256(&payload.bytes)),
            },
            None => Provenance::Pinned {
                version: pins.gvproxy_version.clone(),
                detail: Some(asset.asset.to_owned()),
            },
        },
        license: pins.gvproxy_license.clone(),
    };
    Ok(Some((payload, version_info)))
}

/// Build the guest agent payload.
///
/// The file named by `CAKWE_AGENT_BIN` wins. Otherwise the build compiles the
/// static agent from the `cakwe-agent` package source on a Linux host. The
/// agent container metadata version and licenses come from the `cakwe-agent`
/// package metadata.
///
/// # Errors
///
/// Returns [`BuildError::AgentNeedsLinuxHost`] on a non-Linux host without
/// `CAKWE_AGENT_BIN`.
/// Returns [`BuildError::UnsupportedAgentTarget`] for an unsupported target
/// architecture.
/// Returns [`BuildError::InvalidLicense`] when the package license text is
/// invalid.
/// Returns the build errors from [`build_agent_from_source`].
/// Returns [`BuildError::Payload`] when the payload cannot be prepared.
#[cfg(feature = "bundle-agent")]
fn agent_payload(target: &BuildTarget, out_dir: &Path) -> Result<BundledPayloadBuild, BuildError> {
    let explicit = env::var_os("CAKWE_AGENT_BIN").map(PathBuf::from);
    let arch = match target.arch {
        Some(Arch::X86_64) => Some(AgentArch::X86_64),
        Some(Arch::Aarch64) => Some(AgentArch::Aarch64),
        None => None,
    };
    let source = match select_agent_source(explicit, host_is_linux(), arch) {
        Ok(AgentSource::File(path)) => payload::build::Source::File(path),
        Ok(AgentSource::Build { triple }) => {
            payload::build::Source::Bytes(build_agent_from_source(triple, out_dir)?)
        }
        Err(AgentSourceError::NeedsLinuxHost) => return Err(BuildError::AgentNeedsLinuxHost),
        Err(AgentSourceError::UnsupportedTarget) => {
            return Err(BuildError::UnsupportedAgentTarget(target.raw.to_owned()));
        }
    };
    let payload =
        payload::build::BuildPayloadBuilder::new().build("cakwe-agent", "cakwe-agent", source)?;
    let licenses = cakwe_agent::package_license().parse::<Licenses>()?;
    Ok(BundledPayloadBuild {
        payload,
        metadata_version: cakwe_agent::package_version().to_owned(),
        licenses,
    })
}

/// Compile the static guest agent from the `cakwe-agent` package source.
///
/// The nested build writes its target directory and clang wrapper under
/// `out_dir`. A packaged `cakwe-agent` source tree is copied under `out_dir`
/// before the build, so the build never writes into the package source
/// directory.
///
/// # Errors
///
/// Returns the matching [`BuildError`] variant for each failure.
#[cfg(feature = "bundle-agent")]
fn build_agent_from_source(guest_target: &str, out_dir: &Path) -> Result<Vec<u8>, BuildError> {
    let arch = if guest_target.starts_with("aarch64") {
        "aarch64"
    } else if guest_target.starts_with("x86_64") {
        "x86_64"
    } else {
        return Err(BuildError::UnsupportedAgentTarget(guest_target.to_owned()));
    };
    let source = cakwe_agent::source_dir();
    println!(
        "cargo:rerun-if-changed={}",
        source.join("Cargo.toml").display()
    );
    println!("cargo:rerun-if-changed={}", source.join("src").display());

    let clang = resolve_tool("clang")?;
    let ld = resolve_tool("ld.lld")?;
    let ar = resolve_tool("llvm-ar")?;

    let target_dir = out_dir.join("agent-target");
    let wrapper = write_clang_wrapper(out_dir, arch, &clang, &ld)?;
    let manifest = nested_agent_manifest(&source, out_dir)?;

    let linker_env = format!(
        "CARGO_TARGET_{}_LINKER",
        guest_target.replace('-', "_").to_ascii_uppercase()
    );
    let cc_env = format!("CC_{}", guest_target.replace('-', "_"));
    let cxx_env = format!("CXX_{}", guest_target.replace('-', "_"));
    let ar_env = format!("AR_{}", guest_target.replace('-', "_"));
    let rustflags = match env::var("RUSTFLAGS") {
        Ok(existing) if !existing.is_empty() => {
            format!("{existing} -C target-feature=+crt-static")
        }
        _ => "-C target-feature=+crt-static".to_owned(),
    };

    let status = Command::new(env::var("CARGO").map_err(|_| BuildError::MissingCargo)?)
        .args([
            "build",
            "--release",
            "--package",
            "cakwe-agent",
            "--manifest-path",
        ])
        .arg(&manifest)
        .args(["--target", guest_target, "--target-dir"])
        .arg(&target_dir)
        .env(&linker_env, &wrapper)
        .env(&cc_env, &wrapper)
        .env(&cxx_env, &wrapper)
        .env(&ar_env, &ar)
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("RUSTFLAGS", rustflags)
        // A small static guest agent is injected into every base image.
        // Thin LTO and one codegen unit shrink the binary with a bounded
        // build cost. Stripping symbols and optimizing for size keep the
        // payload small for musl and GNU static cross builds alike.
        .env("CARGO_PROFILE_RELEASE_LTO", "thin")
        .env("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "1")
        .env("CARGO_PROFILE_RELEASE_STRIP", "symbols")
        .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", "s")
        .status()
        .map_err(|source| BuildError::RunAgentBuild { source })?;

    if !status.success() {
        return Err(BuildError::AgentBuildFailed {
            target: guest_target.to_owned(),
        });
    }

    let built = target_dir
        .join(guest_target)
        .join("release")
        .join("cakwe-agent");
    std::fs::read(&built).map_err(|source| BuildError::ReadArtifact {
        path: built,
        source,
    })
}

/// Return the manifest path for the nested agent build.
///
/// A workspace member keeps its own manifest path. A packaged source tree is
/// copied under `out_dir` first, so Cargo does not write into the registry
/// source directory. The copied manifest gets an empty `[workspace]` table so
/// Cargo does not attach it to an ancestor workspace above `out_dir`.
///
/// # Errors
///
/// Returns [`BuildError::AgentSourceIo`] when the manifest cannot be read or
/// written or the source tree cannot be copied.
#[cfg(feature = "bundle-agent")]
fn nested_agent_manifest(source: &Path, out_dir: &Path) -> Result<PathBuf, BuildError> {
    let manifest = source.join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest).map_err(|error| BuildError::AgentSourceIo {
        path: manifest.clone(),
        source: error,
    })?;
    if text.contains("workspace = true") {
        return Ok(manifest);
    }
    let copy = out_dir.join("agent-source");
    if copy.exists() {
        std::fs::remove_dir_all(&copy).map_err(|error| BuildError::AgentSourceIo {
            path: copy.clone(),
            source: error,
        })?;
    }
    copy_directory(source, &copy)?;
    let copied_manifest = copy.join("Cargo.toml");
    detach_workspace_manifest(&copied_manifest).map_err(|error| BuildError::AgentSourceIo {
        path: copied_manifest.clone(),
        source: error,
    })?;
    Ok(copied_manifest)
}

/// Copy every file under `from` into `to`.
///
/// # Errors
///
/// Returns [`BuildError::AgentSourceIo`] when a directory or file operation
/// fails.
#[cfg(feature = "bundle-agent")]
fn copy_directory(from: &Path, to: &Path) -> Result<(), BuildError> {
    std::fs::create_dir_all(to).map_err(|error| BuildError::AgentSourceIo {
        path: to.to_path_buf(),
        source: error,
    })?;
    let entries = std::fs::read_dir(from).map_err(|error| BuildError::AgentSourceIo {
        path: from.to_path_buf(),
        source: error,
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| BuildError::AgentSourceIo {
            path: from.to_path_buf(),
            source: error,
        })?;
        let path = entry.path();
        let destination = to.join(entry.file_name());
        let file_type = entry
            .file_type()
            .map_err(|error| BuildError::AgentSourceIo {
                path: path.clone(),
                source: error,
            })?;
        if file_type.is_dir() {
            copy_directory(&path, &destination)?;
        } else if file_type.is_file() {
            std::fs::copy(&path, &destination).map_err(|error| BuildError::AgentSourceIo {
                path: destination,
                source: error,
            })?;
        }
    }
    Ok(())
}

/// Return true when the build host is a Linux host.
#[cfg(feature = "bundle-agent")]
fn host_is_linux() -> bool {
    match env::var("HOST") {
        Ok(host) => host.contains("linux"),
        Err(_) => cfg!(target_os = "linux"),
    }
}

/// Return true when `tool` resolves to an executable file on PATH.
#[cfg(feature = "bundle-agent")]
fn tool_available(tool: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    for dir in env::split_paths(&path_var) {
        let candidate = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        let path = candidate.join(tool);
        if let Ok(metadata) = std::fs::metadata(&path) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
                    return true;
                }
            }
            #[cfg(not(unix))]
            if metadata.is_file() {
                return true;
            }
        }
    }
    false
}

/// Return the apt package that provides one LLVM tool.
#[cfg(feature = "bundle-agent")]
fn llvm_package(tool: &str) -> &'static str {
    match tool {
        "clang" => "clang",
        "ld.lld" => "lld",
        _ => "llvm",
    }
}

/// Resolve one LLVM tool by name.
///
/// An unprefixed name wins when present.
/// A versioned name wins next, such as `clang-19` or `ld.lld-19`.
///
/// # Errors
///
/// The function returns `MissingTool` with the unprefixed name.
/// The error names the apt package that provides the tool.
#[cfg(feature = "bundle-agent")]
fn resolve_tool(name: &str) -> Result<String, BuildError> {
    let mut candidates: Vec<String> = vec![name.to_owned()];
    for version in [19_u32, 20, 21, 18, 17] {
        candidates.push(format!("{name}-{version}"));
    }
    for candidate in &candidates {
        if tool_available(candidate) {
            return Ok(candidate.clone());
        }
    }
    Err(BuildError::MissingTool {
        tool: name.to_owned(),
        package: llvm_package(name).to_owned(),
    })
}

/// Write the clang wrapper script for one guest arch into `out_dir`.
///
/// The wrapper invokes the resolved `clang` name.
/// The wrapper passes the resolved LLD name with `--ld-path`.
/// A native guest arch needs no `--target` argument.
/// A cross guest arch uses `--target=<arch>-linux-gnu`.
/// The cross form takes a `-B` directory from the runtime probe.
/// The probe asks clang for the object path first.
/// The probe then searches the known install locations.
/// No gcc driver runs at any step.
/// The directory holds `crtbeginS.o` and the `libgcc` archives.
/// A conda cross install also gives a `--sysroot` argument.
///
/// # Errors
///
/// The function returns `UnsupportedAgentTarget` for an arch outside the set.
/// The function returns `MissingTool` when a cross build lacks the runtime object.
/// The function returns `WriteWrapper` for a write failure.
#[cfg(feature = "bundle-agent")]
fn write_clang_wrapper(
    out: &Path,
    arch: &str,
    clang: &str,
    ld: &str,
) -> Result<PathBuf, BuildError> {
    let host_arch = env::var("HOST")
        .ok()
        .and_then(|host| host.split('-').next().map(str::to_owned))
        .unwrap_or_else(|| {
            if cfg!(target_arch = "aarch64") {
                "aarch64".to_owned()
            } else {
                "x86_64".to_owned()
            }
        });
    let script = if arch == host_arch {
        format!("#!/bin/sh\nexec {clang} --ld-path={ld} \"$@\"\n")
    } else if arch == "aarch64" || arch == "x86_64" {
        let Some((dir, sysroot)) = find_runtime_dir(clang, arch) else {
            return Err(BuildError::MissingTool {
                tool: "crtbeginS.o".to_owned(),
                package: "gcc-aarch64-linux-gnu or conda:gcc_linux-aarch64".to_owned(),
            });
        };
        let sysroot_arg = sysroot
            .map(|value| format!("--sysroot=\"{value}\" "))
            .unwrap_or_default();
        format!(
            "#!/bin/sh\nexec {clang} --target={arch}-linux-gnu {sysroot_arg}--ld-path={ld} -B\"{dir}\" -L\"{dir}\" \"$@\"\n"
        )
    } else {
        return Err(BuildError::UnsupportedAgentTarget(arch.to_owned()));
    };
    let wrapper = out.join("agent-clang-linker");
    std::fs::write(&wrapper, script).map_err(|source| BuildError::WriteWrapper {
        path: wrapper.clone(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(&wrapper)
            .map_err(|source| BuildError::WriteWrapper {
                path: wrapper.clone(),
                source,
            })?
            .permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&wrapper, permissions).map_err(|source| {
            BuildError::WriteWrapper {
                path: wrapper.clone(),
                source,
            }
        })?;
    }
    Ok(wrapper)
}

/// Find the cross runtime directory and its sysroot value, when one exists.
///
/// The function asks clang for the object path first.
/// The function then searches the known install locations.
/// No gcc driver runs at any step.
/// The sysroot value comes from a conda cross install layout.
#[cfg(feature = "bundle-agent")]
fn find_runtime_dir(clang: &str, arch: &str) -> Option<(String, Option<String>)> {
    let target_arg = format!("--target={arch}-linux-gnu");
    if let Ok(output) = Command::new(clang)
        .args([&target_arg, "-print-file-name=crtbeginS.o"])
        .output()
        && output.status.success()
    {
        let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if let Some(dir) = lib_dir_from_crtbegin(&text) {
            let path = PathBuf::from(&dir);
            return Some((dir, sysroot_for_lib_dir(&path)));
        }
    }
    for root in runtime_search_roots(clang) {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs.iter().rev() {
            if dir.join("crtbeginS.o").is_file() {
                let text = dir.display().to_string();
                return Some((text.clone(), sysroot_for_lib_dir(dir)));
            }
        }
    }
    None
}

/// Return the search roots for one runtime directory probe.
///
/// The roots cover the Debian cross installs.
/// The roots cover the clang install tree.
/// The roots cover the mise conda cross installs.
#[cfg(feature = "bundle-agent")]
fn runtime_search_roots(clang: &str) -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from("/usr/lib/gcc-cross/aarch64-linux-gnu"),
        PathBuf::from("/usr/lib/gcc/aarch64-linux-gnu"),
    ];
    if let Some(prefix) = Path::new(clang).parent().and_then(|path| path.parent()) {
        roots.push(prefix.join("lib/gcc/aarch64-conda-linux-gnu"));
        roots.push(prefix.join("lib/gcc/aarch64-linux-gnu"));
        roots.push(prefix.join("lib/gcc-cross/aarch64-linux-gnu"));
    }
    if let Some(data_dir) = mise_data_dir() {
        let installs = data_dir.join("installs/conda-gcc-linux-aarch64");
        if let Ok(entries) = std::fs::read_dir(&installs) {
            for entry in entries.flatten() {
                roots.push(entry.path().join("lib/gcc/aarch64-conda-linux-gnu"));
            }
        }
    }
    roots
}

/// Return the mise data directory, when the process can tell it.
#[cfg(feature = "bundle-agent")]
fn mise_data_dir() -> Option<PathBuf> {
    if let Some(dir) = env::var_os("MISE_DATA_DIR")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir));
    }
    let home = env::var_os("HOME")?;
    if home.is_empty() {
        return None;
    }
    Some(PathBuf::from(home).join(".local/share/mise"))
}

/// Return the cross sysroot path for one library directory, when one exists.
///
/// The function walks the ancestors of the library directory.
/// An ancestor that holds `aarch64-conda-linux-gnu/sysroot` gives the path.
#[cfg(feature = "bundle-agent")]
fn sysroot_for_lib_dir(lib_dir: &Path) -> Option<String> {
    for ancestor in lib_dir.ancestors() {
        let candidate = ancestor.join("aarch64-conda-linux-gnu/sysroot");
        if candidate.is_dir() {
            return Some(candidate.display().to_string());
        }
    }
    None
}

/// Return the parent directory of one `crtbeginS.o` path.
///
/// The function returns `None` for a bare file name.
/// The function returns `None` for a path to another file.
#[cfg(feature = "bundle-agent")]
fn lib_dir_from_crtbegin(text: &str) -> Option<String> {
    let path = Path::new(text.trim());
    if path.file_name().is_none_or(|name| name != "crtbeginS.o") {
        return None;
    }
    let parent = path.parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    Some(parent.display().to_string())
}

/// Return the default build cache root.
///
/// A repository checkout uses `CARGO_TARGET_DIR` or `target`.
/// A packaged crate uses `OUT_DIR`, so the build never writes into the
/// registry source directory.
#[cfg(any(feature = "bundle-qemu", feature = "bundle-gvproxy"))]
fn default_cache_root(manifest: &Path, out_dir: &Path) -> PathBuf {
    if let Some(dir) = env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()) {
        return PathBuf::from(dir);
    }
    let checkout = manifest.join("crates/cakwe-libkrunfw/Cargo.toml").is_file()
        || manifest.join("crates/cakwe-clang/Cargo.toml").is_file();
    if checkout {
        manifest.join("target")
    } else {
        out_dir.to_path_buf()
    }
}

/// Return the build cache directory for downloaded gvproxy binaries.
#[cfg(feature = "bundle-gvproxy")]
fn gvproxy_cache_dir(manifest: &Path, out_dir: &Path, target: &BuildTarget) -> PathBuf {
    let root = match env::var_os("CAKWE_GVPROXY_CACHE_DIR").filter(|value| !value.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => default_cache_root(manifest, out_dir).join("gvproxy"),
    };
    root.join(target.raw).join("release")
}

/// Validate that one gvproxy binary is not empty and matches the build target.
///
/// # Errors
///
/// Each defect returns `EmptyGvproxy` or `GvproxyArtifactMismatch`.
#[cfg(feature = "bundle-gvproxy")]
fn validate_gvproxy_binary(
    data: &[u8],
    path: &Path,
    target: &BuildTarget,
) -> Result<(), BuildError> {
    if data.is_empty() {
        return Err(BuildError::EmptyGvproxy(path.to_path_buf()));
    }
    let Some(expected) = target.arch else {
        return Ok(());
    };
    if gvproxy_arch_matches(data, expected) {
        return Ok(());
    }
    Err(BuildError::GvproxyArtifactMismatch {
        path: path.to_path_buf(),
        target: target.raw.to_owned(),
    })
}

/// Return `true` when `data` holds a binary for `expected`.
///
/// A fat Mach-O binary holds one slice per architecture. Any matching
/// slice counts, because the loader picks the slice for this host.
#[cfg(feature = "bundle-gvproxy")]
fn gvproxy_arch_matches(data: &[u8], expected: Arch) -> bool {
    if data.len() >= 8 && data[0..4] == [0xca, 0xfe, 0xba, 0xbe] {
        let count = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
        for index in 0..count {
            let offset = 8 + index * 20;
            if offset + 8 > data.len() {
                return false;
            }
            let cpu = u32::from_be_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            let arch = match cpu {
                0x0100_0007 => Some(Arch::X86_64),
                0x0100_000c => Some(Arch::Aarch64),
                _ => None,
            };
            if arch == Some(expected) {
                return true;
            }
        }
        return false;
    }
    artifact_arch(data) == Some(expected)
}

/// Return the explicit qemu source, if the environment names one.
#[cfg(feature = "bundle-qemu")]
fn explicit_qemu(qemu_target: &str, file_name: &str) -> Option<PathBuf> {
    let key = format!(
        "CAKWE_QEMU_{}_BIN",
        qemu_target.to_ascii_uppercase().replace('-', "_")
    );
    if let Some(path) = env::var_os(key) {
        return Some(PathBuf::from(path));
    }
    let directory = env::var_os("CAKWE_QEMU_DIR")?;
    let candidate = PathBuf::from(directory).join(file_name);
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

/// Validate that one qemu binary is not empty, is static, and matches the build target.
///
/// # Errors
///
/// Each defect returns `EmptyQemu`, `QemuArtifactMismatch`, or `QemuNotStatic`.
#[cfg(feature = "bundle-qemu")]
fn validate_qemu_binary(data: &[u8], path: &Path, target: &BuildTarget) -> Result<(), BuildError> {
    if data.is_empty() {
        return Err(BuildError::EmptyQemu(path.to_path_buf()));
    }
    validate_qemu_arch(data, path, target)?;
    if elf_has_interp(data) {
        return Err(BuildError::QemuNotStatic(path.to_path_buf()));
    }
    Ok(())
}

/// The Debian package that supplies the qemu binary for one build target.
#[cfg(feature = "bundle-qemu")]
struct QemuPackage<'a> {
    /// The Debian package architecture.
    arch: &'static str,
    /// The expected SHA-256 of the package.
    sha256: &'a str,
}

/// Return the Debian package for the build target.
#[cfg(feature = "bundle-qemu")]
fn qemu_package<'a>(target: &BuildTarget, pins: &'a Pins) -> QemuPackage<'a> {
    if target.arch == Some(Arch::X86_64) {
        QemuPackage {
            arch: "amd64",
            sha256: &pins.qemu_amd64_sha256,
        }
    } else {
        QemuPackage {
            arch: "arm64",
            sha256: &pins.qemu_arm64_sha256,
        }
    }
}

/// Return the build cache directory for downloaded qemu packages.
#[cfg(feature = "bundle-qemu")]
fn qemu_cache_dir(manifest: &Path, out_dir: &Path, target: &BuildTarget) -> PathBuf {
    let root = match env::var_os("CAKWE_QEMU_CACHE_DIR").filter(|value| !value.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => default_cache_root(manifest, out_dir).join("qemu"),
    };
    root.join(target.raw).join("release")
}

/// Validate that the bundled qemu binary has the build architecture.
///
/// The binary runs in the guest kernel, so it must match the build target,
/// not the emulated architecture in its file name.
///
/// # Errors
///
/// Each defect returns `QemuArtifactMismatch`.
#[cfg(feature = "bundle-qemu")]
fn validate_qemu_arch(data: &[u8], path: &Path, target: &BuildTarget) -> Result<(), BuildError> {
    let Some(expected) = target.arch else {
        return Ok(());
    };
    if artifact_arch(data) == Some(expected) {
        return Ok(());
    }
    Err(BuildError::QemuArtifactMismatch {
        path: path.to_path_buf(),
        target: target.raw.to_owned(),
    })
}

/// Return `true` when the ELF binary names a dynamic loader.
#[cfg(feature = "bundle-qemu")]
fn elf_has_interp(data: &[u8]) -> bool {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return false;
    }
    let class = data[4];
    let little = data[5] == 1;
    let (phoff_offset, phentsize_offset, phnum_offset) = match class {
        1 => (28, 42, 44),
        2 => (32, 54, 56),
        _ => return false,
    };
    let program_offset = if class == 1 {
        u64::from(read_u32(data, phoff_offset, little))
    } else {
        read_u64(data, phoff_offset, little)
    };
    let entry_size = u64::from(read_u16(data, phentsize_offset, little));
    let entries = u64::from(read_u16(data, phnum_offset, little));
    if entry_size < 4 {
        return false;
    }
    for index in 0..entries {
        let Some(offset) = program_offset
            .checked_add(index.saturating_mul(entry_size))
            .and_then(|offset| usize::try_from(offset).ok())
        else {
            continue;
        };
        let Some(end) = offset.checked_add(4) else {
            continue;
        };
        if end > data.len() {
            continue;
        }
        if read_u32(data, offset, little) == 3 {
            return true;
        }
    }
    false
}

/// Read a little-endian or big-endian 16-bit field.
#[cfg(feature = "bundle-qemu")]
fn read_u16(data: &[u8], offset: usize, little: bool) -> u16 {
    let value = [data[offset], data[offset + 1]];
    if little {
        u16::from_le_bytes(value)
    } else {
        u16::from_be_bytes(value)
    }
}

/// Read a little-endian or big-endian 32-bit field.
#[cfg(feature = "bundle-qemu")]
fn read_u32(data: &[u8], offset: usize, little: bool) -> u32 {
    let value = [
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ];
    if little {
        u32::from_le_bytes(value)
    } else {
        u32::from_be_bytes(value)
    }
}

/// Read a little-endian or big-endian 64-bit field.
#[cfg(feature = "bundle-qemu")]
fn read_u64(data: &[u8], offset: usize, little: bool) -> u64 {
    let value = [
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ];
    if little {
        u64::from_le_bytes(value)
    } else {
        u64::from_be_bytes(value)
    }
}

/// Where the bundled libkrunfw bytes come from.
#[cfg(feature = "bundle-libkrunfw")]
enum Source {
    /// Read the file named by `CAKWE_LIBKRUNFW_BIN`.
    Explicit(PathBuf),
    /// Build the target library with the Rust driver crate.
    Build {
        /// The workspace root that holds the libkrunfw cache.
        workspace: PathBuf,
        /// The shared pin file.
        versions: PathBuf,
        /// The driver cache root.
        cache: PathBuf,
        /// The driver output directory for the target.
        out: PathBuf,
    },
}

#[cfg(feature = "bundle-libkrunfw")]
impl Source {
    /// Decide the source from the environment.
    ///
    /// # Errors
    ///
    /// Each defect returns `UnsupportedTarget` or `MissingManifest`.
    fn from_env(target: &BuildTarget, manifest: &Path, out_dir: &Path) -> Result<Self, BuildError> {
        if let Some(path) = env::var_os("CAKWE_LIBKRUNFW_BIN") {
            return Ok(Self::Explicit(PathBuf::from(path)));
        }

        if !target.driver.supported() {
            return Err(BuildError::UnsupportedTarget(target.raw.to_owned()));
        }

        // The Rust source build runs from a Linux host, natively or
        // cross-building. A macOS target builds only on a macOS host.
        // The driver selects the toolchain per target.

        let workspace = manifest.to_path_buf();
        let checkout = manifest.join("crates/cakwe-libkrunfw/Cargo.toml").is_file()
            || manifest.join("crates/cakwe-clang/Cargo.toml").is_file();
        let cache = match env::var_os("CAKWE_LIBKRUNFW_CACHE").filter(|value| !value.is_empty()) {
            Some(dir) => resolve_against(manifest, PathBuf::from(dir)),
            None if checkout => manifest.join("target/libkrunfw"),
            None => out_dir.join("libkrunfw-cache"),
        };
        let out = if checkout {
            manifest
                .join("target/libkrunfw")
                .join(target.raw)
                .join("release")
        } else {
            out_dir
                .join("libkrunfw-out")
                .join(target.raw)
                .join("release")
        };
        let versions = manifest.join("versions.toml");

        Ok(Self::Build {
            workspace,
            versions,
            cache,
            out,
        })
    }

    /// Return a short name for this source, for error messages.
    fn origin(&self) -> &'static str {
        match self {
            Self::Explicit(_) => "CAKWE_LIBKRUNFW_BIN",
            Self::Build { .. } => "the Rust driver build",
        }
    }

    /// Load the bytes for this source.
    ///
    /// # Errors
    ///
    /// Each failure returns the `BuildError` variant for that failure.
    fn load(&self, target: &BuildTarget) -> Result<Vec<u8>, BuildError> {
        match self {
            Self::Explicit(path) => {
                // Rebuild when the artifact itself changes, not only when the
                // variable changes. Pointing the variable at a rebuilt
                // libkrunfw must re-bundle it.
                println!("cargo:rerun-if-changed={}", path.display());
                let data = std::fs::read(path).map_err(|source| BuildError::ReadArtifact {
                    path: path.clone(),
                    source,
                })?;
                validate_artifact(&data, path, target)?;
                Ok(data)
            }
            Self::Build {
                workspace,
                versions,
                cache,
                out,
            } => {
                println!("cargo:rerun-if-changed={}", versions.display());
                println!("cargo:rerun-if-changed={}", cache.display());
                println!(
                    "cargo:rerun-if-changed={}",
                    workspace.join("target/libkrunfw/src/tarballs").display()
                );
                let config_dir = cakwe_libkrunfw::driver_dir().join("config");
                for name in ["kernel-x86_64.config", "kernel-aarch64.config"] {
                    println!("cargo:rerun-if-changed={}", config_dir.join(name).display());
                }
                println!("cargo:rerun-if-env-changed=CAKWE_LIBKRUNFW_CACHE");
                println!("cargo:rerun-if-env-changed=JOBS");
                println!("cargo:rerun-if-env-changed=FORCE");
                println!("cargo:rerun-if-changed={}", out.display());

                // Call the published driver crate directly. The driver
                // crate carries its configs and ABI source in its package.
                // The build script passes the pin file and cache paths
                // explicitly so the published crate does not depend on
                // the current directory.
                let driver_target = cakwe_libkrunfw::Target::from_name_or_triple(target.raw)
                    .ok_or_else(|| BuildError::UnsupportedTarget(target.raw.to_owned()))?;
                let args = cakwe_libkrunfw::Args {
                    target: driver_target,
                    out_dir: Some(out.clone()),
                    driver_dir: Some(cakwe_libkrunfw::driver_dir()),
                    libkrunfw_bin: None,
                    jobs: None,
                    force: false,
                    print_spec: false,
                    workspace: Some(workspace.clone()),
                    versions: Some(versions.clone()),
                    cache: Some(cache.clone()),
                };
                cakwe_libkrunfw::run_with_args(args).map_err(|error| {
                    BuildError::DriverRunFailed {
                        target: target.raw.to_owned(),
                        message: error.to_string(),
                    }
                })?;
                let lib = find_installed_library(out)?;
                let data = std::fs::read(&lib).map_err(|source| BuildError::ReadArtifact {
                    path: lib.clone(),
                    source,
                })?;
                validate_artifact(&data, &lib, target)?;
                Ok(data)
            }
        }
    }
}

/// Resolve one path against `base` when it is relative.
#[cfg(feature = "bundle-libkrunfw")]
fn resolve_against(base: &Path, path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

/// Return the one installed libkrunfw library in `dir`.
///
/// # Errors
///
/// Each defect returns `MissingBuiltArtifact` or `AmbiguousBuiltArtifact`.
#[cfg(feature = "bundle-libkrunfw")]
fn find_installed_library(dir: &Path) -> Result<PathBuf, BuildError> {
    let entries =
        std::fs::read_dir(dir).map_err(|_| BuildError::MissingBuiltArtifact(dir.to_path_buf()))?;
    let mut found: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_lib = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("libkrunfw"));
        if is_lib && path.is_file() {
            found.push(path);
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(BuildError::MissingBuiltArtifact(dir.to_path_buf())),
        _ => Err(BuildError::AmbiguousBuiltArtifact {
            dir: dir.to_path_buf(),
            found,
        }),
    }
}

/// A target architecture that the bundled library must match.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(any(
    feature = "bundle-libkrunfw",
    feature = "bundle-qemu",
    feature = "bundle-gvproxy",
    feature = "bundle-agent"
))]
enum Arch {
    X86_64,
    Aarch64,
}

/// The operating system family of one build target.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(any(feature = "bundle-libkrunfw", feature = "bundle-gvproxy"))]
enum TargetOs {
    /// A Windows target.
    Windows,
    /// An Apple target.
    Apple,
    /// A Linux target.
    Linux,
    /// A target outside the known families.
    Other,
}

/// The libkrunfw driver target of one build target.
///
/// The variants match the target matrix in the Rust driver.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "bundle-libkrunfw")]
enum DriverKind {
    /// An x86_64 Linux target.
    LinuxX86_64,
    /// An aarch64 Linux target.
    LinuxAarch64,
    /// An x86_64 Windows target.
    WindowsX86_64,
    /// An aarch64 Windows target.
    WindowsAarch64,
    /// An aarch64 macOS target.
    MacosAarch64,
    /// A target with no driver build.
    Unsupported,
}

#[cfg(feature = "bundle-libkrunfw")]
impl DriverKind {
    /// Return `true` when the driver builds this target.
    fn supported(self) -> bool {
        self != Self::Unsupported
    }
}

/// One parsed build target triple.
///
/// The parse function reads the raw triple once. Later code matches the
/// fields of this value. Later code reads `raw` only for the driver
/// argument and for error text.
#[derive(Clone, Copy)]
#[cfg(any(
    feature = "bundle-libkrunfw",
    feature = "bundle-qemu",
    feature = "bundle-gvproxy",
    feature = "bundle-agent"
))]
struct BuildTarget<'a> {
    /// The raw target triple text.
    raw: &'a str,
    /// The target architecture, when the triple names a known one.
    arch: Option<Arch>,
    /// The operating system family of the triple.
    #[cfg(any(feature = "bundle-libkrunfw", feature = "bundle-gvproxy"))]
    os: TargetOs,
    /// The libkrunfw driver target of the triple.
    #[cfg(feature = "bundle-libkrunfw")]
    driver: DriverKind,
}

#[cfg(any(
    feature = "bundle-libkrunfw",
    feature = "bundle-qemu",
    feature = "bundle-gvproxy",
    feature = "bundle-agent"
))]
impl<'a> BuildTarget<'a> {
    /// Parse one raw target triple.
    fn parse(raw: &'a str) -> Self {
        let arch = if raw.starts_with("x86_64") {
            Some(Arch::X86_64)
        } else if raw.starts_with("aarch64") {
            Some(Arch::Aarch64)
        } else {
            None
        };
        #[cfg(any(feature = "bundle-libkrunfw", feature = "bundle-gvproxy"))]
        let os = if raw.contains("windows") {
            TargetOs::Windows
        } else if raw.contains("apple") {
            TargetOs::Apple
        } else if raw.contains("linux") {
            TargetOs::Linux
        } else {
            TargetOs::Other
        };
        #[cfg(feature = "bundle-libkrunfw")]
        let driver = match raw {
            "x86_64-unknown-linux-gnu" | "x86_64-unknown-linux-musl" => DriverKind::LinuxX86_64,
            "aarch64-unknown-linux-gnu" | "aarch64-unknown-linux-musl" => DriverKind::LinuxAarch64,
            "x86_64-pc-windows-gnu" | "x86_64-pc-windows-msvc" => DriverKind::WindowsX86_64,
            "aarch64-pc-windows-gnu" | "aarch64-pc-windows-msvc" => DriverKind::WindowsAarch64,
            "aarch64-apple-darwin" => DriverKind::MacosAarch64,
            _ => DriverKind::Unsupported,
        };
        Self {
            raw,
            arch,
            #[cfg(any(feature = "bundle-libkrunfw", feature = "bundle-gvproxy"))]
            os,
            #[cfg(feature = "bundle-libkrunfw")]
            driver,
        }
    }

    /// Return the opposite architecture for qemu.
    #[cfg(feature = "bundle-qemu")]
    fn opposite_arch(self) -> Option<&'static str> {
        match self.arch {
            Some(Arch::X86_64) => Some("aarch64"),
            Some(Arch::Aarch64) => Some("x86_64"),
            None => None,
        }
    }
}

/// Return the architecture of `data`.
///
/// The function returns `None` for data with no known architecture.
#[cfg(any(
    feature = "bundle-libkrunfw",
    feature = "bundle-qemu",
    feature = "bundle-gvproxy"
))]
fn artifact_arch(data: &[u8]) -> Option<Arch> {
    if data.len() >= 20 && &data[0..4] == b"\x7fELF" && data[4] == 2 && data[5] == 1 {
        let machine = u16::from_le_bytes([data[18], data[19]]);
        return match machine {
            62 => Some(Arch::X86_64),
            183 => Some(Arch::Aarch64),
            _ => None,
        };
    }
    if data.len() >= 0x40 && &data[0..2] == b"MZ" {
        let pe = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
        if pe + 6 <= data.len() && &data[pe..pe + 4] == b"PE\0\0" {
            let machine = u16::from_le_bytes([data[pe + 4], data[pe + 5]]);
            return match machine {
                0x8664 => Some(Arch::X86_64),
                0xAA64 => Some(Arch::Aarch64),
                _ => None,
            };
        }
    }
    if data.len() >= 8 && data[0..4] == [0xcf, 0xfa, 0xed, 0xfe] {
        let cpu = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        return match cpu {
            0x0100_0007 => Some(Arch::X86_64),
            0x0100_000C => Some(Arch::Aarch64),
            _ => None,
        };
    }
    None
}

/// Validate that one libkrunfw artifact matches the build target.
///
/// # Errors
///
/// Each defect returns `ArtifactMismatch`.
#[cfg(feature = "bundle-libkrunfw")]
fn validate_artifact(data: &[u8], path: &Path, target: &BuildTarget) -> Result<(), BuildError> {
    let Some(expected) = target.arch else {
        return Ok(());
    };
    if artifact_arch(data) == Some(expected) {
        return Ok(());
    }
    Err(BuildError::ArtifactMismatch {
        path: path.to_path_buf(),
        target: target.raw.to_owned(),
    })
}

/// An error from this build script.
#[derive(Debug)]
enum BuildError {
    /// Cargo did not set `OUT_DIR`.
    MissingOutputDirectory,
    /// Cargo did not set `TARGET`.
    #[cfg(any(
        feature = "bundle-libkrunfw",
        feature = "bundle-qemu",
        feature = "bundle-gvproxy",
        feature = "bundle-agent"
    ))]
    MissingTarget,
    /// Cargo did not set `CARGO_MANIFEST_DIR`.
    MissingManifest,
    /// Cargo did not set `CARGO`.
    #[cfg(feature = "bundle-agent")]
    MissingCargo,
    /// The guest agent source build needs a Linux build host.
    #[cfg(feature = "bundle-agent")]
    AgentNeedsLinuxHost,
    /// The guest agent build does not support this target.
    #[cfg(feature = "bundle-agent")]
    UnsupportedAgentTarget(String),
    /// The nested guest agent build stopped with an error.
    #[cfg(feature = "bundle-agent")]
    AgentBuildFailed {
        /// The GNU target of the agent build.
        target: String,
    },
    /// A required tool is not available.
    #[cfg(feature = "bundle-agent")]
    MissingTool {
        /// The tool name that the build needs.
        tool: String,
        /// The apt package that provides the tool.
        package: String,
    },
    /// The clang wrapper script cannot be written.
    #[cfg(feature = "bundle-agent")]
    WriteWrapper {
        /// The wrapper script path.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// The nested agent build command did not run.
    #[cfg(feature = "bundle-agent")]
    RunAgentBuild {
        /// The command error.
        source: std::io::Error,
    },
    /// The guest agent source cannot be read or copied.
    #[cfg(feature = "bundle-agent")]
    AgentSourceIo {
        /// The source or copy path.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// No source build exists for this target.
    #[cfg(feature = "bundle-libkrunfw")]
    UnsupportedTarget(String),
    /// A libkrunfw file does not match the target architecture.
    #[cfg(feature = "bundle-libkrunfw")]
    ArtifactMismatch {
        /// The file that does not match.
        path: PathBuf,
        /// The build target triple.
        target: String,
    },
    /// A qemu file does not match the target architecture.
    #[cfg(feature = "bundle-qemu")]
    QemuArtifactMismatch {
        /// The file that does not match.
        path: PathBuf,
        /// The build target triple.
        target: String,
    },
    /// The qemu file is not statically linked.
    #[cfg(feature = "bundle-qemu")]
    QemuNotStatic(PathBuf),
    /// The selected qemu source gave no bytes.
    #[cfg(feature = "bundle-qemu")]
    EmptyQemu(PathBuf),
    /// A gvproxy file does not match the target architecture.
    #[cfg(feature = "bundle-gvproxy")]
    GvproxyArtifactMismatch {
        /// The file that does not match.
        path: PathBuf,
        /// The build target triple.
        target: String,
    },
    /// The selected gvproxy source gave no bytes.
    #[cfg(feature = "bundle-gvproxy")]
    EmptyGvproxy(PathBuf),
    /// A build artifact cannot be read.
    ReadArtifact {
        /// The file that cannot be read.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// The selected libkrunfw source gave no bytes.
    #[cfg(feature = "bundle-libkrunfw")]
    EmptyArtifact(String),
    /// A payload source or cache failed.
    Payload(Box<payload::build::BuildError>),
    /// The driver crate exited unsuccessfully.
    #[cfg(feature = "bundle-libkrunfw")]
    DriverRunFailed {
        /// The build target triple.
        target: String,
        /// The driver error message.
        message: String,
    },
    /// The driver build did not leave the expected library.
    #[cfg(feature = "bundle-libkrunfw")]
    MissingBuiltArtifact(PathBuf),
    /// The driver build left more than one candidate library.
    #[cfg(feature = "bundle-libkrunfw")]
    AmbiguousBuiltArtifact {
        /// The directory that holds the candidates.
        dir: PathBuf,
        /// Every candidate file that the build left behind.
        found: Vec<PathBuf>,
    },
    /// The bundled copy cannot be written into `OUT_DIR`.
    CopyToOutputDirectory(std::io::Error),
    /// The generated data file cannot be written.
    WriteGenerated(std::io::Error),
    /// The vendored protobuf compiler has no binary for this host.
    MissingProtoc(protoc_bin_vendored::Error),
    /// The protobuf code generator failed.
    ProtobufCodegen(std::io::Error),
    /// The shared pin file has no value for one required key.
    MissingVersionValue(String),
    /// One line in the shared pin file is outside the subset.
    InvalidVersionLine(usize),
    /// One license pin is invalid.
    InvalidLicense(LicenseError),
    /// The shared pin parser returned an error variant this build does not know.
    UnknownVersionsError,
    /// The Rust driver build wrote no kernel version.
    #[cfg(feature = "bundle-libkrunfw")]
    MissingKernelVersion {
        /// The kernel version file.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// The bundled kernel payload cannot be loaded or verified.
    #[cfg(feature = "bundle-kernel")]
    BundledKernel(cakwe_libkrunfw::BundledKernelError),
    /// The bundled kernel payload cannot be decompressed.
    #[cfg(feature = "bundle-kernel")]
    BundledKernelDecompress(std::io::Error),
    /// The bundle-kernel feature is enabled but the build has no kernel payload.
    #[cfg(feature = "bundle-kernel")]
    BundledKernelUnavailable,
}

impl From<payload::build::BuildError> for BuildError {
    fn from(error: payload::build::BuildError) -> Self {
        Self::Payload(Box::new(error))
    }
}

impl From<LicenseError> for BuildError {
    fn from(error: LicenseError) -> Self {
        Self::InvalidLicense(error)
    }
}

impl From<cakwe_versions::VersionsError> for BuildError {
    fn from(error: cakwe_versions::VersionsError) -> Self {
        match error {
            cakwe_versions::VersionsError::MissingVersionValue { name } => {
                Self::MissingVersionValue(name)
            }
            cakwe_versions::VersionsError::InvalidVersionLine { line } => {
                Self::InvalidVersionLine(line)
            }
            cakwe_versions::VersionsError::Read { path, source } => {
                Self::ReadArtifact { path, source }
            }
            _ => Self::UnknownVersionsError,
        }
    }
}

impl fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOutputDirectory => formatter.write_str("cargo did not set `OUT_DIR`."),
            #[cfg(any(
                feature = "bundle-libkrunfw",
                feature = "bundle-qemu",
                feature = "bundle-gvproxy",
                feature = "bundle-agent"
            ))]
            Self::MissingTarget => formatter.write_str("cargo did not set `TARGET`."),
            Self::MissingManifest => formatter.write_str("cargo did not set `CARGO_MANIFEST_DIR`."),
            #[cfg(feature = "bundle-agent")]
            Self::MissingCargo => formatter.write_str("cargo did not set `CARGO`."),
            #[cfg(feature = "bundle-agent")]
            Self::AgentNeedsLinuxHost => formatter.write_str(
                "the guest agent needs a Linux build host. \
                 Run the build on a Linux host or set CAKWE_AGENT_BIN to a static agent binary.",
            ),
            #[cfg(feature = "bundle-agent")]
            Self::UnsupportedAgentTarget(target) => write!(
                formatter,
                "the guest agent build does not support `{target}`. \
                 Build for x86_64-unknown-linux-gnu or aarch64-unknown-linux-gnu, \
                 or set CAKWE_AGENT_BIN to a static agent binary."
            ),
            #[cfg(feature = "bundle-agent")]
            Self::AgentBuildFailed { target } => write!(
                formatter,
                "the guest agent did not build for `{target}`. \
                 Install the target with `rustup target add {target}`, \
                 or set CAKWE_AGENT_BIN to a static agent binary."
            ),
            #[cfg(feature = "bundle-agent")]
            Self::MissingTool { tool, package } => write!(
                formatter,
                "the guest agent build cannot find the required tool `{tool}`. \
                 Install the `{package}` apt package or set CAKWE_AGENT_BIN to a static agent binary."
            ),
            #[cfg(feature = "bundle-agent")]
            Self::WriteWrapper { path, source } => write!(
                formatter,
                "the build cannot write the clang wrapper script at `{}`: {source}. \
                 Check the `OUT_DIR` path and permissions.",
                path.display()
            ),
            #[cfg(feature = "bundle-agent")]
            Self::RunAgentBuild { source } => write!(
                formatter,
                "the build cannot run the guest agent build command: {source}."
            ),
            #[cfg(feature = "bundle-agent")]
            Self::AgentSourceIo { path, source } => write!(
                formatter,
                "the build cannot prepare the guest agent source at `{}`: {source}. \
                 Check the path and permissions.",
                path.display()
            ),
            #[cfg(feature = "bundle-libkrunfw")]
            Self::UnsupportedTarget(target) => write!(
                formatter,
                "the build cannot compile libkrunfw from source for `{target}`. \
                 Set CAKWE_LIBKRUNFW_BIN to a libkrunfw library for this target."
            ),
            #[cfg(feature = "bundle-libkrunfw")]
            Self::ArtifactMismatch { path, target } => write!(
                formatter,
                "`{}` is not a libkrunfw library for `{target}`. \
                 Set CAKWE_LIBKRUNFW_BIN to a library that matches the target.",
                path.display()
            ),
            #[cfg(feature = "bundle-qemu")]
            Self::QemuArtifactMismatch { path, target } => write!(
                formatter,
                "`{}` is not a qemu-user binary for `{target}`. \
                 Set CAKWE_QEMU_<TARGET>_BIN to a binary that matches the build target.",
                path.display()
            ),
            #[cfg(feature = "bundle-qemu")]
            Self::QemuNotStatic(path) => write!(
                formatter,
                "`{}` has a dynamic loader. \
                 Point the qemu build variable at a statically linked qemu-user binary.",
                path.display()
            ),
            #[cfg(feature = "bundle-qemu")]
            Self::EmptyQemu(path) => write!(
                formatter,
                "`{}` gave no bytes. Point the qemu build variable at a static \
                 qemu-user binary.",
                path.display()
            ),
            #[cfg(feature = "bundle-gvproxy")]
            Self::GvproxyArtifactMismatch { path, target } => write!(
                formatter,
                "`{}` is not a gvproxy binary for `{target}`. \
                 Set CAKWE_GVPROXY_BIN to a binary that matches the build target.",
                path.display()
            ),
            #[cfg(feature = "bundle-gvproxy")]
            Self::EmptyGvproxy(path) => write!(
                formatter,
                "`{}` gave no bytes. Point CAKWE_GVPROXY_BIN at a gvproxy binary.",
                path.display()
            ),
            Self::ReadArtifact { path, source } => {
                write!(
                    formatter,
                    "the build cannot read `{}`: {source}. \
                     Check the file path and permissions.",
                    path.display()
                )
            }
            #[cfg(feature = "bundle-libkrunfw")]
            Self::EmptyArtifact(origin) => write!(
                formatter,
                "the libkrunfw source {origin} gave no bytes. \
                 Point CAKWE_LIBKRUNFW_BIN at an ABI 6 libkrunfw shared library for this target."
            ),
            #[cfg(feature = "bundle-libkrunfw")]
            Self::DriverRunFailed { target, message } => write!(
                formatter,
                "the libkrunfw driver for `{target}` failed: {}. \
                 Set CAKWE_LIBKRUNFW_BIN to a libkrunfw library instead.",
                message.trim_end_matches('.')
            ),
            #[cfg(feature = "bundle-libkrunfw")]
            Self::MissingBuiltArtifact(path) => write!(
                formatter,
                "the libkrunfw source build did not install a library in `{}`. \
                 Set CAKWE_LIBKRUNFW_BIN to a libkrunfw library instead.",
                path.display()
            ),
            #[cfg(feature = "bundle-libkrunfw")]
            Self::AmbiguousBuiltArtifact { dir, found } => {
                let names: Vec<String> = found
                    .iter()
                    .map(|path| {
                        path.file_name().map_or_else(
                            || format!("`{}`", path.display()),
                            |name| format!("`{}`", name.to_string_lossy()),
                        )
                    })
                    .collect();
                write!(
                    formatter,
                    "the libkrunfw source build left {} candidate libraries in `{}` ({}). \
                     Remove the stale files.",
                    found.len(),
                    dir.display(),
                    names.join(", ")
                )
            }
            Self::Payload(error) => write!(formatter, "{error}"),
            Self::CopyToOutputDirectory(source) => {
                write!(
                    formatter,
                    "the build cannot copy a bundled payload into `OUT_DIR`: {source}. \
                     Check the `OUT_DIR` path and permissions."
                )
            }
            Self::WriteGenerated(source) => {
                write!(
                    formatter,
                    "the build cannot write a generated data file: {source}. \
                     Check the `OUT_DIR` path and permissions."
                )
            }
            Self::MissingProtoc(error) => write!(
                formatter,
                "the vendored protoc has no binary for this host: {error}. \
                 Install protoc and set PROTOC."
            ),
            Self::ProtobufCodegen(source) => write!(
                formatter,
                "the build cannot generate the gRPC types from `proto/cakwe.proto`: {source}. \
                 Check the schema and the protoc install."
            ),
            Self::MissingVersionValue(name) => {
                cakwe_versions::write_missing_value_message(formatter, name)
            }
            Self::InvalidVersionLine(line) => {
                cakwe_versions::write_invalid_line_message(formatter, *line)
            }
            Self::InvalidLicense(error) => write!(formatter, "{error}"),
            Self::UnknownVersionsError => formatter.write_str(
                "the shared pin parser returned an unknown error. \
                 Update `cakwe` and `cakwe-versions` together.",
            ),
            #[cfg(feature = "bundle-libkrunfw")]
            Self::MissingKernelVersion { path, source } => write!(
                formatter,
                "the libkrunfw source build did not write `{}`: {source}. \
                 Run the Rust driver build again.",
                path.display()
            ),
            #[cfg(feature = "bundle-kernel")]
            Self::BundledKernel(error) => write!(formatter, "{error}"),
            #[cfg(feature = "bundle-kernel")]
            Self::BundledKernelDecompress(source) => write!(
                formatter,
                "the bundled kernel payload cannot be decompressed: {source}."
            ),
            #[cfg(feature = "bundle-kernel")]
            Self::BundledKernelUnavailable => formatter.write_str(
                "the build has no bundled kernel payload for the `bundle-kernel` feature. \
                 Build the CLI with the `bundle-kernel` feature outside a docs build.",
            ),
        }
    }
}

impl std::error::Error for BuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ReadArtifact { source, .. }
            | Self::CopyToOutputDirectory(source)
            | Self::WriteGenerated(source)
            | Self::ProtobufCodegen(source) => Some(source),
            Self::MissingProtoc(error) => Some(error),
            #[cfg(feature = "bundle-agent")]
            Self::WriteWrapper { source, .. }
            | Self::RunAgentBuild { source }
            | Self::AgentSourceIo { source, .. } => Some(source),
            #[cfg(feature = "bundle-libkrunfw")]
            Self::MissingKernelVersion { source, .. } => Some(source),
            Self::Payload(error) => Some(error.as_ref()),
            Self::InvalidLicense(error) => Some(error),
            #[cfg(feature = "bundle-kernel")]
            Self::BundledKernel(error) => Some(error),
            #[cfg(feature = "bundle-kernel")]
            Self::BundledKernelDecompress(source) => Some(source),
            _ => None,
        }
    }
}
