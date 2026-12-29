//! Build the optional bundled guest kernel payload.
//!
//! The script does nothing when the `bundle-kernel` feature is off.
//! With the feature on, the script builds the pinned kernel with explicit flags.
//! The script writes the payload and its manifest under `OUT_DIR`.
//! The script skips the build on `DOCS_RS` and writes an unavailable manifest.
//!
//! The `BuildError` type is private to this build script.
//! Cargo does not run tests for a build script, so this type has no unit tests.
//! The `main` function prints each error message once and then exits.
//! A message states one problem.
//! A message can state one imperative fix.
//! A fix sentence ends with a period.
//! A problem-only message carries no trailing period.
//! A wrapped error keeps the message of the wrapped error.
//! The Cargo-owned environment errors state the problem only.
//! The reader cannot set the Cargo-owned variables.
//! This is the documented build-script exception to the layer message form.

#[path = "src/bundle_format.rs"]
#[allow(dead_code)]
mod bundle_format;
#[path = "src/config.rs"]
#[allow(dead_code)]
mod config;
#[path = "src/fsutil.rs"]
#[allow(dead_code)]
mod fsutil;
#[path = "src/kernel_build.rs"]
#[allow(dead_code)]
mod kernel_build;
#[path = "src/kernel_cache.rs"]
#[allow(dead_code)]
mod kernel_cache;
#[path = "src/kernel_config.rs"]
#[allow(dead_code)]
mod kernel_config;
#[path = "src/target.rs"]
#[allow(dead_code)]
mod target;

use cakwe_clang::fsutil::{FsError, path_exists, read_file_limited, sha256_file_hex, write_atomic};
use cakwe_clang::{
    ClangBuilder, DownloaderBuilder, DownloaderError, ExecError, LlvmTools, run_env_cleared,
};
use std::env;
use std::path::{Path, PathBuf};
use target::{KERNEL_DIR, KERNEL_TARBALL, Target};

/// The largest kernel seed config file the build script reads, in bytes.
const MAX_SEED_CONFIG_BYTES: u64 = 1 << 20;

/// The largest kernel release file the build script reads, in bytes.
const MAX_KERNEL_RELEASE_BYTES: u64 = 4096;

/// The zstd compression level for the bundled kernel payload.
const PAYLOAD_COMPRESSION_LEVEL: i32 = 19;

/// The environment variable that names an explicit pin file.
const VERSIONS_ENV: &str = "CAKWE_LIBKRUNFW_VERSIONS";
/// The pin file packaged inside this crate.
const PACKAGED_VERSIONS_FILE: &str = "versions.toml";

/// One error of the bundled kernel build script.
#[derive(Debug, thiserror::Error)]
enum BuildError {
    /// Cargo did not set `OUT_DIR`.
    #[error("cargo did not set `OUT_DIR`")]
    MissingOutDir,
    /// Cargo did not set `CARGO_MANIFEST_DIR`.
    #[error("cargo did not set `CARGO_MANIFEST_DIR`")]
    MissingManifestDir,
    /// Cargo did not set `TARGET`.
    #[error("cargo did not set `TARGET`")]
    MissingTarget,
    /// The Cargo target is outside the libkrunfw target matrix.
    #[error(
        "the build cannot map the cargo target `{target}`. Add the target to the config matrix."
    )]
    UnknownTarget {
        /// The Cargo target triple text.
        target: String,
    },
    /// The `CAKWE_LIBKRUNFW_VERSIONS` value is empty.
    #[error(
        "the `CAKWE_LIBKRUNFW_VERSIONS` value is empty. \
         Set it to a pin file path or unset it."
    )]
    EmptyVersionsEnvironment,
    /// The pin file named by the environment does not exist.
    #[error(
        "the pin file `{path}` named by `CAKWE_LIBKRUNFW_VERSIONS` does not exist. \
         Set `CAKWE_LIBKRUNFW_VERSIONS` to a readable pin file."
    )]
    MissingEnvironmentVersions {
        /// The pin file path.
        path: PathBuf,
    },
    /// The packaged pin file does not exist.
    #[error(
        "the packaged pin file `{path}` does not exist. \
         Restore the packaged `versions.toml` or set `CAKWE_LIBKRUNFW_VERSIONS`."
    )]
    MissingPackagedVersions {
        /// The pin file path.
        path: PathBuf,
    },
    /// The built kernel image is missing after Kbuild.
    #[error("the kernel image `{path}` does not exist after Kbuild")]
    MissingKernelImage {
        /// The expected kernel image path.
        path: PathBuf,
    },
    /// The built kernel tree has no kernel release text.
    #[error("the build cannot read the kernel release from `{path}`. Run the build again.")]
    MissingKernelVersion {
        /// The utsrelease file path.
        path: PathBuf,
    },
    /// The built kernel image holds no bytes.
    #[error("the kernel image `{path}` holds no bytes")]
    EmptyKernelImage {
        /// The empty kernel image path.
        path: PathBuf,
    },
    /// Kbuild did not write the auto configuration file.
    #[error("kbuild did not write `{path}`")]
    MissingAutoConf {
        /// The auto configuration file path.
        path: PathBuf,
    },
    /// The built kernel image does not match the target config pin.
    #[error("the kernel image sha256 is `{actual}` but the pin is `{expected}`")]
    KernelImageMismatch {
        /// The built kernel image SHA-256 value.
        actual: String,
        /// The pinned SHA-256 value.
        expected: String,
    },
    /// The built kernel image cannot be compressed.
    #[error("the kernel image `{path}` cannot be compressed: {source}")]
    CompressKernelImage {
        /// The kernel image path.
        path: PathBuf,
        /// The zstd error.
        source: std::io::Error,
    },
    /// The merged config failed.
    #[error(transparent)]
    Config(#[from] config::ConfigError),
    /// A clang or tool resolution failed.
    #[error(transparent)]
    Clang(#[from] cakwe_clang::ClangError),
    /// A source download failed.
    #[error(transparent)]
    Downloader(#[from] DownloaderError),
    /// A command failed.
    #[error(transparent)]
    Exec(#[from] ExecError),
    /// A file system step failed.
    #[error(transparent)]
    Fs(#[from] FsError),
    /// The kernel config editor failed.
    #[error(transparent)]
    KernelConfig(#[from] kernel_config::KernelConfigError),
}

/// Run the build script.
fn main() {
    if env::var_os("CARGO_FEATURE_BUNDLE_KERNEL").is_none() {
        return;
    }
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

/// Build the payload or write the unavailable manifest on `DOCS_RS`.
fn run() -> Result<(), BuildError> {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").ok_or(BuildError::MissingManifestDir)?);
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").ok_or(BuildError::MissingOutDir)?);
    emit_directives();
    if env::var_os("DOCS_RS").is_some() {
        write_atomic(&out_dir.join("kernel-payload.bin"), b"")?;
        write_manifest(&out_dir, false, "", "", "")?;
        return Ok(());
    }

    let target_text = env::var("TARGET").map_err(|_| BuildError::MissingTarget)?;
    let target = Target::from_triple(&target_text).ok_or_else(|| BuildError::UnknownTarget {
        target: target_text.clone(),
    })?;
    let versions_path = resolve_versions_path(&manifest_dir)?;
    let config_path = config::config_path(&manifest_dir, target);
    println!("cargo:rerun-if-changed={}", config_path.display());
    println!("cargo:rerun-if-changed={}", versions_path.display());
    let config = config::load_config(&manifest_dir, &versions_path, target)?;

    let clang = ClangBuilder::new()
        .target(target.clang_target())
        .resolve()?;
    let tools = LlvmTools::resolve()?;
    let downloader = DownloaderBuilder::new().build()?;

    let seed_path = config::seed_config_path(&manifest_dir, &config.kernel.seed_config);
    let config_hash = sha256_file_hex(&seed_path)?;
    let cache_root = resolve_cache_root(&manifest_dir, &out_dir);
    let _lock = kernel_cache::lock_cache(&cache_root)?;
    let kernel_cache_dir = kernel_cache::dir(&cache_root, target);
    create_dir_all(&kernel_cache_dir)?;
    let kernel_stamp_path = kernel_cache_dir.join(kernel_cache::KERNEL_STAMP_FILE);
    let kernel_artifact = kernel_cache_dir.join(kernel_cache::KERNEL_IMAGE_FILE);
    let kernel_version_cache = kernel_cache_dir.join(kernel_cache::KERNEL_VERSION_FILE);
    let kernel_stamp = kernel_cache::stamp(
        &manifest_dir,
        &kernel_cache::stamp_parts(
            &config_hash,
            &config.pins,
            target,
            &config.kernel,
            clang.version(),
            tools.ld_version(),
        )?,
    )?;

    let actual_sha =
        match kernel_cache::cached_kernel(&kernel_stamp_path, &kernel_stamp, &kernel_artifact) {
            Some(sha) => {
                eprintln!(
                    "The build reuses the cached kernel image: {}",
                    kernel_artifact.display()
                );
                validate_expected_kernel_image(&config, clang.version(), tools.ld_version(), &sha)?;
                if kernel_cache::read_version(&kernel_version_cache).is_none() {
                    kernel_cache::write_version(
                        &kernel_version_cache,
                        &config.pins.kernel_version,
                    )?;
                }
                sha
            }
            None => {
                kernel_build::require_build_tools()?;
                let work_dir = out_dir.join("bundle-kernel");
                let src_dir = work_dir.join("src");
                let log_dir = work_dir.join("out");
                create_dir_all(&src_dir)?;
                create_dir_all(&log_dir)?;
                let kbuild_env = kernel_build::environment();

                let tarball = src_dir.join(KERNEL_TARBALL);
                let kernel_url = config::kernel_tarball_url(&config.pins.kernel_version);
                downloader.ensure_tarball(&tarball, &kernel_url, &config.pins.kernel_sha256)?;

                let kernel_dir = src_dir.join(KERNEL_DIR);
                if path_exists(&kernel_dir) {
                    std::fs::remove_dir_all(&kernel_dir).map_err(|source| FsError::WriteFile {
                        path: kernel_dir.clone(),
                        source,
                    })?;
                }
                let env_refs = env_refs(&kbuild_env);
                let tarball_text = tarball.display().to_string();
                let src_text = src_dir.display().to_string();
                run_env_cleared(
                    &[
                        "tar",
                        "--no-same-owner",
                        "-xf",
                        &tarball_text,
                        "-C",
                        &src_text,
                    ],
                    &env_refs,
                )?;
                let archive_dir = src_dir.join(format!("linux-{}", config.pins.kernel_version));
                if archive_dir != kernel_dir {
                    std::fs::rename(&archive_dir, &kernel_dir).map_err(|source| {
                        FsError::WriteFile {
                            path: kernel_dir.clone(),
                            source,
                        }
                    })?;
                }

                let seed_data = read_file_limited(&seed_path, MAX_SEED_CONFIG_BYTES)?;
                let dot_config = kernel_dir.join(".config");
                write_atomic(&dot_config, &seed_data)?;
                let changes = config.kernel.changes();
                kernel_config::apply(&dot_config, &changes)?;

                let settings = kernel_build::KbuildSettings {
                    arch: &config.kernel.arch,
                    cross_compile: &config.kernel.cross_compile,
                    jobs: kernel_build::default_jobs(),
                    clang_program: clang.program(),
                    tools: &tools,
                };
                let olddef_args = kernel_build::olddefconfig_args(&settings, &kernel_dir);
                kernel_build::run_build_step(
                    &olddef_args,
                    &log_dir.join("olddefconfig.log"),
                    &kbuild_env,
                )?;
                kernel_config::apply(&dot_config, &changes)?;
                let make_args = kernel_build::make_args(&settings, &kernel_dir);
                kernel_build::run_build_step(
                    &make_args,
                    &log_dir.join("kernel-build.log"),
                    &kbuild_env,
                )?;

                let auto_conf = kernel_dir.join("include/config/auto.conf");
                if !path_exists(&auto_conf) {
                    return Err(BuildError::MissingAutoConf { path: auto_conf });
                }
                kernel_config::verify(&auto_conf, &changes)?;

                let built_image = kernel_dir.join(&config.bundle.input);
                if !path_exists(&built_image) {
                    return Err(BuildError::MissingKernelImage { path: built_image });
                }
                let metadata =
                    std::fs::metadata(&built_image).map_err(|source| FsError::ReadFile {
                        path: built_image.clone(),
                        source,
                    })?;
                if !metadata.is_file() || metadata.len() == 0 {
                    return Err(BuildError::EmptyKernelImage { path: built_image });
                }
                let utsrelease = kernel_dir.join("include/generated/utsrelease.h");
                let release_data = read_file_limited(&utsrelease, MAX_KERNEL_RELEASE_BYTES)?;
                let release_text = String::from_utf8_lossy(&release_data);
                let kernel_version =
                    kernel_cache::parse_kernel_release(&release_text).ok_or_else(|| {
                        BuildError::MissingKernelVersion {
                            path: utsrelease.clone(),
                        }
                    })?;
                std::fs::copy(&built_image, &kernel_artifact).map_err(|source| {
                    FsError::WriteFile {
                        path: kernel_artifact.clone(),
                        source,
                    }
                })?;
                let sha = sha256_file_hex(&kernel_artifact)?;
                validate_expected_kernel_image(&config, clang.version(), tools.ld_version(), &sha)?;
                kernel_cache::write_version(&kernel_version_cache, &kernel_version)?;
                kernel_cache::write_stamp(&kernel_stamp_path, &kernel_stamp, &sha)?;
                sha
            }
        };

    let metadata = std::fs::metadata(&kernel_artifact).map_err(|source| FsError::ReadFile {
        path: kernel_artifact.clone(),
        source,
    })?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(BuildError::EmptyKernelImage {
            path: kernel_artifact,
        });
    }
    let raw_image = std::fs::read(&kernel_artifact).map_err(|source| FsError::ReadFile {
        path: kernel_artifact.clone(),
        source,
    })?;
    let compressed =
        zstd::bulk::compress(&raw_image, PAYLOAD_COMPRESSION_LEVEL).map_err(|source| {
            BuildError::CompressKernelImage {
                path: kernel_artifact.clone(),
                source,
            }
        })?;
    write_atomic(&out_dir.join("kernel-payload.bin"), &compressed)?;
    write_manifest(
        &out_dir,
        true,
        &config.pins.kernel_version,
        &actual_sha,
        config.pins.kernel_license.raw(),
    )?;
    Ok(())
}

/// Validate one kernel image hash against the expected hash.
///
/// The function passes for a match and with no expected hash.
///
/// # Errors
///
/// The function returns `KernelImageMismatch` for a mismatch.
fn validate_expected_kernel_image(
    config: &config::Config,
    clang_version: &str,
    lld_version: &str,
    actual_sha: &str,
) -> Result<(), BuildError> {
    if let Some(warning) = kernel_build::expected_kernel_image_warning(
        actual_sha,
        config.expected.kernel_image_sha256.as_deref(),
        config.expected.clang_version.as_deref(),
        config.expected.lld_version.as_deref(),
        clang_version,
        lld_version,
    ) {
        eprintln!("{warning}");
        return Err(BuildError::KernelImageMismatch {
            actual: actual_sha.to_owned(),
            expected: config
                .expected
                .kernel_image_sha256
                .clone()
                .unwrap_or_default(),
        });
    }
    Ok(())
}

/// Resolve the shared kernel cache root.
///
/// The function reads `CAKWE_LIBKRUNFW_CACHE` first.
/// A relative value resolves against the workspace root.
/// Without a workspace a relative value resolves against `manifest_dir`.
/// Without the variable the function uses `target/libkrunfw` in a checkout.
/// Without the variable the function uses `out_dir/libkrunfw-cache` outside a
/// checkout.
fn resolve_cache_root(manifest_dir: &Path, out_dir: &Path) -> PathBuf {
    if let Some(value) = env::var_os("CAKWE_LIBKRUNFW_CACHE").filter(|value| !value.is_empty()) {
        let path = PathBuf::from(value);
        if path.is_absolute() {
            return path;
        }
        let base = workspace_root(manifest_dir).unwrap_or_else(|| manifest_dir.to_path_buf());
        return base.join(path);
    }
    match workspace_root(manifest_dir) {
        Some(root) => root.join("target/libkrunfw"),
        None => out_dir.join("libkrunfw-cache"),
    }
}

/// Return the workspace root for the conventional driver location.
fn workspace_root(manifest_dir: &Path) -> Option<PathBuf> {
    if manifest_dir.file_name()? != "cakwe-libkrunfw" {
        return None;
    }
    let crates_dir = manifest_dir.parent()?;
    if crates_dir.file_name()? != "crates" {
        return None;
    }
    crates_dir.parent().map(Path::to_path_buf)
}

/// Emit the build script input change directives.
fn emit_directives() {
    for file in [
        "build.rs",
        "config/kernel-x86_64.config",
        "config/kernel-aarch64.config",
        "src/bundle_format.rs",
        "src/builder.rs",
        "src/config.rs",
        "src/fsutil.rs",
        "src/kernel.rs",
        "src/kernel_build.rs",
        "src/kernel_cache.rs",
        "src/kernel_config.rs",
        "src/target.rs",
        "../cakwe-clang/src/exec.rs",
        "../cakwe-clang/src/downloader.rs",
        "../cakwe-clang/src/fsutil.rs",
        "../cakwe-clang/src/clang.rs",
    ] {
        println!("cargo:rerun-if-changed={file}");
    }
    for variable in [
        "DOCS_RS",
        "TARGET",
        "CAKWE_LIBKRUNFW_VERSIONS",
        "CAKWE_LIBKRUNFW_CACHE",
        "PATH",
        "PKG_CONFIG_PATH",
        "LD_LIBRARY_PATH",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
}

/// Resolve the pin file from the environment or the packaged crate file.
///
/// A relative environment path resolves against `manifest_dir`.
/// The function returns `EmptyVersionsEnvironment` for an empty value.
/// The function returns `MissingEnvironmentVersions` for a missing named file.
/// The function returns `MissingPackagedVersions` for a missing packaged file.
fn resolve_versions_path(manifest_dir: &Path) -> Result<PathBuf, BuildError> {
    if let Some(value) = env::var_os(VERSIONS_ENV) {
        if value.is_empty() {
            return Err(BuildError::EmptyVersionsEnvironment);
        }
        let path = PathBuf::from(value);
        let path = if path.is_absolute() {
            path
        } else {
            manifest_dir.join(path)
        };
        if !path.is_file() {
            return Err(BuildError::MissingEnvironmentVersions { path });
        }
        return Ok(path);
    }
    let path = manifest_dir.join(PACKAGED_VERSIONS_FILE);
    if !path.is_file() {
        return Err(BuildError::MissingPackagedVersions { path });
    }
    Ok(path)
}

/// Write the generated manifest for the bundled payload.
fn write_manifest(
    out_dir: &Path,
    available: bool,
    version: &str,
    sha256: &str,
    license: &str,
) -> Result<(), BuildError> {
    let text = format!(
        "pub(super) const AVAILABLE: bool = {available};\n\
         pub(super) const VERSION: &str = {version:?};\n\
         pub(super) const SHA256: &str = {sha256:?};\n\
         pub(super) const LICENSE: &str = {license:?};\n"
    );
    write_atomic(&out_dir.join("kernel_payload.rs"), text.as_bytes())?;
    Ok(())
}

/// Return borrowed key and value pairs for one env allowlist.
fn env_refs(env: &[(String, String)]) -> Vec<(&str, &str)> {
    env.iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect()
}

/// Create a directory and its parents.
fn create_dir_all(path: &Path) -> Result<(), FsError> {
    std::fs::create_dir_all(path).map_err(|source| FsError::CreateDir {
        path: path.to_path_buf(),
        source,
    })
}
