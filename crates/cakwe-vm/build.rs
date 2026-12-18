//! Validate the host for the VM layer.
//!
//! The supported hosts are Unix: KVM on Linux and HVF on macOS. The x86_64
//! Windows GNU target is tested. The VM boots under WHP on x86_64 and runs
//! steps. The `windows-msvc` targets are unsupported. They have never been
//! built. Whether libkrunfw works there is unknown.
//! Musl hosts build with
//! a warning: the default musl target is static, and static musl cannot load
//! libkrunfw with `dlopen`. AArch64 Linux is tested. The VM starts and
//! the guest control server answers. No platform state stops the build.
//! Every non-tested state warns and proceeds.
//!
//! libkrunfw itself is not built or embedded here. The `cakwe` CLI owns the
//! libkrunfw build and embedding. This crate loads the system library by
//! soname, or a directory that the application sets at runtime.
//!
//! The script also builds the guest agent for the GNU target of the host
//! architecture as a static binary and embeds it in this crate. The worker applies
//! the agent bytes as the guest init. `cakwe-core` reuses
//! the same bytes for the agent layer in every base image. Set
//! `CAKWE_AGENT_BIN` to a static binary to skip the nested build. A
//! docs.rs build without `CAKWE_AGENT_BIN` embeds an empty file.

use std::env;
use std::fmt;
use std::path::PathBuf;
use std::process::Command;

/// The known state of one target platform.
///
/// Each variant carries the note text for its row of the platform mapping.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlatformState {
    /// The VM path was exercised successfully.
    Tested(&'static str),
    /// A library exists, but runtime support is not validated.
    Experimental(&'static str),
    /// A known runtime limitation. The build warns and proceeds.
    Blocked(&'static str),
    /// No source build or runtime support is defined.
    Unsupported(&'static str),
}

impl PlatformState {
    /// Return the stable status name used in build output.
    fn label(self) -> &'static str {
        match self {
            Self::Tested(_) => "tested",
            Self::Experimental(_) => "experimental",
            Self::Blocked(_) => "blocked",
            Self::Unsupported(_) => "unsupported",
        }
    }

    /// Return the note text for this state.
    fn note(self) -> &'static str {
        match self {
            Self::Tested(note)
            | Self::Experimental(note)
            | Self::Blocked(note)
            | Self::Unsupported(note) => note,
        }
    }
}

/// Return the known status for `target`.
///
/// The function parses the target once. The returned state carries the
/// note text for the matched row.
fn platform_state(target: &str) -> PlatformState {
    if target.contains("musl") {
        PlatformState::Blocked("static musl cannot load libkrunfw at runtime")
    } else if target.contains("windows") && target.contains("msvc") {
        PlatformState::Unsupported("libkrunfw use on windows-msvc is unproven")
    } else if target.starts_with("x86_64-unknown-linux")
        || target.starts_with("aarch64-unknown-linux")
    {
        PlatformState::Tested("VM boot verified")
    } else if target == "aarch64-apple-darwin" {
        PlatformState::Experimental("no successful build or runtime test yet")
    } else if target == "x86_64-pc-windows-gnu" {
        PlatformState::Tested("VM boots under WHP on x86_64 and runs steps (gnu target)")
    } else if target.contains("windows") {
        PlatformState::Experimental("runtime untested")
    } else if target.contains("msvc") {
        PlatformState::Unsupported("libkrunfw use on windows-msvc is unproven")
    } else {
        PlatformState::Unsupported("no source build or runtime support")
    }
}

fn main() {
    if let Err(error) = try_main() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn try_main() -> Result<(), BuildError> {
    println!("cargo:rerun-if-changed=build.rs");

    let target = env::var("TARGET").map_err(|_| BuildError::MissingTarget)?;
    let state = platform_state(&target);
    if !matches!(state, PlatformState::Tested(_)) {
        println!(
            "cargo:warning=libkrunfw platform {target}: {} ({})",
            state.label(),
            state.note()
        );
    }

    println!(
        "cargo:rustc-env=CAKWE_LIBKRUNFW_PLATFORM_STATUS={}",
        state.label()
    );

    build_agent()
}

/// Build the guest agent and embed it in this crate.
///
/// The guest platform follows the host architecture. The host
/// architecture is also the architecture that the guest runs. The
/// agent must be static. By default the script builds the agent for
/// the GNU target with `+crt-static` in a nested cargo build.
/// Clang compiles and links the nested build.
/// The script writes a clang wrapper script into `OUT_DIR`.
/// The script sets the wrapper as the nested build linker and compiler.
/// `CAKWE_AGENT_BIN` set copies that static binary instead of the
/// nested build. A docs.rs build without `CAKWE_AGENT_BIN` writes an
/// empty file. The script passes the embedded path to the crate as
/// `CAKWE_AGENT_BIN`.
///
/// The nested build needs a Linux build host.
/// A Linux host holds the GNU sysroot that the wrapper uses.
/// Another host fails with `AgentBuildNeedsLinuxHost`.
fn build_agent() -> Result<(), BuildError> {
    println!("cargo:rerun-if-changed=../cakwe-agent/src");
    println!("cargo:rerun-if-changed=../cakwe-agent/Cargo.toml");
    println!("cargo:rerun-if-changed=../../third-party/krun-init-common");
    println!("cargo:rerun-if-changed=../../Cargo.lock");
    println!("cargo:rerun-if-env-changed=CAKWE_AGENT_BIN");
    println!("cargo:rerun-if-env-changed=DOCS_RS");

    let out = PathBuf::from(std::env::var("OUT_DIR").map_err(|_| BuildError::MissingOutDir)?);
    let embedded = out.join("cakwe-agent");

    if let Ok(source) = std::env::var("CAKWE_AGENT_BIN") {
        println!("cargo:rerun-if-changed={source}");
        let source = PathBuf::from(source);
        std::fs::copy(&source, &embedded).map_err(|error| BuildError::CopyAgentBinary {
            path: source.clone(),
            source: error,
        })?;
        println!("cargo:rustc-env=CAKWE_AGENT_BIN={}", embedded.display());
        return Ok(());
    }

    // A docs.rs build embeds no payloads. The empty file keeps the
    // `include_bytes!` in the crate valid.
    if std::env::var_os("DOCS_RS").is_some() {
        std::fs::write(&embedded, []).map_err(|error| BuildError::WriteAgentFile {
            path: embedded.clone(),
            source: error,
        })?;
        println!("cargo:rustc-env=CAKWE_AGENT_BIN={}", embedded.display());
        return Ok(());
    }

    if !host_is_linux() {
        return Err(BuildError::AgentBuildNeedsLinuxHost);
    }
    let clang = resolve_tool("clang")?;
    let ld = resolve_tool("ld.lld")?;
    let ar = resolve_tool("llvm-ar")?;

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").map_err(|_| BuildError::MissingTargetArch)?;
    let target = format!("{arch}-unknown-linux-gnu");
    let target_dir = out.join("agent-target");
    let wrapper = write_clang_wrapper(&out, &arch, &clang, &ld)?;

    let linker_env = format!(
        "CARGO_TARGET_{}_LINKER",
        target.replace('-', "_").to_ascii_uppercase()
    );
    let cc_env = format!("CC_{}", target.replace('-', "_"));
    let cxx_env = format!("CXX_{}", target.replace('-', "_"));
    let ar_env = format!("AR_{}", target.replace('-', "_"));
    let rustflags = match env::var("RUSTFLAGS") {
        Ok(existing) if !existing.is_empty() => {
            format!("{existing} -C target-feature=+crt-static")
        }
        _ => "-C target-feature=+crt-static".to_owned(),
    };

    let status = Command::new(std::env::var("CARGO").map_err(|_| BuildError::MissingCargo)?)
        .args([
            "build",
            "--release",
            "--package",
            "cakwe-agent",
            "--target",
            &target,
            "--target-dir",
        ])
        .arg(&target_dir)
        .env(&linker_env, &wrapper)
        .env(&cc_env, &wrapper)
        .env(&cxx_env, &wrapper)
        .env(&ar_env, &ar)
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("RUSTFLAGS", rustflags)
        .status()
        .map_err(|error| BuildError::RunAgentBuild { source: error })?;

    if !status.success() {
        return Err(BuildError::AgentBuildFailed { target });
    }

    let built = target_dir.join(&target).join("release").join("cakwe-agent");
    std::fs::copy(&built, &embedded).map_err(|error| BuildError::CopyAgentBinary {
        path: built.clone(),
        source: error,
    })?;
    println!("cargo:rustc-env=CAKWE_AGENT_BIN={}", embedded.display());
    Ok(())
}

/// Return true when the build host is a Linux host.
fn host_is_linux() -> bool {
    match env::var("HOST") {
        Ok(host) => host.contains("linux"),
        Err(_) => cfg!(target_os = "linux"),
    }
}

/// Return true when `tool` resolves to an executable file on PATH.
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

/// Write the clang wrapper script for one guest arch into `OUT_DIR`.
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
/// The function returns `UnsupportedGuestArch` for an arch outside the set.
/// The function returns `MissingTool` when a cross build lacks the runtime object.
/// The function returns `WriteWrapper` for a write failure.
fn write_clang_wrapper(
    out: &std::path::Path,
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
        return Err(BuildError::UnsupportedGuestArch {
            arch: arch.to_owned(),
        });
    };
    let wrapper = out.join("clang-linker");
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
fn runtime_search_roots(clang: &str) -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from("/usr/lib/gcc-cross/aarch64-linux-gnu"),
        PathBuf::from("/usr/lib/gcc/aarch64-linux-gnu"),
    ];
    if let Some(prefix) = std::path::Path::new(clang)
        .parent()
        .and_then(|path| path.parent())
    {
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
fn sysroot_for_lib_dir(lib_dir: &std::path::Path) -> Option<String> {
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
fn lib_dir_from_crtbegin(text: &str) -> Option<String> {
    let path = std::path::Path::new(text.trim());
    if path.file_name().is_none_or(|name| name != "crtbeginS.o") {
        return None;
    }
    let parent = path.parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    Some(parent.display().to_string())
}

/// An error from this build script.
#[derive(Debug)]
enum BuildError {
    /// Cargo did not set `TARGET`.
    MissingTarget,
    /// Cargo did not set `OUT_DIR`.
    MissingOutDir,
    /// Cargo did not set `CARGO_CFG_TARGET_ARCH`.
    MissingTargetArch,
    /// Cargo did not set `CARGO`.
    MissingCargo,
    /// The nested agent build stopped with an error.
    AgentBuildFailed {
        /// The GNU target of the agent build.
        target: String,
    },
    /// The build host is not a Linux host.
    AgentBuildNeedsLinuxHost,
    /// A required tool is not available.
    MissingTool {
        /// The tool name that the build needs.
        tool: String,
        /// The apt package that provides the tool.
        package: String,
    },
    /// The guest arch is outside the supported set.
    UnsupportedGuestArch {
        /// The guest architecture.
        arch: String,
    },
    /// The clang wrapper script cannot be written.
    WriteWrapper {
        /// The wrapper script path.
        path: PathBuf,
        /// The OS error.
        source: std::io::Error,
    },
    /// The agent binary copy stopped with an error.
    CopyAgentBinary {
        /// The agent binary path.
        path: PathBuf,
        /// The copy error.
        source: std::io::Error,
    },
    /// The empty agent file write stopped with an error.
    WriteAgentFile {
        /// The agent file path.
        path: PathBuf,
        /// The write error.
        source: std::io::Error,
    },
    /// The nested agent build command did not run.
    RunAgentBuild {
        /// The command error.
        source: std::io::Error,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTarget => formatter.write_str("the `TARGET` variable is not set"),
            Self::MissingOutDir => formatter.write_str("the `OUT_DIR` variable is not set"),
            Self::MissingTargetArch => {
                formatter.write_str("the `CARGO_CFG_TARGET_ARCH` variable is not set")
            }
            Self::MissingCargo => formatter.write_str("the `CARGO` variable is not set"),
            Self::AgentBuildFailed { target } => write!(
                formatter,
                "the guest agent did not build for `{target}`. \
                 Install the target with `rustup target add {target}`, \
                 or set CAKWE_AGENT_BIN to a static binary."
            ),
            Self::CopyAgentBinary { path, source } => write!(
                formatter,
                "could not copy the agent binary from `{}`: {source}",
                path.display()
            ),
            Self::WriteAgentFile { path, source } => write!(
                formatter,
                "could not write the agent file at `{}`: {source}",
                path.display()
            ),
            Self::RunAgentBuild { source } => {
                write!(formatter, "could not run the agent build command: {source}")
            }
            Self::AgentBuildNeedsLinuxHost => write!(
                formatter,
                "the guest agent build needs a Linux host with clang, LLD, and a GNU sysroot. \
                 Build on a Linux host or set CAKWE_AGENT_BIN to a static binary."
            ),
            Self::MissingTool { tool, package } => write!(
                formatter,
                "the guest agent build cannot find the required tool `{tool}`. \
                 Install the `{package}` apt package or set CAKWE_AGENT_BIN to a static binary."
            ),
            Self::UnsupportedGuestArch { arch } => write!(
                formatter,
                "the guest agent build does not support the `{arch}` architecture. \
                 Build for x86_64 or aarch64 or set CAKWE_AGENT_BIN to a static binary."
            ),
            Self::WriteWrapper { path, source } => write!(
                formatter,
                "could not write the clang wrapper script at `{}`: {source}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for BuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CopyAgentBinary { source, .. }
            | Self::WriteAgentFile { source, .. }
            | Self::WriteWrapper { source, .. }
            | Self::RunAgentBuild { source } => Some(source),
            Self::MissingTarget
            | Self::MissingOutDir
            | Self::MissingTargetArch
            | Self::MissingCargo
            | Self::AgentBuildFailed { .. }
            | Self::AgentBuildNeedsLinuxHost
            | Self::MissingTool { .. }
            | Self::UnsupportedGuestArch { .. } => None,
        }
    }
}
