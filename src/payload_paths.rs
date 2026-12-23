//! Resolve external runtime payload files when no bundled record exists.
//!
//! Each resolver takes its inputs as arguments. Tests can therefore cover
//! the environment and executable fallback paths without changing the
//! process environment. The caller reads the environment and supplies the
//! executable directory.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// Return the expected host libkrunfw file name.
///
/// Linux hosts load `libkrunfw.so.6`. macOS hosts load `libkrunfw.6.dylib`.
/// Windows hosts load `libkrunfw.dll`.
pub(crate) fn libkrunfw_file_name() -> &'static str {
    if cfg!(windows) {
        "libkrunfw.dll"
    } else if cfg!(target_os = "macos") {
        "libkrunfw.6.dylib"
    } else {
        "libkrunfw.so.6"
    }
}

/// Return true when `path` is a regular file with at least one byte.
pub(crate) fn is_non_empty_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|metadata| metadata.is_file() && metadata.len() > 0)
        .unwrap_or(false)
}

/// Resolve the guest agent file for one manager.
///
/// An bundled payload directory wins. Without one, `environment_path`
/// from `CAKWE_AGENT_BIN` is next and must name a non-empty file. An
/// executable-adjacent `cakwe-agent` file is last.
///
/// # Errors
///
/// Returns [`Error::InvalidAgentPayload`] when `CAKWE_AGENT_BIN` names a
/// missing or empty file.
/// Returns [`Error::MissingAgentPayload`] when no bundled payload,
/// environment path, or executable-adjacent file is available.
pub(crate) fn resolve_agent_binary(
    bundled_directory: Option<&Path>,
    environment_path: Option<&OsStr>,
    executable_directory: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(directory) = bundled_directory {
        return Ok(directory.join("cakwe-agent"));
    }
    if let Some(value) = environment_path {
        let path = PathBuf::from(value);
        if !is_non_empty_file(&path) {
            return Err(Error::InvalidAgentPayload(path));
        }
        return Ok(path);
    }
    if let Some(directory) = executable_directory {
        let candidate = directory.join("cakwe-agent");
        if is_non_empty_file(&candidate) {
            return Ok(candidate);
        }
    }
    Err(Error::MissingAgentPayload)
}

/// Resolve the libkrunfw loader directory for one manager.
///
/// An bundled payload directory wins. Without one, `environment_path`
/// from `CAKWE_LIBKRUNFW_BIN` is next and must name a non-empty file.
/// The caller passes the parent directory to the loader search path.
/// The environment file must use the host library file name
/// [`libkrunfw_file_name`]. Otherwise the loader does not find it.
/// An executable-adjacent host library file is next.
/// The function returns `None` when no directory is selected, so the
/// loader falls back to its system search path.
///
/// # Errors
///
/// Returns [`Error::InvalidLibkrunfwPayload`] when `CAKWE_LIBKRUNFW_BIN`
/// names a missing or empty file.
pub(crate) fn resolve_libkrunfw_library_dir(
    bundled_directory: Option<&Path>,
    environment_path: Option<&OsStr>,
    executable_directory: Option<&Path>,
) -> Result<Option<PathBuf>> {
    if let Some(directory) = bundled_directory {
        return Ok(Some(directory.to_path_buf()));
    }
    if let Some(value) = environment_path {
        let path = PathBuf::from(value);
        if !is_non_empty_file(&path) {
            return Err(Error::InvalidLibkrunfwPayload(path));
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        return Ok(Some(parent.to_path_buf()));
    }
    if let Some(directory) = executable_directory {
        let candidate = directory.join(libkrunfw_file_name());
        if is_non_empty_file(&candidate) {
            return Ok(Some(directory.to_path_buf()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{
        is_non_empty_file, libkrunfw_file_name, resolve_agent_binary, resolve_libkrunfw_library_dir,
    };

    #[test]
    fn bundled_agent_directory_wins() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let bundled = root.path().join("bundled");
        let resolved = resolve_agent_binary(Some(&bundled), None, Some(root.path()))?;
        assert_eq!(resolved, bundled.join("cakwe-agent"));
        Ok(())
    }

    #[test]
    fn agent_environment_path_must_be_a_non_empty_file() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("cakwe-agent");
        std::fs::write(&file, b"agent")?;
        let resolved = resolve_agent_binary(None, Some(file.as_os_str()), None)?;
        assert_eq!(resolved, file);

        let missing = root.path().join("missing-agent");
        let error = resolve_agent_binary(None, Some(missing.as_os_str()), None)
            .err()
            .ok_or("the missing agent path must fail")?;
        assert!(error.to_string().contains("`CAKWE_AGENT_BIN`"), "{error}");

        let empty = root.path().join("empty-agent");
        std::fs::write(&empty, b"")?;
        let error = resolve_agent_binary(None, Some(empty.as_os_str()), None)
            .err()
            .ok_or("the empty agent path must fail")?;
        assert!(
            error.to_string().contains("not a non-empty agent file"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn agent_falls_back_to_the_executable_directory() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let agent = root.path().join("cakwe-agent");
        std::fs::write(&agent, b"agent")?;
        let resolved = resolve_agent_binary(None, None, Some(root.path()))?;
        assert_eq!(resolved, agent);
        Ok(())
    }

    #[test]
    fn missing_agent_names_the_payload_and_fixes() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let empty = root.path().join("cakwe-agent");
        std::fs::write(&empty, b"")?;
        let error = resolve_agent_binary(None, None, Some(root.path()))
            .err()
            .ok_or("the missing agent must fail")?;
        let message = error.to_string();
        assert!(message.contains("`cakwe-agent`"), "{message}");
        assert!(message.contains("`CAKWE_AGENT_BIN`"), "{message}");
        assert!(message.contains("`bundle-agent`"), "{message}");
        Ok(())
    }

    #[test]
    fn bundled_libkrunfw_directory_wins() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let bundled = root.path().join("bundled");
        let resolved = resolve_libkrunfw_library_dir(Some(&bundled), None, Some(root.path()))?;
        assert_eq!(resolved, Some(bundled));
        Ok(())
    }

    #[test]
    fn libkrunfw_environment_path_selects_its_parent() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let library = root.path().join(libkrunfw_file_name());
        std::fs::write(&library, b"library")?;
        let resolved = resolve_libkrunfw_library_dir(None, Some(library.as_os_str()), None)?;
        assert_eq!(resolved, Some(root.path().to_path_buf()));

        let missing = root.path().join("missing-libkrunfw");
        let error = resolve_libkrunfw_library_dir(None, Some(missing.as_os_str()), None)
            .err()
            .ok_or("the missing libkrunfw path must fail")?;
        assert!(
            error.to_string().contains("`CAKWE_LIBKRUNFW_BIN`"),
            "{error}"
        );

        let empty = root.path().join("empty-libkrunfw");
        std::fs::write(&empty, b"")?;
        let error = resolve_libkrunfw_library_dir(None, Some(empty.as_os_str()), None)
            .err()
            .ok_or("the empty libkrunfw path must fail")?;
        assert!(
            error.to_string().contains("not a non-empty libkrunfw file"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn libkrunfw_falls_back_to_the_executable_directory() -> Result<(), Box<dyn std::error::Error>>
    {
        let root = tempfile::tempdir()?;
        let library = root.path().join(libkrunfw_file_name());
        std::fs::write(&library, b"library")?;
        let resolved = resolve_libkrunfw_library_dir(None, None, Some(root.path()))?;
        assert_eq!(resolved, Some(root.path().to_path_buf()));
        Ok(())
    }

    #[test]
    fn libkrunfw_leaves_the_system_search_path_alone() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let resolved = resolve_libkrunfw_library_dir(None, None, Some(root.path()))?;
        assert_eq!(resolved, None, "no directory means the system loader path");
        Ok(())
    }

    #[test]
    fn empty_file_check_rejects_directories_and_empty_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let empty = root.path().join("empty");
        std::fs::write(&empty, b"")?;
        assert!(!is_non_empty_file(&empty));
        assert!(!is_non_empty_file(root.path()));
        assert!(!is_non_empty_file(&root.path().join("missing")));
        let file = root.path().join("file");
        std::fs::write(&file, b"x")?;
        assert!(is_non_empty_file(&file));
        Ok(())
    }
}
