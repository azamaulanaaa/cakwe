//! Minimal kernel `.config` editor for the libkrunfw build.
//!
//! Kbuild ships `scripts/config` as a bash script.
//! The build needs only enable or disable of a few symbols.
//! This module edits `.config` directly.
//! The edits remove the bash dependency.

use cakwe_clang::fsutil::{FsError, read_file_limited, write_atomic};
use std::path::Path;

/// One error of the kernel config editor.
#[derive(Debug, thiserror::Error)]
pub enum KernelConfigError {
    /// A requested kernel config symbol did not survive configuration.
    #[error("the kernel config did not keep `CONFIG_{symbol}` enabled")]
    ConfigSymbolMissing {
        /// The symbol that configuration dropped without the `CONFIG_` prefix.
        symbol: String,
    },
    /// A disabled kernel config symbol stayed enabled.
    #[error("the kernel config kept `CONFIG_{symbol}` enabled")]
    ConfigSymbolKeptEnabled {
        /// The symbol that stayed enabled without the `CONFIG_` prefix.
        symbol: String,
    },
    /// The config change list repeats a symbol.
    #[error("the config change list repeats `CONFIG_{symbol}`")]
    DuplicateChange {
        /// The symbol that repeats without the `CONFIG_` prefix.
        symbol: String,
    },
    /// A file system error of a config read or write.
    #[error(transparent)]
    Fs(#[from] FsError),
}

impl KernelConfigError {
    /// Return the stable error name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::ConfigSymbolMissing { .. } | Self::ConfigSymbolKeptEnabled { .. } => {
                "ConfigVerificationFailed"
            }
            Self::DuplicateChange { .. } => "DuplicateChange",
            Self::Fs(error) => error.name(),
        }
    }
}

const _: () = {
    const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<KernelConfigError>();
};

/// The largest config file that the editor reads, in bytes.
const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// The state that one config change requests for one symbol.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum SymbolState {
    /// Keep the symbol disabled.
    ///
    /// The editor writes `# CONFIG_X is not set`.
    #[default]
    Disabled,
    /// Keep the symbol enabled.
    ///
    /// The editor writes `CONFIG_X=y`.
    Enabled,
}

impl SymbolState {
    /// Return true for an enabled symbol.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// One requested config change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change<'a> {
    /// The state that this change requests.
    pub state: SymbolState,
    /// The symbol name without the `CONFIG_` prefix.
    pub symbol: &'a str,
}

impl Change<'_> {
    /// Return true when this change enables the symbol.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.state.is_enabled()
    }
}

/// Apply `changes` to the config file at `path`.
///
/// The function rejects a change list with a duplicate symbol.
/// The function rewrites each matching line.
/// The function appends each change that no line matched.
/// The function writes the file back to `path`.
///
/// # Errors
///
/// The function returns `DuplicateChange` for a duplicate symbol.
/// The function returns `ReadFile` or `WriteFile` for a file error.
pub fn apply(path: &Path, changes: &[Change]) -> Result<(), KernelConfigError> {
    reject_duplicates(changes)?;

    let data = read_file_limited(path, MAX_CONFIG_BYTES)?;
    let text = String::from_utf8_lossy(&data);

    let mut out = String::with_capacity(text.len() + 64);
    let mut handled = vec![false; changes.len()];

    for line in text.split('\n') {
        if let Some(symbol) = config_symbol(line)
            && let Some(index) = find_change(changes, symbol)
        {
            handled[index] = true;
            write_change(&mut out, &changes[index]);
            out.push('\n');
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }

    // `split` yields a final empty item after a trailing newline.
    if out.ends_with("\n\n") {
        out.pop();
    }

    // Configuration may have removed a symbol from the file.
    // Append the change so the change still takes effect.
    for (change, seen) in changes.iter().zip(&handled) {
        if *seen {
            continue;
        }
        write_change(&mut out, change);
        out.push('\n');
    }

    write_atomic(path, out.as_bytes())?;
    Ok(())
}

/// Verify that every requested change survived Kbuild configuration.
///
/// `path` is normally `include/config/auto.conf`.
/// That file contains only enabled symbols.
/// A disabled symbol must be absent.
/// An enabled symbol must be `y` or `m`.
///
/// # Errors
///
/// The function returns `ConfigSymbolMissing` for a dropped enable.
/// The function returns `ConfigSymbolKeptEnabled` for a kept disable.
/// The function returns `ReadFile` for a file error.
pub fn verify(path: &Path, changes: &[Change]) -> Result<(), KernelConfigError> {
    let data = read_file_limited(path, MAX_CONFIG_BYTES)?;
    let text = String::from_utf8_lossy(&data);

    for change in changes {
        let active = is_enabled(&text, change.symbol);
        if change.state.is_enabled() && !active {
            return Err(KernelConfigError::ConfigSymbolMissing {
                symbol: change.symbol.to_owned(),
            });
        }
        if !change.state.is_enabled() && active {
            return Err(KernelConfigError::ConfigSymbolKeptEnabled {
                symbol: change.symbol.to_owned(),
            });
        }
    }
    Ok(())
}

/// Return true when `data` enables `symbol`.
///
/// A `y` or `m` value counts as enabled.
/// The first matching line decides the result.
fn is_enabled(data: &str, symbol: &str) -> bool {
    for line in data.split('\n') {
        let Some(rest) = line.strip_prefix("CONFIG_") else {
            continue;
        };
        let Some(equal) = rest.find('=') else {
            continue;
        };
        if &rest[..equal] != symbol {
            continue;
        }
        let value = &rest[equal + 1..];
        return value == "y" || value == "m";
    }
    false
}

/// Return an error when the change list repeats a symbol.
fn reject_duplicates(changes: &[Change]) -> Result<(), KernelConfigError> {
    for (index, change) in changes.iter().enumerate() {
        for earlier in &changes[..index] {
            if change.symbol == earlier.symbol {
                return Err(KernelConfigError::DuplicateChange {
                    symbol: change.symbol.to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Return the symbol of one config line.
///
/// The function reads `CONFIG_X=...` lines.
/// The function reads `# CONFIG_X is not set` lines.
/// The function returns `None` for other lines.
fn config_symbol(line: &str) -> Option<&str> {
    if let Some(rest) = line.strip_prefix("CONFIG_") {
        let equal = rest.find('=')?;
        return Some(&rest[..equal]);
    }
    if let Some(rest) = line
        .strip_prefix("# CONFIG_")
        .and_then(|text| text.strip_suffix(" is not set"))
    {
        return Some(rest);
    }
    None
}

/// Return the index of the change for `symbol`, if one exists.
fn find_change(changes: &[Change], symbol: &str) -> Option<usize> {
    changes.iter().position(|change| change.symbol == symbol)
}

/// Append the config line for `change` to `out`.
fn write_change(out: &mut String, change: &Change) {
    if change.state.is_enabled() {
        out.push_str("CONFIG_");
        out.push_str(change.symbol);
        out.push_str("=y");
    } else {
        out.push_str("# CONFIG_");
        out.push_str(change.symbol);
        out.push_str(" is not set");
    }
}

#[cfg(test)]
mod tests {
    use super::{Change, KernelConfigError, SymbolState, apply, verify};
    use cakwe_clang::fsutil::FsError;
    use std::path::PathBuf;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    fn temp_config(label: &str, text: &str) -> TestResult<PathBuf> {
        let dir = std::env::temp_dir().join(format!(
            "cakwe-libkrunfw-driver-config-{label}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(".config");
        std::fs::write(&path, text)?;
        Ok(path)
    }

    fn read(path: &PathBuf) -> TestResult<String> {
        Ok(std::fs::read_to_string(path)?)
    }

    #[test]
    fn apply_enable_rewrites_a_not_set_line() -> TestResult<()> {
        let path = temp_config("enable", "# CONFIG_FOO is not set\nCONFIG_BAR=y\n")?;
        apply(
            &path,
            &[Change {
                state: SymbolState::Enabled,
                symbol: "FOO",
            }],
        )?;
        assert_eq!(read(&path)?, "CONFIG_FOO=y\nCONFIG_BAR=y\n");
        Ok(())
    }

    #[test]
    fn apply_disable_rewrites_an_enabled_line() -> TestResult<()> {
        let path = temp_config("disable", "CONFIG_FOO=y\nCONFIG_BAR=m\n")?;
        apply(
            &path,
            &[Change {
                state: SymbolState::Disabled,
                symbol: "FOO",
            }],
        )?;
        assert_eq!(read(&path)?, "# CONFIG_FOO is not set\nCONFIG_BAR=m\n");
        Ok(())
    }

    #[test]
    fn apply_appends_a_change_that_no_line_matched() -> TestResult<()> {
        let path = temp_config("append", "CONFIG_BAR=y\n")?;
        apply(
            &path,
            &[Change {
                state: SymbolState::Enabled,
                symbol: "FOO",
            }],
        )?;
        assert_eq!(read(&path)?, "CONFIG_BAR=y\nCONFIG_FOO=y\n");
        Ok(())
    }

    #[test]
    fn apply_keeps_one_trailing_newline() -> TestResult<()> {
        let path = temp_config("newline", "CONFIG_BAR=y")?;
        apply(
            &path,
            &[Change {
                state: SymbolState::Disabled,
                symbol: "BAR",
            }],
        )?;
        assert_eq!(read(&path)?, "# CONFIG_BAR is not set\n");
        Ok(())
    }

    #[test]
    fn apply_rewrites_each_duplicate_line_in_the_file() -> TestResult<()> {
        let path = temp_config("duplines", "CONFIG_FOO=y\nCONFIG_FOO=y\n")?;
        apply(
            &path,
            &[Change {
                state: SymbolState::Disabled,
                symbol: "FOO",
            }],
        )?;
        assert_eq!(
            read(&path)?,
            "# CONFIG_FOO is not set\n# CONFIG_FOO is not set\n"
        );
        Ok(())
    }

    #[test]
    fn apply_rejects_a_duplicate_change_and_keeps_the_file() -> TestResult<()> {
        let original = "CONFIG_FOO=y\n";
        let path = temp_config("dupchange", original)?;
        let result = apply(
            &path,
            &[
                Change {
                    state: SymbolState::Enabled,
                    symbol: "FOO",
                },
                Change {
                    state: SymbolState::Disabled,
                    symbol: "FOO",
                },
            ],
        );
        assert!(result.is_err(), "a duplicate change must fail");
        if let Err(error) = result {
            assert_eq!(
                error.to_string(),
                "the config change list repeats `CONFIG_FOO`"
            );
        }
        assert_eq!(read(&path)?, original);
        Ok(())
    }

    #[test]
    fn apply_ignores_a_crlf_not_set_line() -> TestResult<()> {
        // Preserved behavior: a carriage return after "is not set" stops the
        // suffix match. The change falls through to the append step.
        let path = temp_config("crlf", "# CONFIG_FOO is not set\r\nCONFIG_BAR=y\n")?;
        apply(
            &path,
            &[Change {
                state: SymbolState::Enabled,
                symbol: "FOO",
            }],
        )?;
        assert_eq!(
            read(&path)?,
            "# CONFIG_FOO is not set\r\nCONFIG_BAR=y\nCONFIG_FOO=y\n"
        );
        Ok(())
    }

    #[test]
    fn apply_matches_a_symbol_by_the_full_name() -> TestResult<()> {
        let path = temp_config("fullname", "CONFIG_FOO_BAR=y\n")?;
        apply(
            &path,
            &[Change {
                state: SymbolState::Disabled,
                symbol: "FOO",
            }],
        )?;
        assert_eq!(read(&path)?, "CONFIG_FOO_BAR=y\n# CONFIG_FOO is not set\n");
        Ok(())
    }

    #[test]
    fn verify_accepts_an_enabled_y_and_m() -> TestResult<()> {
        let path = temp_config("verifyok", "CONFIG_FOO=y\nCONFIG_BAR=m\n")?;
        verify(
            &path,
            &[
                Change {
                    state: SymbolState::Enabled,
                    symbol: "FOO",
                },
                Change {
                    state: SymbolState::Enabled,
                    symbol: "BAR",
                },
            ],
        )?;
        Ok(())
    }

    #[test]
    fn verify_accepts_an_absent_disabled_symbol() -> TestResult<()> {
        // The HEADERS_INSTALL case: auto.conf holds enabled symbols only.
        // A disabled symbol must be absent from that file.
        let path = temp_config("verifyabsent", "CONFIG_BAR=y\n")?;
        verify(
            &path,
            &[Change {
                state: SymbolState::Disabled,
                symbol: "HEADERS_INSTALL",
            }],
        )?;
        Ok(())
    }

    #[test]
    fn verify_rejects_a_dropped_enable() -> TestResult<()> {
        let path = temp_config("verifymissing", "CONFIG_BAR=y\n")?;
        let result = verify(
            &path,
            &[Change {
                state: SymbolState::Enabled,
                symbol: "FOO",
            }],
        );
        assert!(result.is_err(), "a dropped enable must fail");
        if let Err(error) = result {
            assert!(matches!(
                error,
                KernelConfigError::ConfigSymbolMissing { .. }
            ));
            assert_eq!(
                error.to_string(),
                "the kernel config did not keep `CONFIG_FOO` enabled"
            );
        }
        Ok(())
    }

    #[test]
    fn verify_rejects_a_kept_disable() -> TestResult<()> {
        let path = temp_config("verifykept", "CONFIG_FOO=y\n")?;
        let result = verify(
            &path,
            &[Change {
                state: SymbolState::Disabled,
                symbol: "FOO",
            }],
        );
        assert!(result.is_err(), "a kept disable must fail");
        if let Err(error) = result {
            assert!(matches!(
                error,
                KernelConfigError::ConfigSymbolKeptEnabled { .. }
            ));
        }
        Ok(())
    }

    #[test]
    fn verify_treats_a_numeric_value_as_disabled() -> TestResult<()> {
        let path = temp_config("verifynumeric", "CONFIG_FOO=123\n")?;
        let result = verify(
            &path,
            &[Change {
                state: SymbolState::Enabled,
                symbol: "FOO",
            }],
        );
        assert!(result.is_err(), "a numeric value must not count as enabled");
        Ok(())
    }

    fn test_io_error() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::NotFound, "test error")
    }

    fn all_errors() -> Vec<KernelConfigError> {
        vec![
            KernelConfigError::ConfigSymbolMissing {
                symbol: "KVM".to_owned(),
            },
            KernelConfigError::ConfigSymbolKeptEnabled {
                symbol: "KVM".to_owned(),
            },
            KernelConfigError::DuplicateChange {
                symbol: "KVM".to_owned(),
            },
            KernelConfigError::Fs(FsError::ReadFile {
                path: PathBuf::from("/tmp/input"),
                source: test_io_error(),
            }),
        ]
    }

    #[test]
    fn config_error_names_are_unique_apart_from_the_shared_verification_name() {
        // Both verification variants keep the shared historical name.
        let errors = all_errors();
        let mut names: Vec<&str> = errors.iter().map(KernelConfigError::name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), errors.len() - 1);
        assert!(names.contains(&"ConfigVerificationFailed"));
    }

    #[test]
    fn config_error_messages_hold_no_semicolon() {
        for error in all_errors() {
            let message = error.to_string();
            assert!(
                !message.contains(';'),
                "the message for {} holds a semicolon: {message}",
                error.name()
            );
        }
    }
}
