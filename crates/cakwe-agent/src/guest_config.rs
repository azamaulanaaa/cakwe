//! The guest configuration subset for the PID 1 personality.
//!
//! The host writes the file at [`CONFIG_PATH`] on the initial root.
//! The file stays readable only before the block-root pivot. The
//! loader returns only the subset that the PID 1 personality will
//! need. A missing file gives the default configuration. A file
//! that does not parse also gives the default configuration. Any
//! read error also gives the default configuration. `GuestConfig`
//! is plain parsed data. Its fields stay public to the crate so
//! the PID 1 personality reads them directly.

use std::collections::HashSet;

/// The guest configuration path on the initial root.
pub(crate) const CONFIG_PATH: &str = "/.cakwe_config.json";

/// The guest configuration values for the PID 1 personality.
///
/// The default configuration has no workload arguments. The default
/// configuration has no environment entries. The default
/// configuration sets `dhcp` to `false`. The default configuration
/// sets no control vsock port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GuestConfig {
    /// The workload argument list.
    ///
    /// The first value is the workload program. An empty list means
    /// that the configuration sets no workload.
    pub(crate) args: Vec<String>,
    /// The environment entries from the process configuration.
    ///
    /// Each entry has the form `name=value`. An entry without `=`
    /// sets nothing.
    pub(crate) env: Vec<String>,
    /// The network setup state.
    ///
    /// `true` means that the host asked for DHCP on the guest
    /// network interface. The default is `false`.
    pub(crate) dhcp: bool,
    /// The control vsock port.
    ///
    /// `None` means that the configuration sets no port. A future
    /// caller will use the default vsock port for `None`.
    pub(crate) control_vsock_port: Option<u32>,
}

/// Read the guest configuration at `path`.
///
/// A missing file gives the default configuration. A file that does
/// not parse gives the default configuration. Any read error gives
/// the default configuration.
#[must_use]
pub(crate) fn load(path: &str) -> GuestConfig {
    match std::fs::read(path) {
        Ok(bytes) => parse(&bytes),
        Err(_) => GuestConfig::default(),
    }
}

/// Parse guest configuration bytes.
///
/// Bytes that do not parse give the default configuration. Bytes
/// that parse as JSON but do not match the schema also give the
/// default configuration for every field.
#[must_use]
fn parse(bytes: &[u8]) -> GuestConfig {
    let raw: RawConfig = match serde_json::from_slice(bytes) {
        Ok(raw) => raw,
        Err(_) => return GuestConfig::default(),
    };
    let process = raw.process.unwrap_or_default();
    GuestConfig {
        args: process.args.unwrap_or_default(),
        env: process.env.unwrap_or_default(),
        dhcp: raw.dhcp.unwrap_or(false),
        control_vsock_port: raw.control_server.map(|server| server.vsock_port),
    }
}

/// Select the environment entries to set.
///
/// The caller passes a predicate that reports whether
/// `std::env::var(name)` succeeds. An entry without `=` sets
/// nothing. An entry with an empty name, a NUL byte in the name,
/// or a NUL byte in the value sets nothing. The names `HOME` and
/// `TERM` always set. Any other name sets only when `is_set`
/// returns `false` for the name. A repeated name sets at most once,
/// except for `HOME` and `TERM`. A repeated `HOME` or `TERM` entry
/// sets again, so the last value wins.
#[must_use]
pub(crate) fn env_to_set(entries: &[String], is_set: impl Fn(&str) -> bool) -> Vec<(&str, &str)> {
    let mut taken: HashSet<&str> = HashSet::new();
    let mut selected = Vec::new();
    for entry in entries {
        let Some((name, value)) = entry.split_once('=') else {
            continue;
        };
        if name.is_empty() || name.contains('\0') || value.contains('\0') {
            continue;
        }
        let overwrite = matches!(name, "HOME" | "TERM");
        if !overwrite && taken.contains(name) {
            continue;
        }
        if overwrite || !is_set(name) {
            taken.insert(name);
            selected.push((name, value));
        }
    }
    selected
}

/// The raw control server section of the configuration file.
#[derive(serde::Deserialize)]
struct RawControlServer {
    /// The control vsock port.
    vsock_port: u32,
}

/// The raw process section of the configuration file.
#[derive(Default, serde::Deserialize)]
struct RawProcess {
    /// The workload argument list.
    args: Option<Vec<String>>,
    /// The environment entries.
    env: Option<Vec<String>>,
}

/// The raw guest configuration file.
#[derive(serde::Deserialize)]
struct RawConfig {
    /// The process section.
    process: Option<RawProcess>,
    /// The network setup state.
    dhcp: Option<bool>,
    /// The control server section.
    control_server: Option<RawControlServer>,
}

#[cfg(test)]
mod tests {
    use super::{GuestConfig, env_to_set, load, parse};

    #[test]
    fn parse_reads_the_config_subset() {
        let config = parse(
            br#"{
                "process": {
                    "args": ["/.cakwe/agent", "idle"],
                    "env": ["FOO=bar", "HOME=/root"]
                },
                "dhcp": true,
                "control_server": {"vsock_port": 1128352599}
            }"#,
        );
        assert_eq!(
            config,
            GuestConfig {
                args: vec!["/.cakwe/agent".to_owned(), "idle".to_owned()],
                env: vec!["FOO=bar".to_owned(), "HOME=/root".to_owned()],
                dhcp: true,
                control_vsock_port: Some(1128352599),
            }
        );
    }

    #[test]
    fn parse_gives_the_default_for_an_empty_object() {
        assert_eq!(parse(b"{}"), GuestConfig::default());
    }

    #[test]
    fn parse_gives_the_default_for_invalid_json() {
        assert_eq!(parse(b"not json"), GuestConfig::default());
    }

    #[test]
    fn parse_gives_the_default_for_schema_invalid_json() {
        assert_eq!(parse(br#"{"control_server": {}}"#), GuestConfig::default());
    }

    #[test]
    fn load_gives_the_default_for_a_missing_file() {
        let path = std::env::temp_dir().join(format!(
            "cakwe-guest-config-missing-{}.json",
            std::process::id()
        ));
        let path = path.to_string_lossy().into_owned();
        assert_eq!(load(&path), GuestConfig::default());
    }

    #[test]
    fn env_to_set_skips_names_that_are_already_set() {
        let entries = vec!["SET=old".to_owned(), "FREE=new".to_owned()];
        let selected = env_to_set(&entries, |name| name == "SET");
        assert_eq!(selected, vec![("FREE", "new")]);
    }

    #[test]
    fn env_to_set_skips_empty_and_nul_names() {
        let entries = vec!["=x".to_owned(), "A\u{0}B=x".to_owned(), "A=x".to_owned()];
        let selected = env_to_set(&entries, |_| false);
        assert_eq!(selected, vec![("A", "x")]);
    }

    #[test]
    fn env_to_set_skips_values_that_contain_a_nul_byte() {
        let entries = vec![
            "BAD=one\u{0}two".to_owned(),
            "HOME=/bad\u{0}home".to_owned(),
            "GOOD=ok".to_owned(),
        ];
        let selected = env_to_set(&entries, |_| false);
        assert_eq!(selected, vec![("GOOD", "ok")]);
    }

    #[test]
    fn env_to_set_always_includes_home_and_term() {
        let entries = vec![
            "HOME=/home/test".to_owned(),
            "TERM=xterm".to_owned(),
            "HOME=/other".to_owned(),
        ];
        let selected = env_to_set(&entries, |_| true);
        assert_eq!(
            selected,
            vec![
                ("HOME", "/home/test"),
                ("TERM", "xterm"),
                ("HOME", "/other")
            ]
        );
    }

    #[test]
    fn env_to_set_skips_a_repeated_name() {
        let entries = vec!["FOO=one".to_owned(), "FOO=two".to_owned()];
        let selected = env_to_set(&entries, |_| false);
        assert_eq!(selected, vec![("FOO", "one")]);
    }

    #[test]
    fn env_to_set_always_includes_a_repeated_term() {
        let entries = vec!["TERM=one".to_owned(), "TERM=two".to_owned()];
        let selected = env_to_set(&entries, |_| true);
        assert_eq!(selected, vec![("TERM", "one"), ("TERM", "two")]);
    }

    #[test]
    fn env_to_set_skips_a_repeated_already_set_name() {
        let entries = vec!["SET=one".to_owned(), "SET=two".to_owned()];
        let selected = env_to_set(&entries, |_| true);
        assert!(selected.is_empty(), "an already set name never sets");
    }

    #[test]
    fn env_to_set_keeps_an_equals_sign_in_the_value() {
        let entries = vec!["A=b=c".to_owned()];
        let selected = env_to_set(&entries, |_| false);
        assert_eq!(selected, vec![("A", "b=c")]);
    }

    #[test]
    fn env_to_set_skips_an_entry_without_an_equals_sign() {
        let entries = vec!["NOEQUALS".to_owned(), "EMPTY=".to_owned()];
        let selected = env_to_set(&entries, |_| false);
        assert_eq!(selected, vec![("EMPTY", "")]);
    }
}
