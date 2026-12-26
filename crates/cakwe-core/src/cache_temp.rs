//! Names of temporary entries that cakwe owns in the cache directory.
//!
//! The cache directory holds base disks, volumes, and locks. It also
//! holds temporary directories that the manager and the server create.
//! The prefixes in this module mark those temporary entries. The server
//! startup cleanup removes only entries with one of these prefixes.
//! A crash can leave a temporary directory behind. The cleanup never
//! touches an entry with any other name.

use std::ffi::OsStr;

/// The prefix for per-session VM directories.
pub const CACHE_TEMP_SESSION_PREFIX: &str = "cakwe-session-";

/// The prefix for temporary volume build directories.
pub const CACHE_TEMP_VOLUME_PREFIX: &str = "cakwe-volume-";

/// The prefix for snapshot spool directories.
pub const CACHE_TEMP_SNAPSHOT_PREFIX: &str = "cakwe-snapshot-";

/// The prefix for temporary volume export directories.
pub const CACHE_TEMP_EXPORT_PREFIX: &str = "cakwe-export-";

/// Every prefix that names a cakwe-owned cache temporary entry.
pub const CACHE_TEMP_PREFIXES: &[&str] = &[
    CACHE_TEMP_SESSION_PREFIX,
    CACHE_TEMP_VOLUME_PREFIX,
    CACHE_TEMP_SNAPSHOT_PREFIX,
    CACHE_TEMP_EXPORT_PREFIX,
];

/// Return `true` when `name` has one of the cakwe-owned temporary prefixes.
///
/// A non-UTF-8 name returns `false`, so the cleanup leaves it untouched.
#[must_use]
pub fn is_cache_temp_name(name: &OsStr) -> bool {
    let Some(text) = name.to_str() else {
        return false;
    };
    CACHE_TEMP_PREFIXES
        .iter()
        .any(|prefix| text.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::{
        CACHE_TEMP_EXPORT_PREFIX, CACHE_TEMP_SESSION_PREFIX, CACHE_TEMP_SNAPSHOT_PREFIX,
        CACHE_TEMP_VOLUME_PREFIX, is_cache_temp_name,
    };

    #[test]
    fn every_owned_prefix_is_a_cache_temp_name() {
        for prefix in [
            CACHE_TEMP_SESSION_PREFIX,
            CACHE_TEMP_VOLUME_PREFIX,
            CACHE_TEMP_SNAPSHOT_PREFIX,
            CACHE_TEMP_EXPORT_PREFIX,
        ] {
            let name = format!("{prefix}stale");
            assert!(
                is_cache_temp_name(OsStr::new(&name)),
                "the owned name `{name}` must match"
            );
        }
    }

    #[test]
    fn another_name_is_not_a_cache_temp_name() {
        assert!(!is_cache_temp_name(OsStr::new("bases")));
        assert!(!is_cache_temp_name(OsStr::new("cakwe-other")));
        assert!(!is_cache_temp_name(OsStr::new("snapshot-stale")));
    }
}
