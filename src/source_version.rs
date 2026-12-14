//! The source version rules for the CLI binary.
//!
//! The root build script includes this file by path.
//! The `cakwe` binary includes this file for tests.
//! Each inclusion compiles a private copy.
//! The build script checks the git state.
//! This file formats the version from that state.
//! This file holds no error case.

/// The source of one build for the version text.
///
/// A publish build holds the plain package version.
/// A clean git build adds the short commit text.
/// A dirty git build adds the short commit text and `dirty`.
/// A build with no git source adds `nogit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BuildSource {
    /// A publish build from `CAKWE_PUBLISH`.
    Published,
    /// A clean git tree at the commit text.
    CleanGit {
        /// The short commit text from git.
        commit: String,
    },
    /// A dirty git tree at the commit text.
    DirtyGit {
        /// The short commit text from git.
        commit: String,
    },
    /// A tree with no git source.
    NoGit,
}

/// Return true when one publish value enables a publish build.
///
/// The value enables the build only as `1` or `true`.
/// The check ignores letter case.
/// The check ignores spaces around the value.
/// Each other value and a missing value return false.
pub(crate) fn is_publish_enabled(value: Option<&str>) -> bool {
    match value {
        Some(value) => {
            let value = value.trim();
            value.eq_ignore_ascii_case("1") || value.eq_ignore_ascii_case("true")
        }
        None => false,
    }
}

/// Format the version text for one base version and one build source.
///
/// A publish source returns the base version alone.
/// A clean git source adds `+git.` and the commit text.
/// A dirty git source adds `.dirty` after the commit text.
/// A no-git source adds `+nogit`.
/// The function reads no external state.
/// The function has no error case.
pub(crate) fn format_version(base_version: &str, source: &BuildSource) -> String {
    match source {
        BuildSource::Published => base_version.to_owned(),
        BuildSource::CleanGit { commit } => format!("{base_version}+git.{commit}"),
        BuildSource::DirtyGit { commit } => format!("{base_version}+git.{commit}.dirty"),
        BuildSource::NoGit => format!("{base_version}+nogit"),
    }
}

#[cfg(test)]
mod tests {
    use super::{BuildSource, format_version, is_publish_enabled};

    #[test]
    fn published_source_keeps_the_plain_version() {
        assert_eq!(
            format_version("0.1.0", &BuildSource::Published),
            "0.1.0",
            "source: published"
        );
    }

    #[test]
    fn clean_git_source_adds_the_commit() {
        let source = BuildSource::CleanGit {
            commit: "5d3f8f9".to_owned(),
        };
        assert_eq!(
            format_version("0.1.0", &source),
            "0.1.0+git.5d3f8f9",
            "source: {source:?}"
        );
    }

    #[test]
    fn dirty_git_source_adds_dirty_after_the_commit() {
        let source = BuildSource::DirtyGit {
            commit: "5d3f8f9".to_owned(),
        };
        assert_eq!(
            format_version("0.1.0", &source),
            "0.1.0+git.5d3f8f9.dirty",
            "source: {source:?}"
        );
    }

    #[test]
    fn no_git_source_adds_nogit() {
        assert_eq!(
            format_version("0.1.0", &BuildSource::NoGit),
            "0.1.0+nogit",
            "source: no-git"
        );
    }

    #[test]
    fn is_publish_enabled_accepts_one_and_true() {
        for value in [Some("1"), Some("true"), Some("TRUE"), Some(" true ")] {
            assert!(is_publish_enabled(value), "value: {value:?}");
        }
    }

    #[test]
    fn is_publish_enabled_rejects_other_values() {
        for value in [None, Some(""), Some("0"), Some("false"), Some("yes")] {
            assert!(!is_publish_enabled(value), "value: {value:?}");
        }
    }
}
