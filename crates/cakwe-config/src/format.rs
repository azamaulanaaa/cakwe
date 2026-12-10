//! YAML text formatting.
//!
//! Format text with [`format_yaml`]. The function formats the syntax only.
//! The function keeps comments. The function keeps block scalars. The
//! function keeps quoting. The function keeps flow style. The function
//! does not check the values in a `cakwe` configuration.

use std::cell::RefCell;
use std::rc::Rc;

use serde::de::{DeserializeSeed, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

use crate::error::{Error, Result};

/// The default indent width, in spaces.
const DEFAULT_INDENT_WIDTH: usize = 2;

/// The largest valid indent width, in spaces.
const MAX_INDENT_WIDTH: usize = 8;

/// The line break style for formatted text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LineBreak {
    /// Use LF line breaks.
    Lf,
    /// Use CRLF line breaks.
    Crlf,
}

/// The options for YAML formatting.
///
/// Start with [`FormatOptions::builder`]. The default value uses an indent
/// width of 2. The default value uses LF line breaks. The default value
/// sets no print width limit. No limit means no line wraps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatOptions {
    indent_width: usize,
    print_width: usize,
    line_break: LineBreak,
}

impl FormatOptions {
    /// Create the default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a builder for the options.
    pub fn builder() -> FormatOptionsBuilder {
        FormatOptionsBuilder::new()
    }

    /// Return the indent width, in spaces.
    pub fn indent_width(&self) -> usize {
        self.indent_width
    }

    /// Return the print width limit.
    ///
    /// The value [`usize::MAX`] sets no limit. The formatter then wraps
    /// no line.
    pub fn print_width(&self) -> usize {
        self.print_width
    }

    /// Return the line break style.
    pub fn line_break(&self) -> LineBreak {
        self.line_break
    }
}

impl Default for FormatOptions {
    fn default() -> Self {
        Self {
            indent_width: DEFAULT_INDENT_WIDTH,
            print_width: usize::MAX,
            line_break: LineBreak::Lf,
        }
    }
}

/// A builder for [`FormatOptions`].
///
/// Each setter takes the builder and returns the builder. The last call
/// wins. Call [`FormatOptionsBuilder::build`] to get validated options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatOptionsBuilder {
    indent_width: usize,
    print_width: usize,
    line_break: LineBreak,
}

impl FormatOptionsBuilder {
    /// Create a builder with the default values.
    pub fn new() -> Self {
        Self {
            indent_width: DEFAULT_INDENT_WIDTH,
            print_width: usize::MAX,
            line_break: LineBreak::Lf,
        }
    }

    /// Set the indent width, in spaces.
    ///
    /// Valid values are 1 to 8. The last call wins.
    pub fn indent_width(mut self, indent_width: usize) -> Self {
        self.indent_width = indent_width;
        self
    }

    /// Set the print width limit.
    ///
    /// A valid value is greater than zero. The value [`usize::MAX`] sets
    /// no limit. The formatter then wraps no line. The last call wins.
    pub fn print_width(mut self, print_width: usize) -> Self {
        self.print_width = print_width;
        self
    }

    /// Set the line break style.
    ///
    /// The last call wins.
    pub fn line_break(mut self, line_break: LineBreak) -> Self {
        self.line_break = line_break;
        self
    }

    /// Build validated options.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidIndentWidth`] when the indent width is not
    /// from 1 to 8.
    /// Returns [`Error::InvalidPrintWidth`] when the print width is zero.
    pub fn build(self) -> Result<FormatOptions> {
        if self.indent_width == 0 || self.indent_width > MAX_INDENT_WIDTH {
            return Err(Error::InvalidIndentWidth(self.indent_width));
        }
        if self.print_width == 0 {
            return Err(Error::InvalidPrintWidth(self.print_width));
        }
        Ok(FormatOptions {
            indent_width: self.indent_width,
            print_width: self.print_width,
            line_break: self.line_break,
        })
    }
}

impl Default for FormatOptionsBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Format YAML text.
///
/// The function keeps comments. The function keeps block scalars. The
/// function keeps quoting. The function keeps flow style. The function
/// changes indent and spacing only. The function checks the syntax only.
/// The function does not check the values in a `cakwe` configuration.
///
/// # Errors
///
/// Returns [`Error::Yaml`] when the text is not valid YAML.
/// Returns [`Error::DuplicateKey`] when one mapping lists a key two times.
/// Returns [`Error::MultipleDocuments`] when the text has two documents.
pub fn format_yaml(text: &str, options: &FormatOptions) -> Result<String> {
    check_yaml_text(text)?;
    let pretty_options = pretty_options(options);
    // The formatter error type is private to that crate. The closure converts
    // each error to text without naming the type.
    pretty_yaml::format_text(text, &pretty_options).map_err(|error| {
        Error::Yaml(<serde_norway::Error as serde::de::Error>::custom(
            error.to_string(),
        ))
    })
}

/// Map the options to the formatter options.
///
/// The mapping keeps the library types inside this module.
fn pretty_options(options: &FormatOptions) -> pretty_yaml::config::FormatOptions {
    let mut pretty = pretty_yaml::config::FormatOptions::default();
    pretty.layout.indent_width = options.indent_width;
    pretty.layout.print_width = options.print_width;
    pretty.layout.line_break = match options.line_break {
        LineBreak::Lf => pretty_yaml::config::LineBreak::Lf,
        LineBreak::Crlf => pretty_yaml::config::LineBreak::Crlf,
    };
    pretty
}

/// Check the syntax of one YAML text.
///
/// The check parses each document with a strict parser. The check records
/// the first duplicate key that one mapping lists. The check rejects text
/// with more than one document.
fn check_yaml_text(text: &str) -> Result<()> {
    let duplicate: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let mut documents = 0_usize;
    for document in serde_norway::Deserializer::from_str(text) {
        documents += 1;
        let seed = CheckedSeed {
            duplicate: duplicate.clone(),
        };
        if let Err(error) = seed.deserialize(document) {
            if let Some(key) = duplicate.borrow_mut().take() {
                return Err(Error::DuplicateKey(key));
            }
            return Err(Error::Yaml(error));
        }
    }
    if documents > 1 {
        return Err(Error::MultipleDocuments);
    }
    Ok(())
}

/// One YAML value for the syntax check.
///
/// The check keeps each value only to compare mapping keys. Integers keep
/// one decimal text form. The text form matches `1`, `0x1`, and `01` as
/// the same key.
#[derive(Debug, PartialEq)]
enum CheckedValue {
    Null,
    Bool(bool),
    Int(String),
    Float(u64),
    Text(String),
    Bytes(Vec<u8>),
    Seq(Vec<CheckedValue>),
    Map(Vec<(CheckedValue, CheckedValue)>),
    Tagged(String, Box<CheckedValue>),
}

/// Render one key for an error message.
fn render_key(key: &CheckedValue) -> String {
    match key {
        CheckedValue::Null => "null".to_owned(),
        CheckedValue::Bool(value) => value.to_string(),
        CheckedValue::Int(value) => value.clone(),
        CheckedValue::Float(bits) => f64::from_bits(*bits).to_string(),
        CheckedValue::Text(value) => value.clone(),
        CheckedValue::Bytes(value) => String::from_utf8_lossy(value).into_owned(),
        CheckedValue::Seq(_) => "a sequence".to_owned(),
        CheckedValue::Map(_) => "a mapping".to_owned(),
        CheckedValue::Tagged(_, inner) => render_key(inner),
    }
}

/// The seed for one checked value.
///
/// Each seed shares one duplicate slot. A visitor writes the first
/// duplicate key to the slot.
#[derive(Clone)]
struct CheckedSeed {
    duplicate: Rc<RefCell<Option<String>>>,
}

impl<'de> DeserializeSeed<'de> for CheckedSeed {
    type Value = CheckedValue;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(CheckedVisitor {
            duplicate: self.duplicate,
        })
    }
}

/// The visitor for one checked value.
struct CheckedVisitor {
    duplicate: Rc<RefCell<Option<String>>>,
}

/// The seed for one tag name.
struct TagSeed;

impl<'de> DeserializeSeed<'de> for TagSeed {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct TagVisitor;

        impl Visitor<'_> for TagVisitor {
            type Value = String;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a tag name")
            }

            fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E> {
                Ok(value.to_owned())
            }

            fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E> {
                Ok(value)
            }
        }

        deserializer.deserialize_any(TagVisitor)
    }
}

impl<'de> Visitor<'de> for CheckedVisitor {
    type Value = CheckedValue;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a YAML value")
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Int(value.to_string()))
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Int(value.to_string()))
    }

    fn visit_i128<E>(self, value: i128) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Int(value.to_string()))
    }

    fn visit_u128<E>(self, value: u128) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Int(value.to_string()))
    }

    fn visit_f64<E>(self, value: f64) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Float(value.to_bits()))
    }

    fn visit_char<E>(self, value: char) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Text(value.to_string()))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Text(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Text(value))
    }

    fn visit_bytes<E>(self, value: &[u8]) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Bytes(value.to_vec()))
    }

    fn visit_byte_buf<E>(self, value: Vec<u8>) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Bytes(value))
    }

    fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Null)
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(CheckedValue::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        CheckedSeed {
            duplicate: self.duplicate,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(CheckedSeed {
            duplicate: self.duplicate.clone(),
        })? {
            items.push(item);
        }
        Ok(CheckedValue::Seq(items))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut entries: Vec<(CheckedValue, CheckedValue)> = Vec::new();
        while let Some((key, value)) = map.next_entry_seed(
            CheckedSeed {
                duplicate: self.duplicate.clone(),
            },
            CheckedSeed {
                duplicate: self.duplicate.clone(),
            },
        )? {
            if entries.iter().any(|(seen, _)| seen == &key) {
                let mut slot = self.duplicate.borrow_mut();
                if slot.is_none() {
                    *slot = Some(render_key(&key));
                }
                return Err(<A::Error as serde::de::Error>::custom(
                    "duplicate key found",
                ));
            }
            entries.push((key, value));
        }
        Ok(CheckedValue::Map(entries))
    }

    fn visit_enum<A>(self, data: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        let (tag, variant) = data.variant_seed(TagSeed)?;
        let content = variant.newtype_variant_seed(CheckedSeed {
            duplicate: self.duplicate.clone(),
        })?;
        Ok(CheckedValue::Tagged(tag, Box::new(content)))
    }
}

#[cfg(test)]
mod tests {
    use super::{FormatOptions, LineBreak, format_yaml};
    use crate::CakweConfig;
    use crate::error::Error;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// The committed example text.
    const EXAMPLE: &str = include_str!("../../../examples/zig/cakwe.yaml");

    /// A mangled text with valid YAML syntax.
    const MANGLED: &str = "# top comment\nversion:    \"1\"   \nimage:  alpine:3.22\ncwd:   /work\ntimeout: \"600s\"  \nenv:\n    CI:    \"true\"\n    ZIG_GLOBAL_CACHE_DIR:   \"/zig-cache\"\ndata:\n    -    dir: .\n         path: /work\nsteps:\n    -    name:    install-zig\n         cmd:   [\"apk\",   \"add\",  \"--no-cache\",  \"zig\"]\n    -    name: test\n         cmd: [\"zig\", \"build\", \"--cache-dir\", \"/tmp/zig-test-cache\", \"test\"]\n         volumes:\n            -    name: zig-cache\n                 path: /zig-cache\n";

    /// The canonical text for [`MANGLED`].
    const CANONICAL: &str = "# top comment\nversion: \"1\"\nimage: alpine:3.22\ncwd: /work\ntimeout: \"600s\"\nenv:\n  CI: \"true\"\n  ZIG_GLOBAL_CACHE_DIR: \"/zig-cache\"\ndata:\n  - dir: .\n    path: /work\nsteps:\n  - name: install-zig\n    cmd: [\"apk\", \"add\", \"--no-cache\", \"zig\"]\n  - name: test\n    cmd: [\"zig\", \"build\", \"--cache-dir\", \"/tmp/zig-test-cache\", \"test\"]\n    volumes:\n      - name: zig-cache\n        path: /zig-cache\n";

    #[test]
    fn format_yaml_keeps_the_committed_example_unchanged() -> TestResult {
        let formatted = format_yaml(EXAMPLE, &FormatOptions::default())?;
        assert_eq!(formatted, EXAMPLE);
        Ok(())
    }

    #[test]
    fn format_yaml_canonicalizes_mangled_indent_and_spacing() -> TestResult {
        let formatted = format_yaml(MANGLED, &FormatOptions::default())?;
        assert_eq!(formatted, CANONICAL, "input: {MANGLED:?}");
        Ok(())
    }

    #[test]
    fn format_yaml_keeps_literal_block_scalar_lines() -> TestResult {
        let text = "version: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: script\n    run: |\n      echo  hello   world\n        indented   line\n\n      echo done\n";
        let formatted = format_yaml(text, &FormatOptions::default())?;
        assert_eq!(formatted, text);
        assert!(
            formatted.contains("\n      echo  hello   world\n        indented   line\n"),
            "the block lines must stay byte-identical: {formatted:?}"
        );
        Ok(())
    }

    #[test]
    fn format_yaml_keeps_standalone_and_inline_comments() -> TestResult {
        let text = "# top comment\nversion: \"1\" # inline version comment\n# section comment\nimage: alpine:3.20 # the image\nsteps:\n  # comment before step\n  - name: test # inline step\n    run: \"true\" # inline run\n# trailing comment\n";
        let formatted = format_yaml(text, &FormatOptions::default())?;
        assert_eq!(formatted, text);
        Ok(())
    }

    #[test]
    fn format_yaml_is_idempotent() -> TestResult {
        let options = FormatOptions::default();
        let once = format_yaml(MANGLED, &options)?;
        let twice = format_yaml(&once, &options)?;
        assert_eq!(twice, once);
        let example_once = format_yaml(EXAMPLE, &options)?;
        let example_twice = format_yaml(&example_once, &options)?;
        assert_eq!(example_twice, example_once);
        Ok(())
    }

    #[test]
    fn format_yaml_preserves_the_configuration_value() -> TestResult {
        for text in [EXAMPLE, MANGLED, CANONICAL] {
            let formatted = format_yaml(text, &FormatOptions::default())?;
            assert_eq!(
                CakweConfig::from_yaml(&formatted)?,
                CakweConfig::from_yaml(text)?
            );
        }
        Ok(())
    }

    #[test]
    fn format_yaml_formats_text_with_an_invalid_timeout() -> TestResult {
        let text = "version: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: test\n    run: \"true\"\n    timeout: \"0s\"\n";
        let formatted = format_yaml(text, &FormatOptions::default())?;
        assert_eq!(formatted, text);
        assert!(
            CakweConfig::from_yaml(&formatted).is_err(),
            "the value check must still reject a zero timeout"
        );
        Ok(())
    }

    #[test]
    fn format_yaml_keeps_size_text_as_a_string() -> TestResult {
        let text = "version: \"1\"\nimage: alpine:3.20\nvolumes:\n  - name: cache\n    path: /cache\n    size: 8GiB\nsteps:\n  - name: test\n    run: \"true\"\n    volumes:\n      - name: cache\n        path: /cache\n        size: \"8GiB\"\n";
        let formatted = format_yaml(text, &FormatOptions::default())?;
        assert_eq!(formatted, text);
        assert!(formatted.contains("size: 8GiB"), "output: {formatted}");
        Ok(())
    }

    #[test]
    fn format_yaml_preserves_anchors_aliases_and_tags() -> TestResult {
        let text = "version: \"1\"\nimage: &img alpine:3.20\nenv:\n  FOO: &foo !!str 123\n  BAR: !mytag hello\nsteps:\n  - name: test\n    run: \"true\"\n    env:\n      BAZ: *foo\n";
        let formatted = format_yaml(text, &FormatOptions::default())?;
        assert_eq!(formatted, text);
        Ok(())
    }

    #[test]
    fn format_yaml_keeps_long_lines() -> TestResult {
        let prose = "This is a very long comment sentence that explains the step in considerable detail and goes on and on without any line break at all anywhere in the text supplied here today now.";
        let text = format!(
            "# {prose}\nversion: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: clippy-check-that-is-very-long-name-for-a-step-in-a-config\n    cmd: [\"cargo\", \"clippy\", \"--all-targets\", \"--all-features\", \"--locked\", \"--\", \"-D\", \"warnings\", \"-D\", \"clippy::all\", \"-D\", \"clippy::pedantic\", \"--target\", \"x86_64-unknown-linux-gnu\", \"--message-format\", \"short\"]\n    run: \"true\" # {prose}\n"
        );
        let formatted = format_yaml(&text, &FormatOptions::default())?;
        assert_eq!(formatted, text);
        Ok(())
    }

    #[test]
    fn format_yaml_rejects_a_duplicate_key() -> TestResult {
        let top = "version: \"1\"\nversion: \"1\"\nimage: alpine:3.20\nsteps:\n  - name: test\n    run: \"true\"\n";
        let nested = "version: \"1\"\nimage: alpine:3.20\nenv:\n  FOO: \"1\"\n  FOO: \"2\"\nsteps:\n  - name: test\n    run: \"true\"\n";
        let flow = "version: \"1\"\nimage: alpine:3.20\nenv: {FOO: \"1\", FOO: \"2\"}\nsteps:\n  - name: test\n    run: \"true\"\n";
        for (text, key) in [(top, "version"), (nested, "FOO"), (flow, "FOO")] {
            let result = format_yaml(text, &FormatOptions::default());
            assert!(
                matches!(&result, Err(Error::DuplicateKey(name)) if name == key),
                "the duplicate key must fail with `{key}`: {result:?}"
            );
            let error = match result {
                Err(error) => error,
                Ok(formatted) => {
                    return Err(format!("the duplicate key must fail: {formatted}").into());
                }
            };
            assert_eq!(error.code(), "config.duplicate_key");
        }
        Ok(())
    }

    #[test]
    fn format_yaml_rejects_multiple_documents() {
        for text in [
            "version: \"1\"\nimage: alpine:3.20\n---\nimage: busybox\n",
            "---\nversion: \"1\"\n---\nversion: \"1\"\n",
        ] {
            let result = format_yaml(text, &FormatOptions::default());
            assert!(
                matches!(result, Err(Error::MultipleDocuments)),
                "multiple documents must fail: {result:?}"
            );
        }
    }

    #[test]
    fn format_yaml_rejects_invalid_yaml_syntax() {
        for text in [
            "version: [",
            "version: \"1\"\nimage: alpine:3.20\nsteps:\n\t- name: test\n",
            "version: \"1\"\nimage: alpine:3.20\n steps:\n  - name: test\n",
            "version: \"1\"\nimage: *missing\n",
        ] {
            let result = format_yaml(text, &FormatOptions::default());
            assert!(
                matches!(result, Err(Error::Yaml(_))),
                "invalid syntax must fail as YAML: {result:?} for {text:?}"
            );
        }
    }

    #[test]
    fn format_options_builder_uses_the_defaults() -> TestResult {
        let options = FormatOptions::builder().build()?;
        assert_eq!(options, FormatOptions::default());
        assert_eq!(FormatOptions::new(), FormatOptions::default());
        assert_eq!(options.indent_width(), 2);
        assert_eq!(options.print_width(), usize::MAX);
        assert_eq!(options.line_break(), LineBreak::Lf);
        Ok(())
    }

    #[test]
    fn format_options_builder_rejects_an_invalid_indent_width() {
        for width in [0_usize, 9] {
            let result = FormatOptions::builder().indent_width(width).build();
            assert!(
                matches!(&result, Err(Error::InvalidIndentWidth(value)) if *value == width),
                "the indent width must fail: {result:?}"
            );
        }
    }

    #[test]
    fn format_options_builder_rejects_a_zero_print_width() {
        let result = FormatOptions::builder().print_width(0).build();
        assert!(
            matches!(result, Err(Error::InvalidPrintWidth(0))),
            "a zero print width must fail: {result:?}"
        );
    }

    #[test]
    fn format_yaml_uses_the_builder_indent_width() -> TestResult {
        let options = FormatOptions::builder().indent_width(4).build()?;
        let formatted = format_yaml("env:\n  CI: \"true\"\n", &options)?;
        assert_eq!(formatted, "env:\n    CI: \"true\"\n");
        Ok(())
    }

    #[test]
    fn format_yaml_uses_crlf_line_breaks() -> TestResult {
        let options = FormatOptions::builder()
            .line_break(LineBreak::Crlf)
            .build()?;
        let formatted = format_yaml("env:\n  CI: \"true\"\n", &options)?;
        assert_eq!(formatted, "env:\r\n  CI: \"true\"\r\n");
        Ok(())
    }
}
