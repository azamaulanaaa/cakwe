# cakwe-versions

This crate parses generic pin files, describes SPDX license metadata, and bundles verified prebuilt payloads.

The parser reads a limited TOML subset with section headers and quoted assignments.
It stores every section and every key and requires none of them.
Each consumer reads the values it uses.

The license types describe SPDX identifiers and expressions.
They preserve unknown identifiers and malformed expressions as raw text.
They do not enforce a license policy.

## Main API

- `Versions` holds the parsed sections and keys with `get` and `require`.
- `parse_versions_text` parses pin file text.
- `read_versions_file` reads and parses a pin file.
- `VersionsError` reports a missing value, an invalid line, or a read failure.
- `write_missing_value_message` and `write_invalid_line_message` format the standard error messages.
- `License` is one known or unknown SPDX identifier.
- `LicenseExpression` is an identifier, an `AND` or `OR` expression, a `WITH` expression, or raw text.
- `Licenses` holds the raw license text and its parsed expression.
- `LicenseError` reports an empty license expression.

The `bundle-prebuild` feature adds:

- `PayloadMetadata` holds the version, logical SHA-256 value, and licenses.
- `BundledPayload` pairs metadata with zstd-compressed bytes and provides `verify` and `extract_to`.
- `BundledPayloadError` reports verification and extraction failures.

## Usage

```rust
use cakwe_versions::{Licenses, parse_versions_text};

fn example() -> Result<(), Box<dyn std::error::Error>> {
    let versions = parse_versions_text(
        "[kernel]\nversion = \"7.3.8\"\nlicense = \"GPL-2.0-only\"\n",
    )?;
    assert_eq!(versions.require("kernel", "version")?, "7.3.8");
    assert_eq!(versions.get("kernel", "ref"), None);

    let licenses: Licenses = "MIT OR Apache-2.0".parse()?;
    assert_eq!(licenses.raw(), "MIT OR Apache-2.0");
    Ok(())
}
```

## Features and platforms

The default feature set is empty.
The `bundle-prebuild` feature enables the bundled payload container and adds the optional `sha2` and `zstd` dependencies.

The pin parser and license types are portable.
`BundledPayload::extract_to` writes a temporary file beside the target and renames it into place.
On Unix hosts it sets the extracted file mode to `0o644`.
On other hosts it keeps the default file mode.

## Documentation

See the repository documentation for the documentation index and the Rust SDK.

## License

This crate is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
