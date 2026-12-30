# cakwe-platform

This crate parses and classifies host and workload platforms for image resolution.

The crate provides one parser and one architecture table for the cakwe crates.
A workload platform is Linux with a qemu-user target.
The guest platform is `linux/<host architecture>` and runs natively.

## Main API

- `Platform` is a guest or workload platform in OCI form: `<os>/<architecture>[/<variant>]`.
- `Platform::parse_workload` parses one workload platform and rejects unsupported platforms.
- `Platform::guest` returns the native guest platform.
- `Platform::execution` returns `Execution::Native`, `Execution::Emulated(Binfmt)`, or `Execution::Unsupported`.
- `Platform::qemu_target` returns the qemu-user target name for a Linux platform.
- `Platform::matches` checks whether a candidate platform satisfies a requested platform.
- `Os` and `Architecture` are the OCI operating system and CPU architecture values.
- `Architecture::qemu_target` returns the qemu-user target for an architecture.
- `Binfmt` holds the qemu `binfmt_misc` magic and mask pair.
- `Error`, `PlatformError`, and `Result` are the error types.

## Usage

```rust
use cakwe_platform::{Architecture, Os, Platform};

fn example() -> Result<(), Box<dyn std::error::Error>> {
    let platform = Platform::parse_workload("linux/amd64")?;
    assert_eq!(platform.os(), &Os::Linux);
    assert_eq!(platform.architecture(), &Architecture::Amd64);
    assert_eq!(platform.qemu_target(), Some("x86_64"));

    let arm64 = Platform::with_variant(Os::Linux, Architecture::Arm64, "v8");
    assert_eq!(arm64.to_string(), "linux/arm64/v8");
    Ok(())
}
```

## Features and platforms

The crate has no Cargo features and no platform-specific code.

`Platform::parse_workload` accepts a native Linux platform and an emulated Linux platform.
It rejects a non-Linux platform and an architecture without a qemu-user target.
`Platform::guest` uses the host architecture from `std::env::consts::ARCH`.
The guest kernel is always Linux.

See [Foreign-architecture workloads](../../docs/configuration.md#foreign-architecture-workloads) for workload platform behavior.

## Documentation

- [Documentation index](../../docs/README.md)
- [Rust SDK](../../docs/sdk.md)
- [Configuration](../../docs/configuration.md)

## License

This crate is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
