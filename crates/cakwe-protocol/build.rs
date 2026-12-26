// SPDX-License-Identifier: MIT OR Apache-2.0
//! Build script. Generate the Rust types for `proto/cakwe_guest.proto`.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = prost_build::Config::new();
    // A build must not require a system `protoc` install. Use the vendored
    // binary unless the builder sets `PROTOC` to another compiler.
    if std::env::var_os("PROTOC").is_none() {
        config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    }
    println!("cargo:rerun-if-env-changed=PROTOC");
    config.compile_protos(&["proto/cakwe_guest.proto"], &["proto"])?;
    println!("cargo:rerun-if-changed=proto/cakwe_guest.proto");
    Ok(())
}
