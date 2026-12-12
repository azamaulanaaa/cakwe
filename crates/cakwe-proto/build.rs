//! Build script. Generate the Rust types for `proto/cakwe.proto`.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = tonic_prost_build::Config::new();
    // A build must not require a system `protoc` install. Use the vendored
    // binary unless the builder sets `PROTOC` to another compiler.
    if std::env::var_os("PROTOC").is_none() {
        config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    }
    println!("cargo:rerun-if-env-changed=PROTOC");
    tonic_prost_build::configure().compile_with_config(
        config,
        &["proto/cakwe.proto"],
        &["proto"],
    )?;
    println!("cargo:rerun-if-changed=proto/cakwe.proto");
    Ok(())
}
