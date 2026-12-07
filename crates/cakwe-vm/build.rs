//! Reject hosts that libkrun cannot run on, and embed libkrunfw when asked.
//!
//! Supported hosts are Unix (KVM on Linux, HVF on macOS) and Windows
//! (Windows Hypervisor Platform). The guest control transport is the
//! AF_UNIX socket the VMM maps to the guest control vsock port: a real
//! Unix socket on Unix hosts, and WinSock AF_UNIX (Windows 10 1809+) on
//! Windows hosts.
//!
//! When `CAKWE_LIBKRUNFW_BIN` names a libkrunfw shared library for the
//! target (`libkrunfw.so.6.x` on Linux, `libkrunfw.dll` on Windows,
//! `libkrunfw.6.dylib` on macOS), it is copied into `OUT_DIR` and the
//! generated `kernel_data.rs` embeds it in the binary. The parent
//! process extracts it at VM start and points the worker's dynamic
//! loader search path at the extraction directory, so the binary needs
//! no system-installed libkrunfw. Without the variable, libkrun loads
//! the system libkrunfw by soname exactly as before.

use std::path::PathBuf;

fn main() -> Result<(), String> {
    if std::env::var_os("CARGO_CFG_UNIX").is_none()
        && std::env::var_os("CARGO_CFG_WINDOWS").is_none()
    {
        return Err(
            "cakwe-vm requires a Unix or Windows host: libkrun boots VMs \
             through KVM/HVF or the Windows Hypervisor Platform."
                .to_owned(),
        );
    }

    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?);
    let data_file = out_dir.join("kernel_data.rs");

    println!("cargo:rerun-if-env-changed=CAKWE_LIBKRUNFW_BIN");
    let embedded = match std::env::var_os("CAKWE_LIBKRUNFW_BIN") {
        Some(path) => {
            // Rebuild when the artifact itself changes, not only when
            // the variable changes: pointing the variable at a rebuilt
            // libkrunfw must re-embed it.
            println!("cargo:rerun-if-changed={}", PathBuf::from(&path).display());
            let data = std::fs::read(&path).map_err(|error| {
                format!(
                    "CAKWE_LIBKRUNFW_BIN `{}` cannot be read: {error}",
                    PathBuf::from(&path).display()
                )
            })?;
            if data.is_empty() {
                return Err(format!(
                    "CAKWE_LIBKRUNFW_BIN `{}` is empty. Point it at a libkrunfw \
                     shared library for this target (ABI 6)",
                    PathBuf::from(&path).display()
                ));
            }
            let dest = out_dir.join("libkrunfw.bin");
            std::fs::write(&dest, &data)
                .map_err(|error| format!("cannot copy libkrunfw into OUT_DIR: {error}"))?;
            Some(dest)
        }
        None => None,
    };

    let body = match embedded {
        Some(_) => {
            "pub(crate) static EMBEDDED_LIBKRUNFW: Option<&[u8]> = \
                    Some(include_bytes!(\"libkrunfw.bin\"));\n"
        }
        None => "pub(crate) static EMBEDDED_LIBKRUNFW: Option<&[u8]> = None;\n",
    };
    std::fs::write(&data_file, body)
        .map_err(|error| format!("cannot write kernel_data.rs: {error}"))?;

    Ok(())
}
