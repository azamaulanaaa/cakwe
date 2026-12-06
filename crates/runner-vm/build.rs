//! Reject non-Unix hosts explicitly.
//!
//! The guest control transport is libkrun's vsock-to-Unix mapping.

fn main() -> Result<(), &'static str> {
    if std::env::var_os("CARGO_CFG_UNIX").is_none() {
        return Err(
            "runner-vm currently requires a Unix host: the guest control \
             transport is a Unix socket.",
        );
    }

    Ok(())
}
