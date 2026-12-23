//! Library link stage for the libkrunfw driver.
//!
//! The stage copies the ABI wrapper next to `blob.bin` and `meta.h`.
//! The stage links the library through the `cakwe-clang` linker.
//! The libkrunfw compile arguments stay in this module.

use crate::config::LinkConfig;
use crate::error::DriverError;
use crate::target::Target;
use cakwe_clang::fsutil::{read_file_limited, write_atomic};
use cakwe_clang::{Clang, Os, RuntimeDir};
use cakwe_clang::{LinkKind, LinkerBuilder};
use std::path::{Path, PathBuf};

/// Copy the ABI wrapper and link the libkrunfw library.
///
/// The copy sits next to `blob.bin` and `meta.h` in `out_dir`.
/// The link runs in `out_dir`.
/// The `.incbin` directive in `abi.c` finds `blob.bin` there.
/// The load and entry defines come from `meta.h`.
/// The function returns the library path.
///
/// # Errors
///
/// The function returns the error of the first failed step.
pub fn link_libkrunfw(
    clang: &Clang,
    target: Target,
    config: &LinkConfig,
    driver: &Path,
    out_dir: &Path,
    runtime_dir: Option<&RuntimeDir>,
) -> Result<PathBuf, DriverError> {
    let lib_c_src = driver.join("abi.c");
    let lib_c = out_dir.join("abi.c");
    let lib_source = read_file_limited(&lib_c_src, 1 << 20)?;
    write_atomic(&lib_c, &lib_source)?;

    let toolkit_target = target.clang_target();
    let kind = if toolkit_target.os() == Os::Macos {
        LinkKind::DynamicLibrary
    } else {
        LinkKind::SharedLibrary
    };
    let mut builder = LinkerBuilder::new()
        .clang(clang.clone())
        .target(toolkit_target)
        .kind(kind)
        .output_name(config.lib_name.clone())
        .sources(vec![lib_c])
        .compile_args(vec!["-O2".to_owned(), "-fvisibility=hidden".to_owned()])
        .args(config.args.clone());
    if let Some(soname) = &config.soname {
        builder = builder.soname(soname.clone());
    }
    if let Some(runtime) = runtime_dir {
        builder = builder.runtime_dir(runtime.clone());
    }
    let linker = builder.build()?;
    Ok(linker.link(out_dir)?)
}

/// Return the extra stamp parts of the library stage, in stamp order.
///
/// The parts hold the kernel stamp, the bundle stamp, and the artifact hash.
/// The parts hold the canonical link section text.
/// The link section holds the target, the library name, the soname,
/// and the extra arguments.
pub fn lib_stamp_parts(
    kernel_stamp: &str,
    bundle_stamp: &str,
    artifact_sha: &str,
    link_canonical: &str,
) -> Vec<String> {
    vec![
        kernel_stamp.to_owned(),
        bundle_stamp.to_owned(),
        artifact_sha.to_owned(),
        link_canonical.to_owned(),
    ]
}
