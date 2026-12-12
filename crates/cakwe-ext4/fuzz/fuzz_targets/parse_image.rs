//! Fuzz harness for the image reader.
//!
//! Run with cargo-fuzz from this directory:
//!
//! ```text
//! cargo fuzz run parse_image -- -max_total_time=60
//! ```
//!
//! The harness copies the arbitrary input into memory storage and
//! opens it with the reader. After a successful open it also lists
//! the root directory and reads the first regular entry it finds.
//! Every error result is ignored. The harness checks that parsing
//! arbitrary bytes never panics. A panic is the finding.
//!
//! Verification outcome: cargo-fuzz was not available on the
//! verification host (`cargo fuzz` reports no such command), so no
//! fuzzing run was executed. This harness was compile-checked with
//! `cargo check` in this directory on 2026-12-12 instead.

#![no_main]

use cakwe_ext4::{BlockStorage, MemoryStorage, Reader, ROOT_INODE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 1024 * 1024 {
        return;
    }
    let Ok(mut storage) = MemoryStorage::try_new(data.len() as u64) else {
        return;
    };
    if !data.is_empty() {
        let _ = storage.write_at(0, data);
    }
    let Ok(mut reader) = Reader::open(storage) else {
        return;
    };
    if let Ok(entries) = reader.read_dir(ROOT_INODE) {
        for entry in entries {
            if entry.name() == b"." || entry.name() == b".." {
                continue;
            }
            let mut buffer = [0_u8; 64];
            let _ = reader.read_file(entry.inode(), 0, &mut buffer);
            let _ = reader.read_inode(entry.inode());
            break;
        }
    }
});
