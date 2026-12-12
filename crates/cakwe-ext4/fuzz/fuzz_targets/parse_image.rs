//! Fuzz harness for the image reader.
//!
//! Run with cargo-fuzz from this directory:
//!
//! ```text
//! cargo fuzz run parse_image -- -max_total_time=60
//! ```
//!
//! The harness copies the arbitrary input into memory storage and
//! opens it with the reader. After a successful open it walks
//! directories with a bounded worklist (at most 16 directories, so
//! cyclic corrupt images terminate): it lists each directory, probes
//! `lookup` with `.`, a found entry name, and a missing name, and
//! reads regular-file entries at non-zero offsets. Every result is
//! ignored. The harness checks that parsing arbitrary bytes never
//! panics. A panic is the finding.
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
    let mut worklist: Vec<u32> = vec![ROOT_INODE];
    let mut visited = 0_usize;
    while let Some(directory) = worklist.pop() {
        if visited >= 16 {
            break;
        }
        visited += 1;
        let Ok(entries) = reader.read_dir(directory) else {
            continue;
        };
        let _ = reader.lookup(directory, b".");
        let _ = reader.lookup(directory, b"nonexistent-probe-xyz");
        if let Some(first) = entries.first() {
            let _ = reader.lookup(directory, first.name());
        }
        for entry in entries {
            if entry.name() == b"." || entry.name() == b".." {
                continue;
            }
            let _ = reader.read_inode(entry.inode());
            let mut buffer = [0_u8; 64];
            let _ = reader.read_file(entry.inode(), 1, &mut buffer);
            let _ = reader.read_file(entry.inode(), 4096, &mut buffer);
            if entry.file_type() == cakwe_ext4::DirFileType::Directory {
                worklist.push(entry.inode());
            }
        }
    }
});
