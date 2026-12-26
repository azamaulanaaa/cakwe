//! Cache disk tests that do not need a network.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use cakwe_disk::{DiskCache, DiskError, GROUP_ALIGN, MIN_IMAGE_SIZE};
use cakwe_progress::{Progress, ProgressEvent};
use cakwe_store::Store;
use flate2::Compression;
use flate2::write::GzEncoder;
use imago::file::File as ImagoFile;
use imago::qcow2::Qcow2;
use imago::{DenyImplicitOpenGate, FormatAccess, FormatCreateBuilder, FormatDriverBuilder};
use object_store::memory::InMemory;
use zstd::stream::write::Encoder as ZstdEncoder;

/// The size of one data chunk in bytes.
const MIB: u64 = 1024 * 1024;

/// The zstd level used by production disk archive compression.
const ZSTD_LEVEL: i32 = 3;

/// Check that the file starts with a qcow2 header.
fn assert_qcow2(path: &std::path::Path) -> Result<()> {
    let mut file = File::open(path)?;
    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic)?;
    assert_eq!(
        magic,
        [0x51, 0x46, 0x49, 0xfb],
        "the qcow2 magic is missing"
    );
    Ok(())
}

/// Return pseudorandom nonzero bytes for one data chunk.
fn chunk_data(chunk: u64) -> Vec<u8> {
    let mut data = vec![0_u8; MIB as usize];
    let mut state = 0x9e37_79b9_u32 ^ (chunk as u32).wrapping_mul(0x85eb_ca6b);
    for byte in &mut data {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    data
}

/// Create a sparse qcow2 source with freed clusters. Return the first data chunk.
fn create_sparse_source(path: &Path) -> Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    let storage = ImagoFile::try_from(file)?;
    let driver = Qcow2::<ImagoFile>::create_builder(storage)
        .size(MIN_IMAGE_SIZE)
        .create_open(DenyImplicitOpenGate::default(), |image| {
            Ok(Qcow2::<ImagoFile>::builder(image).backing(None).write(true))
        })?;
    let mut image = FormatAccess::new(driver);
    for chunk in 0..8 {
        let data = chunk_data(chunk);
        image.write(data.as_slice(), chunk * MIB)?;
    }
    image.discard_to_zero(MIB, 7 * MIB)?;
    image.flush()?;
    drop(image);
    Ok(chunk_data(0))
}

/// Create an empty standalone qcow2 image, optionally with a backing header.
fn create_empty_qcow2(
    path: &Path,
    cluster_size: Option<usize>,
    backing: Option<(&str, &str)>,
) -> Result<()> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    let storage = ImagoFile::try_from(file)?;
    let builder = Qcow2::<ImagoFile>::create_builder(storage).size(MIN_IMAGE_SIZE);
    let builder = match cluster_size {
        Some(size) => builder.cluster_size(size),
        None => builder,
    };
    let builder = match backing {
        Some((filename, format)) => builder.backing(filename.to_owned(), format.to_owned()),
        None => builder,
    };
    let driver = builder.create_open(DenyImplicitOpenGate::default(), |image| {
        Ok(Qcow2::<ImagoFile>::builder(image).backing(None).write(true))
    })?;
    let image = FormatAccess::new(driver);
    image.flush()?;
    drop(image);
    Ok(())
}

/// Patch one big-endian 32-bit header field in an existing image file.
fn patch_header_u32(path: &Path, offset: u64, value: u32) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&value.to_be_bytes())?;
    file.flush()?;
    Ok(())
}

/// Patch one big-endian 64-bit header field in an existing image file.
fn patch_header_u64(path: &Path, offset: u64, value: u64) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&value.to_be_bytes())?;
    file.flush()?;
    Ok(())
}

/// Read a byte range from a standalone qcow2 image.
fn read_qcow2(path: &Path, offset: u64, length: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let storage = ImagoFile::try_from(file)?;
    let driver = Qcow2::<ImagoFile>::builder(storage)
        .backing(None)
        .open(DenyImplicitOpenGate::default())?;
    let image = FormatAccess::new(driver);
    let mut data = vec![0_u8; length];
    image.read(&mut data, offset)?;
    Ok(data)
}

/// Return the zstd size of `data`.
fn zstd_length(data: &[u8]) -> Result<u64> {
    let mut encoder = ZstdEncoder::new(Vec::new(), ZSTD_LEVEL)?;
    encoder.write_all(data)?;
    let compressed = encoder.finish()?;
    Ok(compressed.len() as u64)
}

/// Return `true` when a compacted temp image sits in a tempdir in `directory`.
fn compacted_temp_exists(directory: &Path) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.path().join("disk.compact.qcow2").exists() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Assert that `directory` holds no temporary entry.
fn assert_no_temporary_entries(directory: &Path) -> Result<()> {
    let mut leftovers = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let text = name.to_string_lossy();
        if text.starts_with(".tmp") || text.starts_with(".cakwe-") {
            leftovers.push(name);
        }
    }
    assert!(
        leftovers.is_empty(),
        "the operation must leave no temporary entry in {}: {leftovers:?}",
        directory.display()
    );
    Ok(())
}

/// Save `source` under `name` and assert that the original bytes were compressed.
async fn assert_save_uses_original(store: &Store, source: &Path, name: &str) -> Result<()> {
    let original = std::fs::read(source)?;
    let cache = DiskCache::new(store.clone(), name);
    let (stored, digest) = cache.save(source).await?;

    assert!(stored > 0, "the save must store the archive for {name}");
    assert_eq!(
        digest,
        cakwe_store::Digest::hash_bytes(&original),
        "the digest must cover the unchanged input for {name}"
    );
    assert!(
        cache.exists().await?,
        "the save must publish an object for {name}"
    );
    assert_eq!(
        std::fs::read(source)?,
        original,
        "the save must leave the input unchanged for {name}"
    );
    assert_no_temporary_entries(source.parent().unwrap_or_else(|| Path::new(".")))?;
    Ok(())
}

/// Save an unsupported input and assert that it reports save events only.
async fn assert_save_without_compact_events(
    store: &Store,
    source: &Path,
    name: &str,
) -> Result<()> {
    let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
    let recorded = seen.clone();
    let progress = Progress::from_closure(move |event| {
        if let Ok(mut events) = recorded.lock() {
            events.push(event.clone());
        }
    });
    let cache = DiskCache::new(store.clone(), name).progress(progress);
    let total_bytes = std::fs::metadata(source)?.len();
    cache.save(source).await?;
    let events = match seen.lock() {
        Ok(events) => events.clone(),
        Err(_) => {
            return Err(std::io::Error::other("the progress lock is poisoned").into());
        }
    };
    assert!(
        !events.iter().any(|event| matches!(
            event,
            ProgressEvent::VolumeCompactStarted { .. }
                | ProgressEvent::VolumeCompactProgress { .. }
                | ProgressEvent::VolumeCompactFinished { .. }
        )),
        "an unsupported input must report no compact events for {name}: {events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            ProgressEvent::VolumeSaveStarted { label, total_bytes: total }
                if label.as_str() == name && *total == total_bytes
        )),
        "the save must start with the original input size for {name}: {events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            ProgressEvent::VolumeSaveFinished { label, done_bytes, total_bytes: total, .. }
                if label.as_str() == name
                    && *done_bytes == total_bytes
                    && *total == total_bytes
        )),
        "the save must finish with the original input size for {name}: {events:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn creates_loads_and_deletes() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let path = workdir.path().join("cache.qcow2");
    let size = 2 * GROUP_ALIGN;

    let mut cache = DiskCache::new(store.clone(), "target:test");
    cache = cache.size(size);

    let disk = cache.materialize(&path).await?;
    assert!(!disk.loaded(), "the first call should create the disk");
    assert_eq!(disk.size(), size);
    assert_qcow2(disk.path())?;
    assert!(store.has_named("volumes.target:test").await?);

    let (stored, _) = cache.save(disk.path()).await?;
    assert!(stored > 0);

    let again = cache.materialize(&path).await?;
    assert!(again.loaded(), "the second call should load the disk");
    assert_eq!(again.size(), size);
    assert_qcow2(again.path())?;

    cache.delete().await?;
    assert!(!cache.exists().await?);
    assert!(!store.has_named("volumes.target:test").await?);

    let recreated = cache.materialize(&path).await?;
    assert!(!recreated.loaded());

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_a_legacy_gzip_archive_as_invalid_data() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let source = workdir.path().join("legacy-source.qcow2");
    create_empty_qcow2(&source, None, None)?;
    let bytes = std::fs::read(&source)?;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&bytes)?;
    let archive = encoder.finish()?;
    assert!(
        archive.starts_with(&[0x1f, 0x8b]),
        "the fixture must hold a gzip archive"
    );

    let cache = DiskCache::new(store.clone(), "legacy:gzip");
    store.put_named(cache.key(), archive.as_slice()).await?;

    let target = workdir.path().join("loaded.qcow2");
    std::fs::write(&target, b"keep")?;
    let result = cache.materialize(&target).await;
    assert!(
        matches!(
            &result,
            Err(DiskError::Io(error))
                if error.kind() == std::io::ErrorKind::InvalidData
        ),
        "the legacy gzip object must fail with invalid data: {result:?}"
    );
    assert_eq!(
        std::fs::read(&target)?,
        b"keep",
        "a rejected legacy gzip object must keep the existing target"
    );
    assert_no_temporary_entries(workdir.path())?;
    assert!(
        store.has_named(cache.key()).await?,
        "a rejected load must not delete the store object"
    );

    // `DiskCache::materialize` only rejects the legacy gzip archive. The
    // manager owns invalidation. Model the manager step here: delete the
    // corrupt store object, then materialize a fresh cache volume.
    cache.delete().await?;
    let fresh = workdir.path().join("fresh.qcow2");
    let disk = cache.materialize(&fresh).await?;
    assert!(
        !disk.loaded(),
        "the cache must create a fresh disk after the manager deletes the corrupt object"
    );
    assert_eq!(disk.size(), MIN_IMAGE_SIZE);
    assert_qcow2(disk.path())?;
    assert_no_temporary_entries(workdir.path())?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn defaults_to_the_minimum_size() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let path = workdir.path().join("cache.qcow2");

    let cache = DiskCache::new(store, "cargo:test");
    let disk = cache.materialize(&path).await?;
    assert_eq!(disk.size(), MIN_IMAGE_SIZE);

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_an_unaligned_size() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let path = workdir.path().join("cache.qcow2");

    let mut cache = DiskCache::new(store, "bad");
    cache = cache.size(GROUP_ALIGN / 2);
    let result = cache.materialize(&path).await;
    assert!(result.is_err(), "the cache accepted an unaligned size");

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn save_compacts_freed_clusters_and_round_trips() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let source = workdir.path().join("source.qcow2");
    let first_chunk = create_sparse_source(&source)?;
    let original_bytes = std::fs::read(&source)?;
    let original_length = original_bytes.len() as u64;
    let original_zstd = zstd_length(&original_bytes)?;

    let seen = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
    let recorded = seen.clone();
    let replaced_before_start = Arc::new(AtomicBool::new(false));
    let replaced = replaced_before_start.clone();
    let progress_source = source.clone();
    let progress_directory = workdir.path().to_path_buf();
    let progress = Progress::from_closure(move |event| {
        if matches!(event, ProgressEvent::VolumeSaveStarted { .. }) {
            let source_bytes = std::fs::metadata(&progress_source)
                .map(|metadata| metadata.len())
                .unwrap_or(u64::MAX);
            let compacted_present = compacted_temp_exists(&progress_directory).unwrap_or(true);
            if source_bytes < original_length && !compacted_present {
                replaced.store(true, Ordering::SeqCst);
            }
        }
        if let Ok(mut events) = recorded.lock() {
            events.push(event.clone());
        }
    });
    let cache = DiskCache::new(store.clone(), "compact:test").progress(progress);
    let (stored, digest) = cache.save(&source).await?;
    assert!(
        stored < original_zstd,
        "the compacted archive ({stored} bytes) must be smaller than the zstd of the uncompacted source ({original_zstd} bytes)"
    );
    assert!(
        replaced_before_start.load(Ordering::SeqCst),
        "the save must replace the working image before compression starts"
    );
    let compacted_source = std::fs::read(&source)?;
    assert!(
        (compacted_source.len() as u64) < original_length,
        "the save must replace the working image with the smaller compacted image"
    );
    assert_ne!(
        compacted_source, original_bytes,
        "the working image must change after a smaller compaction"
    );
    assert_qcow2(&source)?;
    assert_eq!(
        cakwe_disk::qcow2_size(&source)?,
        MIN_IMAGE_SIZE,
        "the local compacted image must keep the virtual disk size"
    );
    assert_eq!(
        digest,
        cakwe_store::Digest::hash_bytes(&compacted_source),
        "the digest must cover the compacted qcow2 input now at the source path"
    );
    assert_eq!(
        read_qcow2(&source, 0, MIB as usize)?,
        first_chunk,
        "the local compacted image must keep the surviving data"
    );
    let local_zero = read_qcow2(&source, MIB, 4096)?;
    assert!(
        local_zero.iter().all(|byte| *byte == 0),
        "the local compacted image must keep the discarded range zero"
    );
    assert_no_temporary_entries(workdir.path())?;

    let load_cache = DiskCache::new(store, "compact:test");
    let target = workdir.path().join("loaded.qcow2");
    let loaded = load_cache.materialize(&target).await?;
    assert!(loaded.loaded(), "the second cache must load from the store");
    assert_eq!(loaded.size(), MIN_IMAGE_SIZE);
    let loaded_bytes = std::fs::read(&target)?;
    assert_eq!(
        loaded_bytes, compacted_source,
        "the stored archive must round-trip the compacted image"
    );
    assert_eq!(
        digest,
        cakwe_store::Digest::hash_bytes(&loaded_bytes),
        "the digest must cover the compacted qcow2 input"
    );
    assert_eq!(
        read_qcow2(&target, 0, MIB as usize)?,
        first_chunk,
        "the surviving data must round-trip"
    );
    let zero = read_qcow2(&target, MIB, 4096)?;
    assert!(
        zero.iter().all(|byte| *byte == 0),
        "the discarded range must stay zero"
    );
    assert_no_temporary_entries(workdir.path())?;

    let events = match seen.lock() {
        Ok(events) => events.clone(),
        Err(_) => {
            return Err(std::io::Error::other("the progress lock is poisoned").into());
        }
    };
    let expected_total = loaded_bytes.len() as u64;
    let mut compact_started = None;
    let mut compact_progress_count = 0_usize;
    let mut compact_finished = None;
    let mut last_compact_done = 0_u64;
    let mut save_started = None;
    let mut saw_save_progress = false;
    let mut save_finished = None;
    for (index, event) in events.iter().enumerate() {
        match event {
            ProgressEvent::VolumeCompactStarted { label, total_bytes } => {
                assert_eq!(
                    label, "compact:test",
                    "the compact started event must use the volume label"
                );
                assert_eq!(
                    *total_bytes, MIN_IMAGE_SIZE,
                    "the compact started event must use the source virtual size"
                );
                compact_started = Some(index);
            }
            ProgressEvent::VolumeCompactProgress {
                label,
                done_bytes,
                total_bytes,
            } => {
                assert_eq!(
                    label, "compact:test",
                    "the compact progress event must use the volume label"
                );
                assert_eq!(
                    *total_bytes, MIN_IMAGE_SIZE,
                    "each compact progress event must use the source virtual size"
                );
                assert!(
                    *done_bytes <= *total_bytes,
                    "compact progress must stay within the total"
                );
                assert!(
                    *done_bytes >= last_compact_done,
                    "compact progress must be monotonic"
                );
                last_compact_done = *done_bytes;
                compact_progress_count += 1;
            }
            ProgressEvent::VolumeCompactFinished {
                label,
                done_bytes,
                total_bytes,
                completed,
            } => {
                assert_eq!(
                    label, "compact:test",
                    "the compact finished event must use the volume label"
                );
                assert_eq!(
                    *total_bytes, MIN_IMAGE_SIZE,
                    "the compact finished event must use the source virtual size"
                );
                assert_eq!(
                    *done_bytes, MIN_IMAGE_SIZE,
                    "the compact finished event must cover the source virtual size"
                );
                assert!(*completed, "a normal compaction must report completed true");
                compact_finished = Some(index);
            }
            ProgressEvent::VolumeSaveStarted { label, total_bytes } => {
                assert_eq!(
                    label, "compact:test",
                    "the save started event must use the volume label"
                );
                assert_eq!(
                    *total_bytes, expected_total,
                    "the started event must use the zstd input size"
                );
                save_started = Some(index);
            }
            ProgressEvent::VolumeSaveProgress {
                label,
                done_bytes,
                total_bytes,
            } => {
                assert_eq!(
                    label, "compact:test",
                    "the save progress event must use the volume label"
                );
                saw_save_progress = true;
                assert_eq!(
                    *total_bytes, expected_total,
                    "each progress event must use the zstd input size"
                );
                assert!(
                    *done_bytes <= *total_bytes,
                    "progress must stay within the total"
                );
            }
            ProgressEvent::VolumeSaveFinished {
                label,
                done_bytes,
                total_bytes,
                stored_bytes,
            } => {
                assert_eq!(
                    label, "compact:test",
                    "the save finished event must use the volume label"
                );
                save_finished = Some(index);
                assert_eq!(
                    *done_bytes, expected_total,
                    "the finished event must consume the zstd input"
                );
                assert_eq!(
                    *total_bytes, expected_total,
                    "the finished event must use the zstd input size"
                );
                assert_eq!(
                    *stored_bytes, stored,
                    "the finished event must report the stored size"
                );
            }
            _ => {}
        }
    }
    let (Some(compact_started), Some(compact_finished), Some(save_started), Some(save_finished)) = (
        compact_started,
        compact_finished,
        save_started,
        save_finished,
    ) else {
        return Err(std::io::Error::other(format!(
            "the save must report every compact and save boundary: {events:?}"
        ))
        .into());
    };
    assert!(
        compact_progress_count > 0,
        "the compaction must report progress: {events:?}"
    );
    assert!(
        compact_started < compact_finished,
        "the compact start must precede the compact finish: {events:?}"
    );
    assert!(
        compact_finished < save_started,
        "the compact finish must precede the save start: {events:?}"
    );
    assert!(
        save_started < save_finished,
        "the save start must precede the save finish: {events:?}"
    );
    assert!(
        saw_save_progress,
        "the save must report progress: {events:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn save_compresses_a_non_qcow2_input_unchanged() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let source = workdir.path().join("plain.bin");
    let bytes = b"not a qcow2 image";
    std::fs::write(&source, bytes)?;

    assert_save_uses_original(&store, &source, "plain:test").await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn save_uses_original_when_compaction_is_not_smaller() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let source = workdir.path().join("small-clusters.qcow2");
    create_empty_qcow2(&source, Some(32 * 1024), None)?;
    let original = std::fs::read(&source)?;

    let started = Arc::new(AtomicBool::new(false));
    let started_flag = started.clone();
    let compacted_present = Arc::new(AtomicBool::new(false));
    let compacted_flag = compacted_present.clone();
    let progress_directory = workdir.path().to_path_buf();
    let progress = Progress::from_closure(move |event| {
        if matches!(event, ProgressEvent::VolumeSaveStarted { .. }) {
            started_flag.store(true, Ordering::SeqCst);
            if compacted_temp_exists(&progress_directory).unwrap_or(true) {
                compacted_flag.store(true, Ordering::SeqCst);
            }
        }
    });
    let cache = DiskCache::new(store.clone(), "fallback:size").progress(progress);
    let (stored, digest) = cache.save(&source).await?;

    assert!(stored > 0, "the save must store the archive");
    assert!(
        started.load(Ordering::SeqCst),
        "the save must report a started event"
    );
    assert!(
        !compacted_present.load(Ordering::SeqCst),
        "the fallback must remove the compacted temp file before compression starts"
    );
    assert_eq!(
        digest,
        cakwe_store::Digest::hash_bytes(&original),
        "the digest must cover the unchanged input"
    );
    assert_eq!(
        std::fs::read(&source)?,
        original,
        "the fallback must leave the input unchanged"
    );
    assert!(
        cache.exists().await?,
        "the save must publish an object for the fallback"
    );
    assert_no_temporary_entries(workdir.path())?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn save_compresses_unsupported_qcow2_metadata_unchanged() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;

    let backing = workdir.path().join("backing.qcow2");
    create_empty_qcow2(&backing, None, Some(("base.qcow2", "qcow2")))?;
    assert_save_uses_original(&store, &backing, "fallback:backing").await?;

    let snapshots = workdir.path().join("snapshots.qcow2");
    create_empty_qcow2(&snapshots, None, None)?;
    patch_header_u32(&snapshots, 60, 1)?;
    patch_header_u64(&snapshots, 64, 512)?;
    assert_save_uses_original(&store, &snapshots, "fallback:snapshots").await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn save_reports_no_compact_events_for_unsupported_inputs() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;

    let plain = workdir.path().join("plain.bin");
    std::fs::write(&plain, b"not a qcow2 image")?;
    assert_save_without_compact_events(&store, &plain, "plain:test").await?;

    let backing = workdir.path().join("backing.qcow2");
    create_empty_qcow2(&backing, None, Some(("base.qcow2", "qcow2")))?;
    assert_save_without_compact_events(&store, &backing, "backing:test").await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn save_compaction_error_reports_stopped_finish_and_no_save_started() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let source = workdir.path().join("source.qcow2");
    create_empty_qcow2(&source, None, None)?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = seen.clone();
    let progress_directory = workdir.path().to_path_buf();
    let progress = Progress::from_closure(move |event| {
        if matches!(event, ProgressEvent::VolumeCompactStarted { .. })
            && let Ok(entries) = std::fs::read_dir(&progress_directory)
        {
            for entry in entries.flatten() {
                let is_scratch_dir = entry.file_type().is_ok_and(|kind| kind.is_dir())
                    && entry.file_name().to_string_lossy().starts_with(".tmp");
                if is_scratch_dir {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        if let Ok(mut events) = recorded.lock() {
            events.push(event.clone());
        }
    });
    let cache = DiskCache::new(store, "error:compact").progress(progress);

    let result = cache.save(&source).await;

    assert!(
        matches!(result, Err(DiskError::Io(_))),
        "the missing compaction target directory must fail with an io error: {result:?}"
    );
    let events = match seen.lock() {
        Ok(events) => events.clone(),
        Err(_) => {
            return Err(std::io::Error::other("the progress lock is poisoned").into());
        }
    };
    assert_eq!(
        events,
        vec![
            ProgressEvent::VolumeCompactStarted {
                label: "error:compact".to_owned(),
                total_bytes: MIN_IMAGE_SIZE,
            },
            ProgressEvent::VolumeCompactFinished {
                label: "error:compact".to_owned(),
                done_bytes: 0,
                total_bytes: MIN_IMAGE_SIZE,
                completed: false,
            },
        ],
        "a compaction error after start must report started and stopped finished only"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, ProgressEvent::VolumeSaveStarted { .. })),
        "a compaction error must not report a save started event: {events:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn save_cancellation_leaves_no_object_or_temp_state() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let source = workdir.path().join("source.qcow2");
    let first_chunk = create_sparse_source(&source)?;
    let original_bytes = std::fs::read(&source)?;

    let compaction_cancel = Arc::new(AtomicBool::new(true));
    let cache = DiskCache::new(store.clone(), "cancel:compact");
    let result = cache.save_cancellable(&source, compaction_cancel).await;
    assert!(
        matches!(result, Err(DiskError::Cancelled)),
        "compaction cancellation must return Cancelled: {result:?}"
    );
    assert!(
        !cache.exists().await?,
        "a cancelled save must not publish an object"
    );
    assert_eq!(
        std::fs::read(&source)?,
        original_bytes,
        "a cancelled compaction must leave the source unchanged"
    );
    assert_no_temporary_entries(workdir.path())?;

    let compression_cancel = Arc::new(AtomicBool::new(false));
    let flag = compression_cancel.clone();
    let progress = Progress::from_closure(move |event| {
        if let ProgressEvent::VolumeSaveStarted { .. } = event {
            flag.store(true, Ordering::SeqCst);
        }
    });
    let cache = DiskCache::new(store, "cancel:compress").progress(progress);
    let result = cache.save_cancellable(&source, compression_cancel).await;
    assert!(
        matches!(result, Err(DiskError::Cancelled)),
        "compression cancellation must return Cancelled: {result:?}"
    );
    assert!(
        !cache.exists().await?,
        "a cancelled compression must not publish an object"
    );
    assert_no_temporary_entries(workdir.path())?;
    let compacted = std::fs::read(&source)?;
    assert!(
        (compacted.len() as u64) < original_bytes.len() as u64,
        "a cancellation after replacement must leave the compacted local copy"
    );
    assert_qcow2(&source)?;
    assert_eq!(
        read_qcow2(&source, 0, MIB as usize)?,
        first_chunk,
        "the compacted local copy must keep the surviving data"
    );
    let zero = read_qcow2(&source, MIB, 4096)?;
    assert!(
        zero.iter().all(|byte| *byte == 0),
        "the compacted local copy must keep the discarded range zero"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn save_cancellation_does_not_overwrite_an_existing_object() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let source = workdir.path().join("plain.bin");
    let size = 17 * 1024 * 1024;
    let mut bytes = vec![0_u8; size];
    let mut state = 0x51ea_3f27_u32;
    for byte in &mut bytes {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    std::fs::write(&source, &bytes)?;
    drop(bytes);
    let cache = DiskCache::new(store.clone(), "cancel:overwrite");
    cache.save(&source).await?;
    let mut before = Vec::new();
    assert!(
        store.get_named(cache.key(), &mut before).await?,
        "the first save must publish an object"
    );

    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    let progress = Progress::from_closure(move |event| {
        if matches!(event, ProgressEvent::VolumeSaveProgress { .. }) {
            flag.store(true, Ordering::SeqCst);
        }
    });
    let cache = DiskCache::new(store.clone(), "cancel:overwrite").progress(progress);
    let result = cache.save_cancellable(&source, cancelled).await;

    assert!(
        matches!(result, Err(DiskError::Cancelled)),
        "a cancelled save must return Cancelled: {result:?}"
    );
    let mut after = Vec::new();
    assert!(
        store.get_named(cache.key(), &mut after).await?,
        "the existing object must stay"
    );
    assert_eq!(
        after, before,
        "a cancelled save must not replace the existing object"
    );
    assert_no_temporary_entries(workdir.path())?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn save_failure_leaves_no_object_or_temp_state() -> Result<()> {
    let store = Store::new(InMemory::new());
    let workdir = tempfile::tempdir()?;
    let source = workdir.path().join("missing.qcow2");
    let cache = DiskCache::new(store, "error:missing");
    let result = cache.save(&source).await;
    assert!(
        matches!(result, Err(DiskError::Io(_))),
        "a missing source must fail with an io error: {result:?}"
    );
    assert!(
        !cache.exists().await?,
        "a failed save must not publish an object"
    );
    assert_no_temporary_entries(workdir.path())?;
    Ok(())
}
