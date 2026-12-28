//! The crate root names every dependency type in the public API.
//!
//! A caller depends only on `cakwe-core` for these names. The test never
//! imports a stage crate directly.

use std::path::Path;
use std::sync::{Arc, Mutex};

use cakwe_core::{
    Architecture, Binfmt, CACHE_TEMP_PREFIXES, Digest, DiskError, Error, Execution, GuestError,
    HostError, ImageError, InputError, JoinError, JsonError, MIN_IMAGE_SIZE, Os, Platform,
    PlatformError, Progress, ProgressEvent, ProgressSink, Reader, ResolveError, ResourceError,
    SizeError, SnapshotError, Store, StoreError, StreamOperation, VmError, VmState, WorkerError,
    WorkloadError, Writer, available_space, is_cache_temp_name, is_worker, spool_dir,
    spool_dir_with_progress, worker_main,
};

/// One progress sink that stores the events it receives.
struct CollectSink {
    events: Arc<Mutex<Vec<ProgressEvent>>>,
}

impl ProgressSink for CollectSink {
    fn report(&self, event: &ProgressEvent) {
        if let Ok(mut events) = self.events.lock() {
            events.push(event.clone());
        }
    }
}

/// Name each re-exported dependency item at the crate root.
#[test]
fn dependency_names_resolve_at_the_crate_root() {
    let _: Option<Store> = None;
    let _: Option<Digest> = None;
    let _: Option<Reader> = None;
    let _: Option<Writer> = None;
    let _: Option<DiskError> = None;
    let _: Option<cakwe_core::cakwe_ext4::FileStorage> = None;
    let _: Option<cakwe_core::object_store::memory::InMemory> = None;
    let _: Option<ImageError> = None;
    let _: Option<StoreError> = None;
    let _: Option<StreamOperation> = None;
    let _: Option<VmError> = None;
    let _: Option<VmState> = None;
    let _: Option<JsonError> = None;
    let _: Option<JoinError> = None;
    let _: Option<Os> = None;
    let _: Option<Architecture> = None;
    let _: Option<Execution> = None;
    let _: Option<Binfmt> = None;
    let _: Option<PlatformError> = None;
    let _: Option<Box<dyn ProgressSink>> = None;
    let _: fn() -> bool = is_worker;
    let _: fn() -> std::result::Result<(), WorkerError> = worker_main;
    let _: fn(&Path, &Path) -> std::result::Result<(), SnapshotError> = spool_dir;
    let _: fn(&Path, &Path, &str, &Progress) -> std::result::Result<(), SnapshotError> =
        spool_dir_with_progress;
    let _: fn(&Path) -> std::io::Result<u64> = available_space;
    let _: fn(&std::ffi::OsStr) -> bool = is_cache_temp_name;
    const _: u64 = MIN_IMAGE_SIZE;
    assert!(!CACHE_TEMP_PREFIXES.is_empty());
}

/// A platform resolves through its part types at the crate root.
#[test]
fn platform_parts_resolve_at_the_crate_root() {
    let platform = Platform::new(Os::Linux, Architecture::Arm64);
    assert_eq!(platform, Platform::linux_arm64(), "platform parts differ");
    assert_eq!(platform.os(), &Os::Linux, "platform os differs");
    assert_eq!(
        platform.architecture(),
        &Architecture::Arm64,
        "platform architecture differs"
    );
    match platform.execution() {
        Execution::Emulated(binfmt) => {
            assert_eq!(
                Some(binfmt.target()),
                platform.qemu_target(),
                "binfmt target differs from the qemu target"
            );
        }
        Execution::Native => {
            assert!(platform.is_guest(), "a native platform is the guest");
        }
        _ => {
            assert!(platform.is_guest(), "the linux/arm64 execution differs");
        }
    }

    let parsed = Platform::parse_workload("linux");
    if let Err(WorkloadError::InvalidPlatform {
        reason: PlatformError::PartCount { parts },
        ..
    }) = &parsed
    {
        assert_eq!(*parts, 1, "the part count differs");
    } else {
        assert!(parsed.is_err(), "the parse must fail, got {parsed:?}");
    }
}

/// One progress event reaches the sink through the trait.
#[test]
fn progress_sink_trait_resolves_at_the_crate_root() -> Result<(), Box<dyn std::error::Error>> {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = CollectSink {
        events: Arc::clone(&events),
    };
    let progress = Progress::new(sink);
    progress.report(&ProgressEvent::PullStarted {
        reference: "alpine:3.20".to_owned(),
    });

    let seen = events.lock().map_err(|_| "the event lock is poisoned")?;
    assert_eq!(seen.len(), 1, "the sink must receive one event");
    assert!(
        matches!(&seen[0], ProgressEvent::PullStarted { reference } if reference.as_str() == "alpine:3.20"),
        "the sink received a different event: {:?}",
        seen[0]
    );
    Ok(())
}

/// Match each error group and each stage error through the crate root.
#[test]
fn error_groups_and_stage_errors_resolve_at_the_crate_root()
-> Result<(), Box<dyn std::error::Error>> {
    let disk: Error = DiskError::Size(SizeError::InvalidSize(1)).into();
    if let Error::Host(HostError::Disk(DiskError::Size(SizeError::InvalidSize(size)))) = &disk {
        assert_eq!(*size, 1, "the disk size differs");
    } else {
        assert!(
            matches!(&disk, Error::Host(HostError::Disk(_))),
            "the disk error must stay in the disk group, got {disk:?}"
        );
    }
    assert_eq!(disk.code(), "core.disk", "the disk code differs");

    let image: Error = ImageError::Resolve(ResolveError::LayerCount {
        manifest: 1,
        config: 2,
    })
    .into();
    assert!(
        matches!(image, Error::Host(HostError::Image(_))),
        "the image error must stay in the host group, got {image:?}"
    );
    assert_eq!(image.code(), "core.image", "the image code differs");

    let vm: Error = VmError::Worker(WorkerError::InvalidState {
        expected: "running",
        actual: VmState::Running,
    })
    .into();
    if let Error::Host(HostError::Vm(VmError::Worker(WorkerError::InvalidState {
        actual, ..
    }))) = &vm
    {
        assert_eq!(*actual, VmState::Running, "the VM state differs");
    } else {
        assert!(
            matches!(&vm, Error::Host(HostError::Vm(_))),
            "the VM error must stay in the host group, got {vm:?}"
        );
    }
    assert_eq!(vm.code(), "core.vm", "the VM code differs");

    let store: Error = StoreError::InvalidName("bad/name".to_owned()).into();
    assert!(
        matches!(store, Error::Host(HostError::StoreObject(_))),
        "the store error must stay in the host group, got {store:?}"
    );
    assert_eq!(store.code(), "core.store", "the store code differs");

    let platform: Error = InputError::Platform(WorkloadError::UnsupportedPlatform {
        text: "windows/amd64".to_owned(),
    })
    .into();
    assert!(
        matches!(
            platform,
            Error::Input(InputError::Platform(
                WorkloadError::UnsupportedPlatform { .. }
            ))
        ),
        "the platform error must stay in the input group, got {platform:?}"
    );
    assert_eq!(
        platform.code(),
        "platform.unsupported",
        "the platform code differs"
    );

    let guest: Error = GuestError::MonitorSnapshotExit {
        code: 2,
        detail: "test failure".to_owned(),
    }
    .into();
    assert!(
        matches!(guest, Error::Guest(GuestError::MonitorSnapshotExit { .. })),
        "the guest error must stay in the guest group, got {guest:?}"
    );
    assert_eq!(
        guest.code(),
        "core.monitor_snapshot_exit",
        "the guest code differs"
    );

    let resource: Error = ResourceError::VolumeNotFound("cache".parse()?).into();
    assert_eq!(
        resource.code(),
        "core.volume_not_found",
        "the resource code differs"
    );
    Ok(())
}

/// A digest resolves at the crate root.
#[test]
fn digest_resolves_at_the_crate_root() -> Result<(), Box<dyn std::error::Error>> {
    let text = format!("sha256:{}", "a".repeat(64));
    let digest = Digest::parse(&text)?;
    assert_eq!(digest.to_string(), text, "the digest text differs");
    assert_eq!(
        Digest::hash_bytes(b"cakwe"),
        Digest::hash_bytes(b"cakwe"),
        "one input must give one digest"
    );
    Ok(())
}
