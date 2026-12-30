//! Public-API tests for progress handles and sinks.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use cakwe_progress::{Progress, ProgressEvent, ProgressSink};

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

fn all_events() -> Vec<ProgressEvent> {
    vec![
        ProgressEvent::PullStarted {
            reference: "alpine:3.20".to_owned(),
        },
        ProgressEvent::ManifestResolved {
            manifest_digest: "sha256:manifest".to_owned(),
            platform: "linux/amd64".to_owned(),
            layers: 1,
            total_layer_bytes: 100,
        },
        ProgressEvent::LayerDownloadStarted {
            index: 0,
            total: 1,
            digest: "sha256:layer".to_owned(),
            total_bytes: 100,
        },
        ProgressEvent::LayerDownloadProgress {
            index: 0,
            total: 1,
            digest: "sha256:layer".to_owned(),
            done_bytes: 50,
            total_bytes: 100,
        },
        ProgressEvent::LayerDownloaded {
            index: 0,
            total: 1,
            digest: "sha256:layer".to_owned(),
            total_bytes: 100,
            elapsed: Duration::ZERO,
        },
        ProgressEvent::LayerCached {
            index: 0,
            total: 1,
            digest: "sha256:layer".to_owned(),
            total_bytes: 100,
        },
        ProgressEvent::PullFinished {
            reference: "alpine:3.20".to_owned(),
            manifest_digest: "sha256:manifest".to_owned(),
            downloaded_layers: 1,
            cached_layers: 0,
            image_existed: false,
        },
        ProgressEvent::BaseDiskBuildStarted {
            reference: "alpine:3.20".to_owned(),
            manifest_digest: "sha256:manifest".to_owned(),
            layers: 1,
        },
        ProgressEvent::LayerExtractStarted {
            index: 0,
            total: 1,
            digest: "sha256:layer".to_owned(),
        },
        ProgressEvent::LayerExtractProgress {
            index: 0,
            total: 1,
            digest: "sha256:layer".to_owned(),
            done_bytes: 50,
            total_bytes: 100,
        },
        ProgressEvent::LayerExtracted {
            index: 0,
            total: 1,
            digest: "sha256:layer".to_owned(),
            elapsed: Duration::ZERO,
        },
        ProgressEvent::DiskConvertProgress {
            done_bytes: 50,
            total_bytes: 100,
        },
        ProgressEvent::ExportStarted { total_bytes: 100 },
        ProgressEvent::ExportProgress {
            done_bytes: 50,
            total_bytes: 100,
        },
        ProgressEvent::ExportFinished {
            done_bytes: 100,
            total_bytes: 100,
        },
        ProgressEvent::SnapshotSpoolStarted {
            label: "snapshot".to_owned(),
            total_bytes: 100,
        },
        ProgressEvent::SnapshotSpoolProgress {
            label: "snapshot".to_owned(),
            done_bytes: 50,
            total_bytes: 100,
        },
        ProgressEvent::SnapshotSpoolFinished {
            label: "snapshot".to_owned(),
            done_bytes: 100,
            total_bytes: 100,
        },
        ProgressEvent::SnapshotUploadStarted {
            label: "snapshot".to_owned(),
            total_bytes: 100,
        },
        ProgressEvent::SnapshotUploadProgress {
            label: "snapshot".to_owned(),
            done_bytes: 50,
            total_bytes: 100,
        },
        ProgressEvent::SnapshotUploadFinished {
            label: "snapshot".to_owned(),
            done_bytes: 100,
            total_bytes: 100,
        },
        ProgressEvent::DiskStored {
            virtual_bytes: 100,
            stored_bytes: 50,
        },
        ProgressEvent::BaseDiskReady {
            manifest_digest: "sha256:manifest".to_owned(),
            virtual_bytes: 100,
            stored_bytes: 50,
        },
        ProgressEvent::BaseDiskCached {
            manifest_digest: "sha256:manifest".to_owned(),
        },
        ProgressEvent::PrepareStarted {
            volumes: 1,
            snapshots: 1,
        },
        ProgressEvent::PrepareFinished {
            elapsed: Duration::from_millis(1200),
            completed: true,
        },
        ProgressEvent::VolumePrepareStarted {
            label: "build-cache".to_owned(),
            total_bytes: 100,
        },
        ProgressEvent::VolumePrepareProgress {
            label: "build-cache".to_owned(),
            done_bytes: 50,
            total_bytes: 100,
        },
        ProgressEvent::VolumePrepareFinished {
            label: "build-cache".to_owned(),
            done_bytes: 100,
            total_bytes: 100,
            elapsed: Duration::from_millis(1200),
            completed: true,
        },
        ProgressEvent::SnapshotPrepareStarted {
            label: "/data".to_owned(),
        },
        ProgressEvent::SnapshotPrepareProgress {
            label: "/data".to_owned(),
            done_bytes: 50,
            total_bytes: 100,
        },
        ProgressEvent::SnapshotPrepareFinished {
            label: "/data".to_owned(),
            done_bytes: 100,
            total_bytes: 100,
            elapsed: Duration::from_millis(1200),
            completed: false,
        },
        ProgressEvent::VolumeCompactStarted {
            label: "build-cache".to_owned(),
            total_bytes: 100,
        },
        ProgressEvent::VolumeCompactProgress {
            label: "build-cache".to_owned(),
            done_bytes: 50,
            total_bytes: 100,
        },
        ProgressEvent::VolumeCompactFinished {
            label: "build-cache".to_owned(),
            done_bytes: 100,
            total_bytes: 100,
            completed: true,
        },
        ProgressEvent::VolumeSaveStarted {
            label: "build-cache".to_owned(),
            total_bytes: 100,
        },
        ProgressEvent::VolumeSaveProgress {
            label: "build-cache".to_owned(),
            done_bytes: 50,
            total_bytes: 100,
        },
        ProgressEvent::VolumeSaveFinished {
            label: "build-cache".to_owned(),
            done_bytes: 100,
            total_bytes: 100,
            stored_bytes: 25,
        },
        ProgressEvent::VolumeSaveCancelled {
            label: "build-cache".to_owned(),
            done_bytes: 50,
            total_bytes: 100,
        },
    ]
}

#[test]
fn clones_share_one_sink_across_threads() -> Result<(), Box<dyn std::error::Error>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let progress = Progress::new(CollectSink {
        events: seen.clone(),
    });
    let mut handles = Vec::new();
    for _thread in 0..4 {
        let shared = progress.clone();
        handles.push(std::thread::spawn(move || {
            let event = ProgressEvent::PullStarted {
                reference: "alpine:3.20".to_owned(),
            };
            for _index in 0..25 {
                shared.report(&event);
            }
        }));
    }
    for handle in handles {
        assert!(handle.join().is_ok(), "the worker thread must finish");
    }
    let count = match seen.lock() {
        Ok(events) => events.len(),
        Err(_) => return Err("the test lock must stay valid".into()),
    };
    assert_eq!(count, 100, "every thread report must reach the shared sink");
    Ok(())
}

#[test]
fn reports_every_event_variant() -> Result<(), Box<dyn std::error::Error>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let progress = Progress::new(CollectSink {
        events: seen.clone(),
    });
    let expected = all_events();
    assert_eq!(expected.len(), 39, "the fixture must cover every variant");
    for event in &expected {
        progress.report(event);
    }
    let received = match seen.lock() {
        Ok(events) => events.clone(),
        Err(_) => return Err("the test lock must stay valid".into()),
    };
    assert_eq!(received.len(), 39, "every variant must reach the sink");
    assert!(
        received.contains(&ProgressEvent::PullStarted {
            reference: "alpine:3.20".to_owned(),
        }),
        "the pull-started event must be recorded"
    );
    assert!(
        received.contains(&ProgressEvent::PullFinished {
            reference: "alpine:3.20".to_owned(),
            manifest_digest: "sha256:manifest".to_owned(),
            downloaded_layers: 1,
            cached_layers: 0,
            image_existed: false,
        }),
        "the pull-finished event must be recorded"
    );
    Ok(())
}

#[test]
fn dyn_sink_object_reports() -> Result<(), Box<dyn std::error::Error>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink: Arc<dyn ProgressSink> = Arc::new(CollectSink {
        events: seen.clone(),
    });
    sink.report(&ProgressEvent::PullStarted {
        reference: "alpine:3.20".to_owned(),
    });
    let count = match seen.lock() {
        Ok(events) => events.len(),
        Err(_) => return Err("the test lock must stay valid".into()),
    };
    assert_eq!(count, 1, "the trait object must receive the event");
    Ok(())
}

#[test]
fn noop_drops_every_event() {
    let progress = Progress::noop();
    progress.report(&ProgressEvent::PullStarted {
        reference: "alpine:3.20".to_owned(),
    });
    progress.report(&ProgressEvent::BaseDiskCached {
        manifest_digest: "sha256:abc".to_owned(),
    });
}

#[test]
fn is_noop_identifies_only_the_noop_sink() {
    let noop = Progress::noop();
    assert!(noop.is_noop(), "the noop handle must report the noop sink");
    assert!(
        noop.clone().is_noop(),
        "a clone of the noop handle must keep the noop identity"
    );
    let closure = Progress::from_closure(|_event| {});
    assert!(
        !closure.is_noop(),
        "a closure handle must not report the noop sink"
    );
    let custom = Progress::new(CollectSink {
        events: Arc::new(Mutex::new(Vec::new())),
    });
    assert!(
        !custom.is_noop(),
        "a custom sink handle must not report the noop sink"
    );
}
