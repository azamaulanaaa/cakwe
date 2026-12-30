# cakwe-progress

This crate reports progress events for cakwe pulls, disk builds, exports, snapshots, volume operations, and pre-boot preparation.

The crate sends one event to one sink.
A sink may drop an event.
The crate has no dependencies and does no I/O on the reporting path.

## Main API

- `ProgressSink` is the receiver trait with one `report(&self, event: &ProgressEvent)` method.
- `Progress` is a cloneable handle with `new`, `from_closure`, `noop`, `is_noop`, and `report`.
- `ProgressEvent` lists the events for pull, base disk, export, snapshot, volume, and preparation work.
- `ProgressThrottle` gates periodic reports with `new`, `with_steps`, and `should_report`.
- `PROGRESS_STEP_BYTES` is the default byte step of 16 MiB.
- `PROGRESS_STEP_INTERVAL` is the default time step of one second.

## Usage

```rust
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cakwe_progress::{Progress, ProgressEvent};

fn example() {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    let progress = Progress::from_closure(move |_event| {
        seen.fetch_add(1, Ordering::Relaxed);
    });
    progress.report(&ProgressEvent::PullStarted {
        reference: "alpine:3.20".to_owned(),
    });
    assert_eq!(count.load(Ordering::Relaxed), 1);
}
```

`Progress` clones share one sink.
`Progress::report` may call the sink from multiple threads at the same time.
The sink must synchronize its own state.
The sink must not block for long.
A panic in the sink propagates to the `report` caller.

`ProgressThrottle` reports after a byte step or a time step.
The caller emits the final progress event at the total size.

## Features and platforms

The crate has no Cargo features.
The crate is portable and has no platform requirements.

## Documentation

See the repository documentation for the documentation index and the Rust SDK.

## License

This crate is dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
