//! VM stage: build and start the supervised VM.

use std::path::Path;

use runner_vm::{Console, ConsoleOutput, Control, DiskAttachment, Vm, VmBuilder};

use crate::error::Result;

/// Start a VM over `overlay` and probe the guest entrypoint.
///
/// `disks` are attached after the root disk, as `vdb`, `vdc`, and so on. The
/// caller owns the per-job directory that holds the overlay, the volume images,
/// the control socket, and the console log. `network` sets guest network
/// access at VM boot.
pub(crate) fn start(
    overlay: &Path,
    socket: &Path,
    console: &Path,
    idle: Option<&[String]>,
    network: bool,
    disks: Vec<DiskAttachment>,
) -> Result<Vm> {
    let mut builder = VmBuilder::new(overlay.to_path_buf())
        .control(Control::unix_socket(socket.to_path_buf()))
        .network(network)
        .console(
            Console::new()
                .stdout(ConsoleOutput::File(console.to_path_buf()))
                .stderr(ConsoleOutput::File(console.to_path_buf())),
        )
        .disks(disks);
    if let Some(idle) = idle {
        builder = builder.idle(idle.iter().map(String::as_str));
    }

    let vm = builder.start()?;
    vm.probe()?;
    Ok(vm)
}
