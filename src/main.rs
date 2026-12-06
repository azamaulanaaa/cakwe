//! `runner` binary entry point.

fn main() {
    if !runner_vm::is_worker() {
        // The CLI lives here, on top of `runner-core`. It is not implemented yet.
        return;
    }

    if let Err(error) = runner_vm::worker_main() {
        eprintln!("runner-vm: {}: {error}", error.code());
        std::process::exit(error.exit_code());
    }
}
