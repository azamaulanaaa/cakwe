//! `runner` binary entry point.

fn main() {
    if runner_vm::is_worker() {
        if let Err(error) = runner_vm::worker_main() {
            eprintln!("runner-vm worker: {error}");
            std::process::exit(1);
        }
        return;
    }

    println!("{}", runner_core::greet());
}
