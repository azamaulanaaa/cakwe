//! gRPC protocol types for `cakwe`.
//!
//! The server runs jobs on the host with the store, the cache, and the
//! VM worker. The client sends a [`pb::Job`] and reads
//! [`pb::RunJobEvent`] values as the server produces the values. The
//! protocol version is package `cakwe.v1` in `proto/cakwe.proto`.

/// The generated message types, client, and server for `cakwe.v1`.
#[allow(missing_docs)]
pub mod pb {
    tonic::include_proto!("cakwe.v1");
}

pub use pb::cakwe_client::CakweClient;
pub use pb::cakwe_server::{Cakwe, CakweServer};

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use crate::pb;

    /// Build one step finished value with one step report.
    fn finished_with_report() -> pb::StepFinished {
        pb::StepFinished {
            index: 2,
            name: "build".to_owned(),
            result: Some(pb::StepResult {
                program: "/bin/sh".to_owned(),
                code: 0,
                timed_out: false,
                stdout: b"out\n".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            }),
            report: Some(pb::StepReport {
                step_name: "/bin/sh".to_owned(),
                time_taken_millis: 12500,
                cpu_seconds_millis: 3000,
                cpu_percent_avg: 24.0,
                ram_peak_bytes: 1024,
                net_rx_bytes: 1000,
                net_tx_bytes: 2000,
                disk_read_bytes: 512,
                disk_written_bytes: 1024,
                mounts: Vec::new(),
                cpu_peak_percent: 75.0,
            }),
        }
    }

    #[test]
    fn step_finished_report_survives_a_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let finished = finished_with_report();
        let bytes = finished.encode_to_vec();

        let back = pb::StepFinished::decode(bytes.as_slice())?;

        assert_eq!(back, finished);
        assert_eq!(
            back.report.as_ref().map(|report| report.time_taken_millis),
            Some(12500)
        );
        Ok(())
    }

    #[test]
    fn step_finished_without_a_report_decodes_without_a_report()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut finished = finished_with_report();
        finished.report = None;
        let bytes = finished.encode_to_vec();

        let back = pb::StepFinished::decode(bytes.as_slice())?;

        assert_eq!(back, finished);
        assert_eq!(back.report, None);
        Ok(())
    }
}
