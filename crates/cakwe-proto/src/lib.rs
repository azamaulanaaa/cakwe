//! gRPC protocol types for `cakwe`.
//!
//! The server runs jobs on the host with the store, the cache, and the
//! VM worker. The client sends a [`pb::Job`] and reads
//! [`pb::RunJobEvent`] values as the server produces the values. The
//! protocol version is package `cakwe.v1` in `proto/cakwe.proto`. The
//! compatibility policy is in the header comment of that file.

/// The generated message types, client, and server for `cakwe.v1`.
#[allow(missing_docs)]
pub mod pb {
    tonic::include_proto!("cakwe.v1");
}

/// Re-exported tonic and prost types for callers of the generated code.
pub use prost::Message;
pub use tonic::transport::Channel;
pub use tonic::{Code, Request, Response, Status, Streaming};

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<pb::Job>();
    assert_send_sync::<pb::RunJobEvent>();
    assert_send_sync::<pb::cakwe_client::CakweClient<Channel>>();
};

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
        // The golden bytes pin the field numbers and tags. Update the
        // literal only as part of an intentional schema change.
        const GOLDEN: &[u8] = &[
            8, 2, 18, 5, 98, 117, 105, 108, 100, 26, 15, 10, 7, 47, 98, 105, 110, 47, 115, 104, 34,
            4, 111, 117, 116, 10, 34, 48, 10, 7, 47, 98, 105, 110, 47, 115, 104, 16, 212, 97, 24,
            184, 23, 33, 0, 0, 0, 0, 0, 0, 56, 64, 40, 128, 8, 48, 232, 7, 56, 208, 15, 64, 128, 4,
            72, 128, 8, 89, 0, 0, 0, 0, 0, 192, 82, 64,
        ];
        assert_eq!(bytes, GOLDEN);
        assert_eq!(pb::StepFinished::decode(GOLDEN)?, finished);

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
