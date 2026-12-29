//! gRPC protocol types for `cakwe`.
//!
//! The server runs jobs on the host with the store, the cache, and the
//! VM worker. The client sends a [`pb::Job`] and reads
//! [`pb::RunJobEvent`] values as the server produces the values. The
//! protocol version is package `cakwe.v1` in `proto/cakwe.proto`. The
//! compatibility policy is in the header comment of that file.

/// The generated message types, client, and server for `cakwe.v1`.
#[allow(missing_docs)]
pub(crate) mod pb {
    tonic::include_proto!("cakwe.v1");
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static + ?Sized>() {}
    assert_send_sync::<pb::Job>();
    assert_send_sync::<pb::RunJobEvent>();
    assert_send_sync::<pb::cakwe_client::CakweClient<tonic::transport::Channel>>();
};

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::pb;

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

    #[test]
    fn boot_events_survive_a_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let started = pb::RunJobEvent {
            event: Some(pb::run_job_event::Event::BootStarted(pb::BootStarted {})),
        };
        let started_bytes = started.encode_to_vec();
        let started_back = pb::RunJobEvent::decode(started_bytes.as_slice())?;
        assert_eq!(started_back, started);

        let report = pb::RunJobEvent {
            event: Some(pb::run_job_event::Event::BootReport(pb::BootReport {
                outcome: "failed".to_owned(),
                phase: Some("root".to_owned()),
                time_taken_millis: 700,
                disk_millis: Some(100),
                vm_millis: Some(200),
                guest_millis: Some(300),
                root_millis: None,
                monitor_millis: None,
                mounts_millis: None,
                network_millis: None,
            })),
        };
        let report_bytes = report.encode_to_vec();
        let report_back = pb::RunJobEvent::decode(report_bytes.as_slice())?;
        assert_eq!(report_back, report);

        let old = pb::RunJobEvent {
            event: Some(pb::run_job_event::Event::JobFinished(pb::JobFinished {
                image_id: "image".to_owned(),
                exit_code: 0,
                report: None,
            })),
        };
        let old_bytes = old.encode_to_vec();
        let old_back = pb::RunJobEvent::decode(old_bytes.as_slice())?;
        assert_eq!(old_back, old);
        assert!(matches!(
            old_back.event,
            Some(pb::run_job_event::Event::JobFinished(_))
        ));
        Ok(())
    }

    #[test]
    fn server_info_cache_space_is_optional() -> Result<(), Box<dyn std::error::Error>> {
        let old = pb::ServerInfoReply {
            api_version: "cakwe.v1".to_owned(),
            version: "0.2.0".to_owned(),
            bundled: Vec::new(),
            platform: "linux/x86_64".to_owned(),
            cache_available_bytes: None,
        };
        let old_bytes = old.encode_to_vec();
        let decoded_old = pb::ServerInfoReply::decode(old_bytes.as_slice())?;
        assert_eq!(decoded_old.cache_available_bytes, None);
        assert_eq!(decoded_old, old);

        let new = pb::ServerInfoReply {
            cache_available_bytes: Some(4096),
            ..old.clone()
        };
        let new_bytes = new.encode_to_vec();
        assert!(
            new_bytes.ends_with(&[40, 128, 32]),
            "field 5 must use tag 40 and varint 4096: {new_bytes:?}"
        );
        let decoded_new = pb::ServerInfoReply::decode(new_bytes.as_slice())?;
        assert_eq!(decoded_new.cache_available_bytes, Some(4096));
        assert_eq!(decoded_new, new);
        Ok(())
    }
}
