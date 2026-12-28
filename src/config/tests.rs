//! Tests for YAML deserialization of the cakwe configuration.

use std::time::Duration;

use super::{CakweConfig, ConfigError, Error, FormatError, Resources};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Build a configuration with the resource fields indented under `resources`.
fn resources_yaml(fields: &str) -> String {
    let mut yaml = String::from("version: \"1\"\nimage: alpine\nresources:\n");
    for line in fields.lines() {
        yaml.push_str("  ");
        yaml.push_str(line);
        yaml.push('\n');
    }
    yaml.push_str("steps: []\n");
    yaml
}

/// Parse one configuration and return its resource limits.
#[expect(
    unreachable_patterns,
    reason = "CakweConfig has one variant today; keep the version guard for future variants"
)]
fn resources_from_fields(fields: &str) -> Result<Resources, Box<dyn std::error::Error>> {
    let yaml = resources_yaml(fields);
    match CakweConfig::from_yaml(&yaml)? {
        CakweConfig::V1 { resources, .. } => Ok(resources),
        _ => Err("the test expects version 1".into()),
    }
}

#[test]
#[expect(
    irrefutable_let_patterns,
    reason = "CakweConfig has one variant today; keep the version guard for future variants"
)]
fn deserialize_v1_config() -> Result<(), Error> {
    let yaml = r#"
version: 1
image: alpine
steps:
  - name: hello
    cmd: ["echo", "hello world"]
"#;

    let config = CakweConfig::from_yaml(yaml)?;

    let mut seen_version_1 = false;
    if let CakweConfig::V1 {
        image,
        platform,
        env,
        env_unset,
        cwd,
        timeout,
        resources,
        volumes,
        data,
        steps,
    } = config
    {
        seen_version_1 = true;
        assert_eq!(image, "alpine");
        assert_eq!(platform, None);
        assert!(env.is_empty());
        assert!(env_unset.is_empty());
        assert_eq!(cwd, None);
        assert_eq!(timeout, None);
        assert_eq!(resources, Resources::default());
        assert!(data.is_empty());
        assert!(volumes.is_empty());
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].name, "hello");
        assert_eq!(
            steps[0].cmd,
            Some(vec!["echo".to_owned(), "hello world".to_owned()])
        );
        assert_eq!(steps[0].run, None);
    }
    assert!(seen_version_1, "the test expects version 1");

    Ok(())
}

#[test]
#[expect(
    irrefutable_let_patterns,
    reason = "CakweConfig has one variant today; keep the version guard for future variants"
)]
fn deserialize_full_config_keeps_each_env_layer_separate() -> Result<(), Error> {
    let yaml = r#"
version: "1"
image: alpine:3.20
env:
  CI: "true"
  CARGO_TERM_COLOR: "always"
env_unset:
  - SOME_IMAGE_VAR
cwd: /work
timeout: "600s"
resources:
  vcpus: 4
data:
  - dir: fixtures
    path: /data
volumes:
  - name: job-cache
    path: /job-cache
    size: "2GiB"
    overlay: true
steps:
  - name: test
    run: cargo test --locked
    env:
      RUSTFLAGS: "-D warnings"
    env_unset:
      - CARGO_TERM_COLOR
    cwd: /work/crate
    timeout: "300s"
    volumes:
      - name: cargo-cache
        path: /root/.cargo/registry
        size: "512MiB"
        fresh: true
  - name: lint
    cmd: ["cargo", "clippy", "--", "-D", "warnings"]
"#;

    let config = CakweConfig::from_yaml(yaml)?;

    let mut seen_version_1 = false;
    if let CakweConfig::V1 {
        image,
        platform,
        env,
        env_unset,
        cwd,
        timeout,
        resources,
        volumes,
        data,
        steps,
    } = config
    {
        seen_version_1 = true;
        assert_eq!(image, "alpine:3.20");
        assert_eq!(platform, None);
        assert_eq!(
            env,
            [
                ("CI".to_owned(), "true".to_owned()),
                ("CARGO_TERM_COLOR".to_owned(), "always".to_owned()),
            ]
        );
        assert_eq!(env_unset, ["SOME_IMAGE_VAR"]);
        assert_eq!(cwd.as_deref(), Some("/work"));
        assert_eq!(timeout, Some(Duration::from_secs(600)));
        assert_eq!(resources.vcpus, 4);
        assert_eq!(resources.memory_mib, 2048);
        assert!(resources.network);
        assert_eq!(data.len(), 1);
        assert_eq!(data[0].dir, "fixtures");
        assert_eq!(data[0].path, "/data");
        assert_eq!(volumes.len(), 1);
        assert_eq!(volumes[0].name, "job-cache");
        assert_eq!(volumes[0].path, "/job-cache");
        assert_eq!(volumes[0].size, Some(2 * 1024 * 1024 * 1024));
        assert!(!volumes[0].fresh, "the job volume keeps its contents");
        assert!(volumes[0].overlay, "the job volume mounts as an overlay");

        assert_eq!(steps.len(), 2);
        let test = &steps[0];
        assert_eq!(test.name, "test");
        assert_eq!(test.cmd, None);
        assert_eq!(test.run.as_deref(), Some("cargo test --locked"));
        assert_eq!(
            test.env,
            [("RUSTFLAGS".to_owned(), "-D warnings".to_owned())]
        );
        assert_eq!(test.env_unset, ["CARGO_TERM_COLOR"]);
        assert_eq!(test.cwd.as_deref(), Some("/work/crate"));
        assert_eq!(test.timeout, Some(Duration::from_secs(300)));
        assert_eq!(test.volumes.len(), 1);
        assert_eq!(test.volumes[0].name, "cargo-cache");
        assert_eq!(test.volumes[0].path, "/root/.cargo/registry");
        assert_eq!(test.volumes[0].size, Some(512 * 1024 * 1024));
        assert!(test.volumes[0].fresh, "the step volume wipes at mount");
        assert!(
            !test.volumes[0].overlay,
            "the step volume mounts as a plain directory"
        );

        // The job layer stays on the job. The lint step gets no copied
        // variables from the test step.
        let lint = &steps[1];
        assert_eq!(
            lint.cmd,
            Some(vec![
                "cargo".to_owned(),
                "clippy".to_owned(),
                "--".to_owned(),
                "-D".to_owned(),
                "warnings".to_owned(),
            ])
        );
        assert!(lint.env.is_empty());
        assert!(lint.env_unset.is_empty());
        assert_eq!(lint.cwd, None);
        assert_eq!(lint.timeout, None);
    }
    assert!(seen_version_1, "the test expects version 1");

    Ok(())
}

#[test]
fn reject_a_snapshot_mount_with_a_read_only_field() {
    let yaml = r#"
version: "1"
image: alpine
data:
  - dir: fixtures
    path: /data
    read_only: true
steps: []
"#;

    assert!(
        CakweConfig::from_yaml(yaml).is_err(),
        "a snapshot mount must contain no `read_only` field"
    );
}

#[test]
fn reject_unknown_version() {
    let yaml = r#"
version: "2"
image: alpine
steps: []
"#;

    assert!(CakweConfig::from_yaml(yaml).is_err());
}

#[test]
fn reports_invalid_yaml() {
    let result = CakweConfig::from_yaml("version: [");

    assert!(result.is_err());
    if let Err(error) = result {
        assert!(matches!(&error, Error::Format(FormatError::Yaml(_))));
        assert!(error.to_string().contains("not valid YAML"));
    }
}

#[test]
fn reject_unknown_fields() {
    let top_level = r#"
version: "1"
image: alpine
bogus: true
steps: []
"#;
    let step_level = r#"
version: "1"
image: alpine
steps:
  - name: hello
    cmd: ["echo"]
    bogus: true
"#;
    let volume_level = r#"
version: "1"
image: alpine
steps:
  - name: test
    cmd: ["true"]
    volumes:
      - name: cache
        path: /cache
        bogus: true
"#;
    let resources_level = r#"
version: "1"
image: alpine
resources:
  bogus: 1
steps: []
"#;

    for yaml in [top_level, step_level, volume_level, resources_level] {
        assert!(
            CakweConfig::from_yaml(yaml).is_err(),
            "the config must contain no unknown field: {yaml}"
        );
    }
}

#[test]
fn reject_empty_image() {
    for image in [r#""""#, r#""  ""#] {
        let yaml = format!(
            "version: \"1\"\nimage: {image}\nsteps:\n  - name: hello\n    cmd: [\"echo\"]\n"
        );
        let result = CakweConfig::from_yaml(&yaml);

        assert!(
            matches!(result, Err(Error::Config(ConfigError::MissingImage))),
            "the image must not be empty: {yaml}"
        );
    }
}

#[test]
fn reject_step_without_a_name() {
    let yaml = r#"
version: "1"
image: alpine
steps:
  - name: ""
    cmd: ["echo"]
"#;

    assert!(matches!(
        CakweConfig::from_yaml(yaml),
        Err(Error::Config(ConfigError::MissingStepName { step: 1 }))
    ));
}

#[test]
fn reject_duplicate_step_names() {
    let yaml = r#"
version: "1"
image: alpine
steps:
  - name: test
    cmd: ["true"]
  - name: test
    cmd: ["true"]
"#;

    let result = CakweConfig::from_yaml(yaml);

    assert!(matches!(
        &result,
        Err(Error::Config(ConfigError::DuplicateStepName(name))) if name == "test"
    ));
}

#[test]
fn reject_bad_step_commands() {
    type ErrorPredicate = fn(&Error) -> bool;
    let cases: [(&str, ErrorPredicate); 5] = [
        // No command field.
        ("name: test\n", |error| {
            matches!(
                error,
                Error::Config(ConfigError::MissingStepCommand { step }) if step == "test"
            )
        }),
        // Both command fields.
        (
            "name: test\n    cmd: [\"true\"]\n    run: \"true\"\n",
            |error| {
                matches!(
                    error,
                    Error::Config(ConfigError::ConflictingStepCommand { step }) if step == "test"
                )
            },
        ),
        // An empty cmd list.
        ("name: test\n    cmd: []\n", |error| {
            matches!(
                error,
                Error::Config(ConfigError::EmptyStepCmd { step }) if step == "test"
            )
        }),
        // An empty first cmd value.
        ("name: test\n    cmd: [\"\"]\n", |error| {
            matches!(
                error,
                Error::Config(ConfigError::EmptyStepCmd { step }) if step == "test"
            )
        }),
        // An empty run script.
        ("name: test\n    run: \"\"\n", |error| {
            matches!(
                error,
                Error::Config(ConfigError::EmptyStepRun { step }) if step == "test"
            )
        }),
    ];

    for (step, matches_variant) in cases {
        let yaml = format!("version: \"1\"\nimage: alpine\nsteps:\n  - {step}");
        let result = CakweConfig::from_yaml(&yaml);

        assert!(result.is_err(), "the step command must fail: {yaml}");
        if let Err(error) = result {
            assert!(matches_variant(&error), "the step command case: {yaml}");
            assert!(
                !error.to_string().contains(';'),
                "the message must contain no semicolon: {yaml}"
            );
        }
    }
}

#[test]
fn reject_bad_timeout_text() {
    for timeout in ["300", "5x", "s", "-5s", "1.5h"] {
        let yaml = format!(
            "version: \"1\"\nimage: alpine\nsteps:\n  - name: test\n    cmd: [\"true\"]\n    timeout: \"{timeout}\"\n"
        );

        assert!(
            CakweConfig::from_yaml(&yaml).is_err(),
            "the timeout text must fail: {timeout}"
        );
    }
}

#[test]
#[expect(
    irrefutable_let_patterns,
    reason = "CakweConfig has one variant today; keep the version guard for future variants"
)]
fn accept_timeout_units() -> Result<(), Error> {
    for (text, seconds) in [("45s", 45), ("5m", 300), ("1h", 3600)] {
        let yaml = format!(
            "version: \"1\"\nimage: alpine\nsteps:\n  - name: test\n    cmd: [\"true\"]\n    timeout: \"{text}\"\n"
        );
        let mut seen_version_1 = false;
        if let CakweConfig::V1 { steps, .. } = CakweConfig::from_yaml(&yaml)? {
            seen_version_1 = true;
            assert_eq!(steps[0].timeout, Some(Duration::from_secs(seconds)));
        }
        assert!(seen_version_1, "the test expects version 1");
    }

    Ok(())
}

#[test]
fn reject_zero_timeouts() {
    let default_timeout = r#"
version: "1"
image: alpine
timeout: "0s"
steps:
  - name: test
    cmd: ["true"]
"#;
    let step_timeout = r#"
version: "1"
image: alpine
steps:
  - name: test
    cmd: ["true"]
    timeout: "0s"
"#;

    assert!(matches!(
        CakweConfig::from_yaml(default_timeout),
        Err(Error::Config(ConfigError::ZeroTimeout { .. }))
    ));
    assert!(matches!(
        CakweConfig::from_yaml(step_timeout),
        Err(Error::Config(ConfigError::ZeroTimeout { .. }))
    ));
}

#[test]
fn zero_vcpus_parses_and_zero_memory_fails() {
    let vcpus = r#"
version: "1"
image: alpine
resources:
  vcpus: 0
steps: []
"#;
    let memory = r#"
version: "1"
image: alpine
resources:
  memory: 0
steps: []
"#;

    let zero_parsed = CakweConfig::from_yaml(vcpus);
    assert!(
        matches!(zero_parsed, Ok(CakweConfig::V1 { .. })),
        "zero vCPUs must parse for host-budget resolution: {zero_parsed:?}"
    );
    assert!(matches!(
        CakweConfig::from_yaml(memory),
        Err(Error::Config(ConfigError::ZeroMemoryMib))
    ));
}

#[test]
fn resources_accept_human_size_strings() -> TestResult {
    for memory in ["4Gi", "4gib", "4GiB", "4gi", "4096MiB", "4096Mi"] {
        let resources = resources_from_fields(&format!("memory: {memory}"))?;
        assert_eq!(resources.memory_mib, 4096, "memory: {memory}");
    }
    for disk in ["8Gi", "8gib", "8GiB", "8gi", "8192MiB", "8192Mi"] {
        let resources = resources_from_fields(&format!("disk: {disk}"))?;
        assert_eq!(resources.disk_mib, 8192, "disk: {disk}");
    }

    let quoted = resources_from_fields("memory: \"4GiB\"\ndisk: \"8GiB\"")?;
    assert_eq!(quoted.memory_mib, 4096);
    assert_eq!(quoted.disk_mib, 8192);

    let large = resources_from_fields("memory: 1TiB")?;
    assert_eq!(large.memory_mib, 1024 * 1024);
    Ok(())
}

#[test]
fn resources_accept_integer_byte_counts() -> TestResult {
    let resources = resources_from_fields("memory: 4294967296\ndisk: 8589934592")?;
    assert_eq!(resources.memory_mib, 4096);
    assert_eq!(resources.disk_mib, 8192);

    let quoted = resources_from_fields("memory: \"4294967296\"\ndisk: \"8589934592\"")?;
    assert_eq!(quoted.memory_mib, 4096);
    assert_eq!(quoted.disk_mib, 8192);
    Ok(())
}

#[test]
fn resources_fill_omitted_defaults() -> TestResult {
    let resources = resources_from_fields("vcpus: 1")?;
    assert_eq!(resources.memory_mib, 2048);
    assert_eq!(resources.disk_mib, 0);
    assert!(resources.network);
    Ok(())
}

#[test]
fn resources_accept_zero_disk_and_reject_zero_memory() -> TestResult {
    let resources = resources_from_fields("memory: 4Gi\ndisk: 0")?;
    assert_eq!(resources.memory_mib, 4096);
    assert_eq!(resources.disk_mib, 0);

    let memory_zero = CakweConfig::from_yaml(&resources_yaml("memory: 0"))
        .err()
        .ok_or("zero memory must fail")?;
    assert!(matches!(
        memory_zero,
        Error::Config(ConfigError::ZeroMemoryMib)
    ));

    let memory_string_zero = CakweConfig::from_yaml(&resources_yaml("memory: \"0\""))
        .err()
        .ok_or("the zero memory string must fail")?;
    assert!(matches!(
        memory_string_zero,
        Error::Config(ConfigError::InvalidMemorySize(_))
    ));

    let disk_string_zero = CakweConfig::from_yaml(&resources_yaml("disk: \"0\""))
        .err()
        .ok_or("the zero disk string must fail")?;
    assert!(matches!(
        disk_string_zero,
        Error::Config(ConfigError::InvalidDiskSize(_))
    ));
    Ok(())
}

#[test]
fn resources_reject_invalid_sizes_with_typed_errors() -> TestResult {
    let memory_message = |value: &str| {
        format!(
            "`{value}` is not a valid memory size. Use a positive byte count in whole MiB such as `4294967296` or a size string such as `4GiB`."
        )
    };
    let disk_message = |value: &str| {
        format!(
            "`{value}` is not a valid disk size. Use a byte count in whole MiB such as `8589934592` or a size string such as `8GiB`."
        )
    };

    for (scalar, text) in [
        ("512KiB", "512KiB"),
        ("1.5GiB", "1.5GiB"),
        ("\"4096\"", "4096"),
        ("-1", "-1"),
        ("1.5", "1.5"),
        ("4096TiB", "4096TiB"),
        ("4503599627370496", "4503599627370496"),
        ("4194305", "4194305"),
        ("\"0\"", "0"),
    ] {
        let error = CakweConfig::from_yaml(&resources_yaml(&format!("memory: {scalar}")))
            .err()
            .ok_or("the invalid memory size must fail")?;
        assert!(
            matches!(&error, Error::Config(ConfigError::InvalidMemorySize(_))),
            "memory: {scalar}"
        );
        assert_eq!(error.to_string(), memory_message(text), "memory: {scalar}");
    }

    for (scalar, text) in [
        ("512KiB", "512KiB"),
        ("1.5GiB", "1.5GiB"),
        ("-1", "-1"),
        ("1.5", "1.5"),
        ("4096TiB", "4096TiB"),
        ("4503599627370496", "4503599627370496"),
        ("4194305", "4194305"),
        ("\"0\"", "0"),
    ] {
        let error = CakweConfig::from_yaml(&resources_yaml(&format!("disk: {scalar}")))
            .err()
            .ok_or("the invalid disk size must fail")?;
        assert!(
            matches!(&error, Error::Config(ConfigError::InvalidDiskSize(_))),
            "disk: {scalar}"
        );
        assert_eq!(error.to_string(), disk_message(text), "disk: {scalar}");
    }
    Ok(())
}

#[test]
fn resources_reject_old_field_names_as_unknown_fields() -> TestResult {
    for key in ["memory_mib", "disk_mib"] {
        let yaml = format!("version: \"1\"\nimage: alpine\nresources:\n  {key}: 4096\nsteps: []\n");
        let error = CakweConfig::from_yaml(&yaml)
            .err()
            .ok_or("the old resource field must fail")?;
        assert!(matches!(error, Error::Format(FormatError::Yaml(_))));
        let message = error.to_string();
        assert!(
            message.contains("unknown field") && message.contains(key),
            "the error names the unknown field `{key}`: {message}"
        );
    }
    Ok(())
}

#[test]
fn resources_reject_duplicate_fields() -> TestResult {
    for fields in ["memory: 4Gi\nmemory: 8Gi", "disk: 4Gi\ndisk: 8Gi"] {
        let error = CakweConfig::from_yaml(&resources_yaml(fields))
            .err()
            .ok_or("the duplicate resource field must fail")?;
        assert!(matches!(error, Error::Format(FormatError::Yaml(_))));
    }
    Ok(())
}

#[test]
#[expect(
    irrefutable_let_patterns,
    reason = "CakweConfig has one variant today; keep the version guard for future variants"
)]
fn volumes_accept_short_size_suffix() -> TestResult {
    let yaml = r#"
version: "1"
image: alpine
volumes:
  - name: cache
    path: /cache
    size: 1Gi
steps: []
"#;
    let config = CakweConfig::from_yaml(yaml)?;
    if let CakweConfig::V1 { volumes, .. } = config {
        assert_eq!(volumes.len(), 1);
        assert_eq!(volumes[0].size, Some(1024 * 1024 * 1024));
    }

    let unaligned = r#"
version: "1"
image: alpine
volumes:
  - name: cache
    path: /cache
    size: 200Mi
steps: []
"#;
    assert!(matches!(
        CakweConfig::from_yaml(unaligned),
        Err(Error::Config(ConfigError::InvalidVolumeSize(_)))
    ));
    Ok(())
}

#[test]
fn reject_relative_working_directories() {
    let top_level = r#"
version: "1"
image: alpine
cwd: relative
steps: []
"#;
    let step_level = r#"
version: "1"
image: alpine
steps:
  - name: test
    cmd: ["true"]
    cwd: relative
"#;

    for yaml in [top_level, step_level] {
        assert!(matches!(
            CakweConfig::from_yaml(yaml),
            Err(Error::Config(ConfigError::InvalidWorkingDirectory(_)))
        ));
    }
}

#[test]
fn reject_bad_volume_names() {
    let volume = r#"
version: "1"
image: alpine
steps:
  - name: test
    cmd: ["true"]
    volumes:
      - name: "bad/name"
        path: /cache
"#;

    assert!(matches!(
        CakweConfig::from_yaml(volume),
        Err(Error::Config(ConfigError::InvalidVolumeName(_)))
    ));
}

#[test]
fn reject_a_volume_size_that_is_not_a_multiple() {
    let step = r#"
version: "1"
image: alpine
steps:
  - name: test
    cmd: ["true"]
    volumes:
      - name: cache
        path: /cache
        size: "3MiB"
"#;
    let job = r#"
version: "1"
image: alpine
volumes:
  - name: cache
    path: /cache
    size: "3MiB"
steps: []
"#;

    for yaml in [step, job] {
        assert!(
            matches!(
                CakweConfig::from_yaml(yaml),
                Err(Error::Config(ConfigError::InvalidVolumeSize(_)))
            ),
            "the volume size must be a multiple of 128 MiB: {yaml}"
        );
    }
}

#[test]
fn reject_a_snapshot_mount_without_a_dir() {
    let yaml = r#"
version: "1"
image: alpine
data:
  - path: /data
steps: []
"#;

    assert!(
        CakweConfig::from_yaml(yaml).is_err(),
        "a snapshot mount must contain a `dir` field"
    );
}

#[test]
fn reject_an_empty_snapshot_dir() {
    let yaml = r#"
version: "1"
image: alpine
data:
  - dir: ""
    path: /data
steps: []
"#;

    assert!(matches!(
        CakweConfig::from_yaml(yaml),
        Err(Error::Config(ConfigError::InvalidSnapshotDir(_)))
    ));
}

#[test]
fn reject_a_snapshot_mount_with_a_name_field() {
    let yaml = r#"
version: "1"
image: alpine
data:
  - name: fixtures
    dir: fixtures
    path: /data
steps: []
"#;

    assert!(
        CakweConfig::from_yaml(yaml).is_err(),
        "a snapshot mount must contain no `name` field"
    );
}

#[test]
fn reject_bad_mount_paths() {
    for path in ["relative", "/has space", "/quote'"] {
        let yaml = format!(
            "version: \"1\"\nimage: alpine\nsteps:\n  - name: test\n    cmd: [\"true\"]\n    volumes:\n      - name: cache\n        path: \"{path}\"\n"
        );

        assert!(
            matches!(
                CakweConfig::from_yaml(&yaml),
                Err(Error::Config(ConfigError::InvalidMountPath(_)))
            ),
            "the mount path must fail: {path}"
        );
    }
}

#[test]
fn reject_duplicate_mount_paths() {
    let volumes = r#"
version: "1"
image: alpine
steps:
  - name: test
    cmd: ["true"]
    volumes:
      - name: one
        path: /cache
      - name: two
        path: /cache
"#;
    let data = r#"
version: "1"
image: alpine
data:
  - dir: one
    path: /data
  - dir: two
    path: /data
steps: []
"#;

    assert!(matches!(
        CakweConfig::from_yaml(volumes),
        Err(Error::Config(ConfigError::DuplicateMountPath(_)))
    ));
    assert!(matches!(
        CakweConfig::from_yaml(data),
        Err(Error::Config(ConfigError::DuplicateMountPath(_)))
    ));
}

#[test]
fn reject_invalid_env_names_at_both_layers() {
    // The table matches the name table in cakwe-core.
    for name in ["", "1FOO", "A-B", "A=B", "A B"] {
        let job_env =
            format!("version: \"1\"\nimage: alpine\nenv:\n  \"{name}\": \"x\"\nsteps: []\n");
        let job_unset =
            format!("version: \"1\"\nimage: alpine\nenv_unset:\n  - \"{name}\"\nsteps: []\n");
        let step_env = format!(
            "version: \"1\"\nimage: alpine\nsteps:\n  - name: test\n    cmd: [\"true\"]\n    env:\n      \"{name}\": \"x\"\n"
        );
        let step_unset = format!(
            "version: \"1\"\nimage: alpine\nsteps:\n  - name: test\n    cmd: [\"true\"]\n    env_unset:\n      - \"{name}\"\n"
        );

        for yaml in [&job_env, &job_unset, &step_env, &step_unset] {
            assert!(
                matches!(
                    CakweConfig::from_yaml(yaml),
                    Err(Error::Config(ConfigError::InvalidEnvironmentVariableName(
                        _
                    )))
                ),
                "the env name must fail: {yaml}"
            );
        }
    }
}

#[test]
fn reject_env_value_with_a_nul_byte() {
    let yaml = r#"
version: "1"
image: alpine
env:
  FOO: "a\0b"
steps: []
"#;

    assert!(matches!(
        CakweConfig::from_yaml(yaml),
        Err(Error::Config(
            ConfigError::InvalidEnvironmentVariableValue { .. }
        ))
    ));
}

#[test]
fn reject_env_name_in_both_lists_of_one_layer() {
    let job_layer = r#"
version: "1"
image: alpine
env:
  FOO: "bar"
env_unset:
  - FOO
steps: []
"#;
    let step_layer = r#"
version: "1"
image: alpine
steps:
  - name: test
    cmd: ["true"]
    env:
      FOO: "bar"
    env_unset:
      - FOO
"#;

    for yaml in [job_layer, step_layer] {
        assert!(matches!(
            CakweConfig::from_yaml(yaml),
            Err(Error::Config(ConfigError::ConflictingEnvironmentVariable(
                _
            )))
        ));
    }
}

#[test]
#[expect(
    irrefutable_let_patterns,
    reason = "CakweConfig has one variant today; keep the version guard for future variants"
)]
fn accepts_a_supported_workload_platform() -> Result<(), Box<dyn std::error::Error>> {
    let yaml = r#"
version: "1"
image: alpine
platform: linux/arm64
steps: []
"#;
    let config = CakweConfig::from_yaml(yaml)?;
    if let CakweConfig::V1 { platform, .. } = config {
        assert_eq!(platform.as_deref(), Some("linux/arm64"));
    }
    Ok(())
}

#[test]
#[expect(
    irrefutable_let_patterns,
    reason = "CakweConfig has one variant today; keep the version guard for future variants"
)]
fn accepts_an_injectable_workload_platform() -> Result<(), Box<dyn std::error::Error>> {
    let yaml = r#"
version: "1"
image: alpine
platform: linux/riscv64
steps: []
"#;
    let config = CakweConfig::from_yaml(yaml)?;
    if let CakweConfig::V1 { platform, .. } = config {
        assert_eq!(platform.as_deref(), Some("linux/riscv64"));
    }
    Ok(())
}

#[test]
fn rejects_a_malformed_platform() {
    for yaml in [
        "version: \"1\"\nimage: alpine\nplatform: linux\nsteps: []\n",
        "version: \"1\"\nimage: alpine\nplatform: linux/\nsteps: []\n",
        "version: \"1\"\nimage: alpine\nplatform: linux/arm 64\nsteps: []\n",
    ] {
        assert!(
            matches!(
                CakweConfig::from_yaml(yaml),
                Err(Error::Config(ConfigError::Platform(
                    cakwe_platform::Error::InvalidPlatform { .. }
                )))
            ),
            "the platform must be rejected: {yaml}"
        );
    }
}

#[test]
fn rejects_a_platform_without_a_qemu_target() {
    for yaml in [
        "version: \"1\"\nimage: alpine\nplatform: windows/amd64\nsteps: []\n",
        "version: \"1\"\nimage: alpine\nplatform: linux/loongarch64\nsteps: []\n",
    ] {
        assert!(
            matches!(
                CakweConfig::from_yaml(yaml),
                Err(Error::Config(ConfigError::Platform(
                    cakwe_platform::Error::UnsupportedPlatform { .. }
                )))
            ),
            "the platform must be unsupported: {yaml}"
        );
    }
}

#[test]
fn reject_duplicate_env_names() {
    let duplicate_unset = r#"
version: "1"
image: alpine
env_unset:
  - FOO
  - FOO
steps: []
"#;
    let duplicate_env = r#"
version: "1"
image: alpine
env:
  FOO: "one"
  FOO: "two"
steps: []
"#;

    assert!(matches!(
        CakweConfig::from_yaml(duplicate_unset),
        Err(Error::Config(ConfigError::DuplicateEnvironmentVariable(_)))
    ));
    assert!(
        CakweConfig::from_yaml(duplicate_env).is_err(),
        "a repeated env key must fail"
    );
}
