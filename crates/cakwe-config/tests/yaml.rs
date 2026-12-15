//! Tests for YAML deserialization of the cakwe configuration.

use std::time::Duration;

use cakwe_config::{CakweConfig, ConfigError, Error, Resources};

#[test]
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
fn reports_a_code_for_invalid_yaml() {
    let result = CakweConfig::from_yaml("version: [");

    assert!(result.is_err());
    if let Err(error) = result {
        assert_eq!(error.code(), "config.yaml");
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
    if let Err(error) = result {
        assert_eq!(error.code(), "config.duplicate_step_name");
    }
}

#[test]
fn reject_bad_step_commands() {
    let cases = [
        // No command field.
        ("name: test\n", "config.missing_step_command"),
        // Both command fields.
        (
            "name: test\n    cmd: [\"true\"]\n    run: \"true\"\n",
            "config.conflicting_step_command",
        ),
        // An empty cmd list.
        ("name: test\n    cmd: []\n", "config.empty_step_cmd"),
        // An empty first cmd value.
        ("name: test\n    cmd: [\"\"]\n", "config.empty_step_cmd"),
        // An empty run script.
        ("name: test\n    run: \"\"\n", "config.empty_step_run"),
    ];

    for (step, code) in cases {
        let yaml = format!("version: \"1\"\nimage: alpine\nsteps:\n  - {step}");
        let result = CakweConfig::from_yaml(&yaml);

        assert!(result.is_err(), "the step command must fail: {yaml}");
        if let Err(error) = result {
            assert_eq!(error.code(), code, "the step command case: {yaml}");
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
    let memory_mib = r#"
version: "1"
image: alpine
resources:
  memory_mib: 0
steps: []
"#;

    let zero_parsed = CakweConfig::from_yaml(vcpus);
    assert!(
        matches!(zero_parsed, Ok(CakweConfig::V1 { .. })),
        "zero vCPUs must parse for host-budget resolution: {zero_parsed:?}"
    );
    assert!(matches!(
        CakweConfig::from_yaml(memory_mib),
        Err(Error::Config(ConfigError::ZeroMemoryMib))
    ));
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
