//! Tests for YAML deserialization of the runner configuration.

use runner_config::RunnerConfig;

#[test]
fn deserialize_v1_config() -> Result<(), serde_norway::Error> {
    let yaml = r#"
version: 1
image: alpine
steps:
  - name: hello
    cmd: ["echo", "hello world"]
"#;

    let config: RunnerConfig = serde_norway::from_str(yaml)?;

    match config {
        RunnerConfig::V1 { image, steps } => {
            assert_eq!(image, "alpine");
            assert_eq!(steps.len(), 1);
            assert_eq!(steps[0].name, "hello");
            assert_eq!(steps[0].cmd, ["echo", "hello world"]);
        }
    }

    Ok(())
}

#[test]
fn reject_unknown_version() {
    let yaml = r#"
version: "2"
image: alpine
steps: []
"#;

    assert!(serde_norway::from_str::<RunnerConfig>(yaml).is_err());
}
