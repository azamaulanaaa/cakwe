//! Tests for YAML deserialization of the runner configuration.

use runner_config::RunnerConfig;

#[test]
fn deserialize_v1_config() -> Result<(), runner_config::Error> {
    let yaml = r#"
version: 1
image: alpine
steps:
  - name: hello
    cmd: ["echo", "hello world"]
"#;

    let config = RunnerConfig::from_yaml(yaml)?;

    let mut seen_version_1 = false;
    if let RunnerConfig::V1 { image, steps } = config {
        seen_version_1 = true;
        assert_eq!(image, "alpine");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].name, "hello");
        assert_eq!(steps[0].cmd, ["echo", "hello world"]);
    }
    assert!(seen_version_1, "the test expects version 1");

    Ok(())
}

#[test]
fn reject_unknown_version() {
    let yaml = r#"
version: "2"
image: alpine
steps: []
"#;

    assert!(RunnerConfig::from_yaml(yaml).is_err());
}

#[test]
fn reports_a_code_for_invalid_yaml() {
    let result = RunnerConfig::from_yaml("version: [");

    assert!(result.is_err());
    if let Err(error) = result {
        assert_eq!(error.code(), "config.yaml");
        assert!(error.to_string().contains("not valid YAML"));
    }
}
