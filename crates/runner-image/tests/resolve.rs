//! Registry resolution tests.
//!
//! These need network access, so they are ignored by default:
//!
//! ```text
//! cargo test -p runner-image --test resolve -- --ignored
//! ```

use runner_image::{Architecture, ImageSource, Os, Platform, RegistryAuth, Resolver};

#[tokio::test]
#[ignore = "requires network access to a registry"]
async fn resolves_alpine_for_linux_amd64() -> Result<(), Box<dyn std::error::Error>> {
    let source = ImageSource::parse("alpine:3.20", Platform::linux_amd64())?;
    let metadata = Resolver::new()
        .resolve(&source, &RegistryAuth::Anonymous)
        .await?;

    assert_eq!(metadata.source, source);
    assert_eq!(metadata.config.os, Os::Linux);
    assert_eq!(metadata.config.architecture, Architecture::Amd64);
    assert!(!metadata.layers.is_empty());
    assert!(metadata.layers.iter().all(|layer| layer.size > 0));
    Ok(())
}

#[tokio::test]
#[ignore = "requires network access to a registry"]
async fn resolution_is_deterministic() -> Result<(), Box<dyn std::error::Error>> {
    let source = ImageSource::parse("alpine:3.20", Platform::linux_amd64())?;
    let resolver = Resolver::new();
    let first = resolver.resolve(&source, &RegistryAuth::Anonymous).await?;
    let second = resolver.resolve(&source, &RegistryAuth::Anonymous).await?;

    assert_eq!(first.manifest_digest, second.manifest_digest);
    assert_eq!(first.config, second.config);
    assert_eq!(first.layers, second.layers);
    Ok(())
}

#[tokio::test]
#[ignore = "requires network access to a registry"]
async fn selects_the_requested_platform_from_an_index() -> Result<(), Box<dyn std::error::Error>> {
    let resolver = Resolver::new();
    let amd64 = resolver
        .resolve(
            &ImageSource::parse("alpine:3.20", Platform::linux_amd64())?,
            &RegistryAuth::Anonymous,
        )
        .await?;
    let arm64 = resolver
        .resolve(
            &ImageSource::parse("alpine:3.20", Platform::linux_arm64())?,
            &RegistryAuth::Anonymous,
        )
        .await?;

    assert_eq!(amd64.index_digest, arm64.index_digest);
    assert!(amd64.index_digest.is_some());
    assert_ne!(amd64.manifest_digest, arm64.manifest_digest);
    assert_eq!(amd64.config.architecture, Architecture::Amd64);
    assert_eq!(arm64.config.architecture, Architecture::Arm64);
    Ok(())
}
