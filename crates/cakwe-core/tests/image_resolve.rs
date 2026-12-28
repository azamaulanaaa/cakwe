//! Registry resolution tests.
//!
//! These need network access, so they are ignored by default:
//!
//! ```text
//! cargo test -p cakwe-core --test image_resolve -- --ignored
//! ```

use cakwe_core::{Architecture, Digest, ImageSource, Os, Platform, RegistryAuth, Resolver};

#[tokio::test]
#[ignore = "requires network access to a registry"]
async fn resolves_alpine_for_linux_amd64() -> Result<(), Box<dyn std::error::Error>> {
    let source = ImageSource::parse("alpine:3.20", Platform::linux_amd64())?;
    let resolved = Resolver::new()
        .resolve(&source, &RegistryAuth::Anonymous)
        .await?;
    let metadata = &resolved.metadata;

    assert_eq!(metadata.source, source);
    assert_eq!(metadata.config.os, Os::Linux);
    assert_eq!(metadata.config.architecture, Architecture::Amd64);
    assert!(!metadata.layers.is_empty());
    assert!(metadata.layers.iter().all(|layer| layer.size > 0));
    assert_eq!(
        Digest::hash_bytes(&resolved.manifest_bytes),
        metadata.manifest_digest
    );
    assert_eq!(
        Digest::hash_bytes(&resolved.config_bytes),
        metadata.config_digest
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires network access to a registry"]
async fn resolution_is_deterministic() -> Result<(), Box<dyn std::error::Error>> {
    let source = ImageSource::parse("alpine:3.20", Platform::linux_amd64())?;
    let resolver = Resolver::new();
    let first = resolver.resolve(&source, &RegistryAuth::Anonymous).await?;
    let second = resolver.resolve(&source, &RegistryAuth::Anonymous).await?;

    assert_eq!(
        first.metadata.manifest_digest,
        second.metadata.manifest_digest
    );
    assert_eq!(first.metadata.config, second.metadata.config);
    assert_eq!(first.metadata.layers, second.metadata.layers);
    assert_eq!(first.manifest_bytes, second.manifest_bytes);
    assert_eq!(first.config_bytes, second.config_bytes);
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

    assert_eq!(amd64.metadata.index_digest, arm64.metadata.index_digest);
    assert!(amd64.metadata.index_digest.is_some());
    assert_ne!(
        amd64.metadata.manifest_digest,
        arm64.metadata.manifest_digest
    );
    assert_eq!(amd64.metadata.config.architecture, Architecture::Amd64);
    assert_eq!(arm64.metadata.config.architecture, Architecture::Arm64);
    Ok(())
}
