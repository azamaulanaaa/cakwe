//! Store garbage collection for content objects.
//!
//! The image index records are the roots. A record keeps its platform
//! manifest and its layers. A manifest keeps its config, its layers, and
//! its child manifests. Every other content object is garbage.
//!
//! Named objects are not content. The collection never removes an image
//! record or a volume.

use std::collections::HashSet;

use cakwe_store::{Digest, Store};
use serde::Deserialize;

use super::image::ImageRecord;
use crate::error::{Error, HostError, Result};

/// Remove every content object that no indexed image needs.
///
/// The function reads the roots from `records`, walks the manifests, and
/// then deletes each content object that the walk did not reach. It
/// returns the number of removed objects and their total size in bytes.
///
/// Do not run the function while another process pulls or runs an image.
/// A pull writes the content objects before it writes the index record,
/// so a concurrent collection can remove them.
///
/// # Errors
///
/// Returns [`crate::Error`] when a store operation fails.
/// Returns [`crate::Error`] when a stored manifest is not
/// valid JSON.
pub(crate) async fn remove_unreachable(
    store: &Store,
    records: &[ImageRecord],
) -> Result<(usize, u64)> {
    let keep = reachable(store, records).await?;
    let mut objects = 0_usize;
    let mut bytes = 0_u64;

    for (digest, size) in store.list_content().await? {
        if keep.contains(&digest) {
            continue;
        }
        store.delete(&digest).await?;
        objects += 1;
        bytes = bytes.saturating_add(size);
    }

    Ok((objects, bytes))
}

/// Return every content digest that the image records reach.
///
/// The walk parses only manifests. A config and a layer are leaves, so the
/// walk adds them to the set and does not read them.
async fn reachable(store: &Store, records: &[ImageRecord]) -> Result<HashSet<Digest>> {
    let mut keep = HashSet::new();
    let mut pending: Vec<Digest> = Vec::new();

    for record in records {
        for layer in &record.layers {
            keep.insert(layer.clone());
        }
        if keep.insert(record.manifest.clone()) {
            pending.push(record.manifest.clone());
        }
    }

    while let Some(digest) = pending.pop() {
        let Some(bytes) = store.get_bytes(&digest).await? else {
            continue;
        };
        let links = manifest_links(&bytes)?;
        if let Some(config) = links.config {
            keep.insert(Digest::parse(&config.digest)?);
        }
        for layer in links.layers {
            keep.insert(Digest::parse(&layer.digest)?);
        }
        for manifest in links.manifests {
            let child = Digest::parse(&manifest.digest)?;
            if keep.insert(child.clone()) {
                pending.push(child);
            }
        }
    }

    Ok(keep)
}

/// One OCI descriptor with the digest of its content.
#[derive(Deserialize)]
struct Descriptor {
    digest: String,
}

/// The digests that one manifest or index references.
#[derive(Deserialize)]
struct ManifestLinks {
    #[serde(default)]
    config: Option<Descriptor>,
    #[serde(default)]
    layers: Vec<Descriptor>,
    #[serde(default)]
    manifests: Vec<Descriptor>,
}

/// Parse the referenced digests from one manifest or index.
fn manifest_links(bytes: &[u8]) -> Result<ManifestLinks> {
    serde_json::from_slice(bytes).map_err(|error| Error::Host(HostError::ManifestJson(error)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use cakwe_store::{Digest, Store};
    use object_store::memory::InMemory;

    use super::remove_unreachable;
    use crate::error::{Error, HostError, Result};
    use crate::manager::image::ImageRecord;
    use cakwe_image::Platform;

    /// Build one image record for `manifest` with `layers`.
    fn record(manifest: Digest, layers: Vec<Digest>) -> ImageRecord {
        ImageRecord {
            reference: "docker.io/library/alpine:3.20".to_owned(),
            platform: Platform::linux_amd64(),
            base_key: None,
            manifest,
            layers,
            size: 0,
            env: Vec::new(),
        }
    }

    #[tokio::test]
    async fn keeps_reachable_objects_and_removes_the_rest() -> Result<()> {
        let store = Store::new(Arc::new(InMemory::new()));
        let layer = Digest::from_bytes(b"layer");
        let config = Digest::from_bytes(b"config");
        let orphan = Digest::from_bytes(b"orphan");
        let manifest_bytes =
            format!(r#"{{"config":{{"digest":"{config}"}},"layers":[{{"digest":"{layer}"}}]}}"#)
                .into_bytes();
        let manifest = Digest::from_bytes(&manifest_bytes);

        store.put_bytes(&manifest, &manifest_bytes).await?;
        store.put_bytes(&config, b"config").await?;
        store.put_bytes(&layer, b"layer").await?;
        store.put_bytes(&orphan, b"orphan").await?;

        let (objects, bytes) =
            remove_unreachable(&store, &[record(manifest.clone(), vec![layer.clone()])]).await?;

        assert_eq!(objects, 1, "only the orphan is removed");
        assert_eq!(bytes, 6);
        assert!(store.has(&manifest).await?);
        assert!(store.has(&config).await?);
        assert!(store.has(&layer).await?);
        assert!(!store.has(&orphan).await?);
        Ok(())
    }

    #[tokio::test]
    async fn keeps_child_manifests_of_an_index() -> Result<()> {
        let store = Store::new(Arc::new(InMemory::new()));
        let child_bytes = br#"{"layers":[]}"#.to_vec();
        let child = Digest::from_bytes(&child_bytes);
        let index_bytes = format!(r#"{{"manifests":[{{"digest":"{child}"}}]}}"#).into_bytes();
        let index = Digest::from_bytes(&index_bytes);

        store.put_bytes(&index, &index_bytes).await?;
        store.put_bytes(&child, &child_bytes).await?;

        let (objects, _) = remove_unreachable(&store, &[record(index.clone(), Vec::new())]).await?;

        assert_eq!(objects, 0);
        assert!(store.has(&index).await?);
        assert!(store.has(&child).await?);
        Ok(())
    }

    #[tokio::test]
    async fn a_bad_manifest_removes_nothing() -> Result<()> {
        let store = Store::new(Arc::new(InMemory::new()));
        let bad_bytes = b"not json";
        let bad = Digest::from_bytes(bad_bytes);
        store.put_bytes(&bad, bad_bytes).await?;

        let result = remove_unreachable(&store, &[record(bad.clone(), Vec::new())]).await;

        assert!(matches!(
            result,
            Err(Error::Host(HostError::ManifestJson(_)))
        ));
        assert!(store.has(&bad).await?, "a failed walk must delete nothing");
        Ok(())
    }
}
