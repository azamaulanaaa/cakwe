//! Image stage: resolve and pull an image, and keep the local image index.

use std::sync::Arc;

use crate::Platform;
use crate::image::{ImageBuilder, LayerDedup, PulledImage};
use crate::store::{Digest, Store};
use cakwe_progress::{Progress, ProgressEvent};
use serde::{Deserialize, Serialize};

use crate::error::{Error, HostError, ResourceError, Result};
use crate::resource::{Image, ImageId};

/// The index key prefix for image records.
const PREFIX: &str = "images.";

/// The shared pull budgets and dedup map for one manager.
pub(crate) struct PullBudget {
    /// One permit gates one layer transfer across every pull.
    pub(crate) downloads: Arc<tokio::sync::Semaphore>,
    /// One layer transfer holds the builder part count in permits.
    pub(crate) parts: Arc<tokio::sync::Semaphore>,
    /// Concurrent pulls download each digest once.
    pub(crate) dedup: Arc<LayerDedup>,
}

/// Pull `reference` for `platform`, write its index record, and return the record.
///
/// The record replaces any earlier record for the same normalized reference
/// and platform, so a moved tag points at its new manifest. The same reference
/// can stay indexed for several platforms at the same time. The record is
/// written only after the layers and the manifest are in the store.
pub(crate) async fn pull(
    store: &Store,
    reference: &str,
    platform: &Platform,
    progress: &Progress,
    layer_bound: usize,
    budget: &PullBudget,
) -> Result<ImageRecord> {
    let pulled = resolve(store, reference, platform, progress, layer_bound, budget).await?;
    let mut record = ImageRecord::from_pulled(&pulled);
    let existing = read(store, &record.key()).await?;
    carry_base_key(&mut record, existing.as_ref());
    save(store, &record).await?;
    Ok(record)
}

/// Pull `reference` for `platform` into `store` and return the resolved image.
///
/// Progress events queue in a bounded channel. A full queue drops the
/// event. One forwarder task reports each queued event in order. The
/// function awaits the forwarder after the pull, so no queued event
/// outlives the pull result.
pub(crate) async fn resolve(
    store: &Store,
    reference: &str,
    platform: &Platform,
    progress: &Progress,
    layer_bound: usize,
    budget: &PullBudget,
) -> Result<PulledImage> {
    let (progress, drained) = bounded_progress(progress);
    let pulled = ImageBuilder::new()
        .platform(platform.clone())
        .progress(progress)
        .layer_bound(layer_bound)
        .download_budget(budget.downloads.clone())
        .part_budget(budget.parts.clone())
        .parts_per_layer(crate::image::DEFAULT_PARTS_PER_LAYER)
        .layer_dedup(budget.dedup.clone())
        .pull(reference, store.clone())
        .await;
    let _ = drained.await;
    Ok(pulled?)
}

/// The number of progress events queued for one pull.
const PULL_PROGRESS_QUEUE: usize = 64;

/// Wrap `inner` in a bounded delivery queue with a drop policy.
///
/// The sink contract stays at the manager sink. Layer tasks never wait
/// on the sink. A full queue drops the event.
fn bounded_progress(inner: &Progress) -> (Progress, tokio::task::JoinHandle<()>) {
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<ProgressEvent>(PULL_PROGRESS_QUEUE);
    let inner = inner.clone();
    let handle = tokio::spawn(async move {
        while let Some(event) = receiver.recv().await {
            inner.report(&event);
        }
    });
    let progress = Progress::from_closure(move |event| {
        let _ = sender.try_send(event.clone());
    });
    (progress, handle)
}

/// Keep the base key when the new pull has the same manifest.
///
/// The key stays valid because it covers the manifest, the injected layer, and
/// the size policy. A changed agent or qemu binary produces a new key on the
/// next base build. A new pull must not hide a usable base disk.
fn carry_base_key(record: &mut ImageRecord, existing: Option<&ImageRecord>) {
    if let Some(existing) = existing
        && existing.manifest == record.manifest
    {
        record.base_key = existing.base_key.clone();
    }
}

/// Write the index record for `record`.
pub(crate) async fn save(store: &Store, record: &ImageRecord) -> Result<()> {
    let bytes = record.to_json()?;
    store.put_named(&record.key(), bytes.as_slice()).await?;
    Ok(())
}

/// Return every image record in the index, ordered by reference and platform.
pub(crate) async fn list(store: &Store) -> Result<Vec<ImageRecord>> {
    let mut records = Vec::new();
    for name in store.list_named(PREFIX).await? {
        if let Some(record) = read(store, &name).await? {
            records.push(record);
        }
    }
    records.sort_by(|left, right| {
        left.reference
            .cmp(&right.reference)
            .then_with(|| left.platform.to_string().cmp(&right.platform.to_string()))
    });
    Ok(records)
}

/// Return the record for `id`, or [`crate::Error`].
pub(crate) async fn load(store: &Store, id: &ImageId) -> Result<ImageRecord> {
    for record in list(store).await? {
        if record.id() == *id {
            return Ok(record);
        }
    }
    Err(Error::Resource(ResourceError::ImageNotFound(id.clone())))
}

/// Remove the records for `id` and report whether anything was removed.
///
/// The function removes only the index records. Layers and manifests stay in
/// the store because another image may share them, and a running overlay may
/// use the base disk built from them.
pub(crate) async fn remove(store: &Store, id: &ImageId) -> Result<bool> {
    let mut removed = false;
    for name in store.list_named(PREFIX).await? {
        if let Some(record) = read(store, &name).await?
            && record.id() == *id
        {
            store.delete_named(&name).await?;
            removed = true;
        }
    }
    Ok(removed)
}

/// Read one record, or return `None` when the object disappeared.
async fn read(store: &Store, name: &str) -> Result<Option<ImageRecord>> {
    let mut bytes = Vec::new();
    if !store.get_named(name, &mut bytes).await? {
        return Ok(None);
    }
    Ok(Some(ImageRecord::from_json(&bytes)?))
}

/// One image in the local index.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ImageRecord {
    /// The normalized reference that pulled the image.
    pub(crate) reference: String,
    /// The platform that was resolved.
    #[serde(with = "platform_text")]
    pub(crate) platform: Platform,
    /// The base-disk key for this record, once the base disk is built.
    ///
    /// The value is `None` before the first base build. A metadata command
    /// then does not resolve an emulator, so a foreign image stays listable
    /// and removable without qemu.
    #[serde(default)]
    pub(crate) base_key: Option<String>,
    /// The digest of the platform manifest.
    #[serde(with = "digest_text")]
    pub(crate) manifest: Digest,
    /// The compressed layers in application order.
    #[serde(with = "digest_list")]
    pub(crate) layers: Vec<Digest>,
    /// The size of the compressed layers in bytes.
    pub(crate) size: u64,
    /// The environment variables from the OCI image config, in
    /// `NAME=value` form. Records written before this field existed parse
    /// with an empty list.
    #[serde(default)]
    pub(crate) env: Vec<String>,
}

impl ImageRecord {
    /// Build a record from a pulled image.
    pub(crate) fn from_pulled(image: &PulledImage) -> Self {
        let metadata = image.metadata();
        Self {
            reference: metadata.source.reference().to_string(),
            platform: metadata.source.platform().clone(),
            base_key: None,
            manifest: metadata.manifest_digest.clone(),
            layers: metadata
                .layers
                .iter()
                .map(|layer| layer.digest.clone())
                .collect(),
            size: metadata
                .layers
                .iter()
                .fold(0_u64, |total, layer| total.saturating_add(layer.size)),
            env: metadata.config.env.clone(),
        }
    }

    /// Return the image id.
    pub(crate) fn id(&self) -> ImageId {
        ImageId::new(self.manifest.hex())
    }

    /// Return the public summary.
    pub(crate) fn image(&self) -> Image {
        Image {
            id: self.id(),
            reference: self.reference.clone(),
            platform: self.platform.to_string(),
            layer_bytes: self.size,
        }
    }

    /// Return the index key for this record.
    ///
    /// The key is derived from the normalized reference and the platform, so
    /// pulling the same reference for the same platform replaces the record
    /// instead of adding a duplicate. The same reference can stay indexed for
    /// several platforms at the same time.
    fn key(&self) -> String {
        let platform = self.platform.to_string();
        let mut material = Vec::with_capacity(self.reference.len() + platform.len() + 1);
        material.extend_from_slice(self.reference.as_bytes());
        material.push(0);
        material.extend_from_slice(platform.as_bytes());
        let hash = Digest::hash_bytes(material);
        format!("{PREFIX}{}", hash.hex())
    }

    /// Serialize the record for the store.
    fn to_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|error| Error::Host(HostError::RecordJson(error)))
    }

    /// Parse a record from the store.
    fn from_json(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(|error| Error::Host(HostError::RecordJson(error)))
    }
}

/// Split OCI `NAME=value` entries into name/value pairs.
///
/// The split uses the first `=`, so a value can contain `=` itself. An
/// entry with no `=` names no value and drops out here. The pair model in
/// the session layer then stays exact. Duplicate names stay in the list.
/// The session layer keeps the last value for a repeated name.
pub(crate) fn image_env(entries: &[String]) -> Vec<(String, String)> {
    entries
        .iter()
        .filter_map(|entry| entry.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// Serialize a platform as its OCI text form.
mod platform_text {
    use crate::Platform;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(platform: &Platform, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&platform.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Platform, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Serialize a digest as its OCI text form.
mod digest_text {
    use crate::store::Digest;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(digest: &Digest, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&digest.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Digest, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Serialize a list of digests as their OCI text forms.
mod digest_list {
    use crate::store::Digest;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(digests: &[Digest], serializer: S) -> Result<S::Ok, S::Error> {
        let texts: Vec<String> = digests.iter().map(ToString::to_string).collect();
        texts.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Digest>, D::Error> {
        let texts = Vec::<String>::deserialize(deserializer)?;
        texts
            .iter()
            .map(|text| text.parse().map_err(serde::de::Error::custom))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: u8) -> Digest {
        Digest::hash_bytes([byte])
    }

    fn record() -> ImageRecord {
        ImageRecord {
            reference: "docker.io/library/alpine:3.20".to_owned(),
            platform: Platform::linux_amd64(),
            base_key: None,
            manifest: digest(1),
            layers: vec![digest(3), digest(4)],
            size: 42,
            env: vec!["PATH=/usr/bin".to_owned(), "GREETING=hi=there".to_owned()],
        }
    }

    #[tokio::test]
    async fn bounded_progress_delivers_queued_events_in_order() -> Result<()> {
        use std::sync::{Arc, Mutex};

        let seen = Arc::new(Mutex::new(Vec::new()));
        let captured = seen.clone();
        let inner = Progress::from_closure(move |event| {
            let mut list = captured
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            list.push(format!("{event:?}"));
        });
        let (progress, drained) = bounded_progress(&inner);
        progress.report(&ProgressEvent::PullStarted {
            reference: "test".to_owned(),
        });
        progress.report(&ProgressEvent::PullStarted {
            reference: "second".to_owned(),
        });
        drop(progress);
        let _ = drained.await;

        let list = seen.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(list.len(), 2, "both queued events must arrive: {list:?}");
        assert!(
            list[0].contains("\"test\""),
            "events must arrive in order: {list:?}"
        );
        Ok(())
    }

    #[test]
    fn json_round_trip() -> Result<()> {
        let record = record();
        let parsed = ImageRecord::from_json(&record.to_json()?)?;

        assert_eq!(parsed.reference, record.reference);
        assert_eq!(parsed.platform, record.platform);
        assert_eq!(parsed.manifest, record.manifest);
        assert_eq!(parsed.layers, record.layers);
        assert_eq!(parsed.size, record.size);
        assert_eq!(parsed.env, record.env);
        Ok(())
    }

    #[test]
    fn a_record_without_env_parses_with_no_variables() -> Result<()> {
        let mut value = serde_json::to_value(record())
            .map_err(|error| Error::Host(HostError::RecordJson(error)))?;
        value
            .as_object_mut()
            .ok_or_else(|| std::io::Error::other("the record must be a JSON object"))?
            .remove("env");

        let bytes = serde_json::to_vec(&value)
            .map_err(|error| Error::Host(HostError::RecordJson(error)))?;
        let parsed = ImageRecord::from_json(&bytes)?;

        assert_eq!(parsed.env, Vec::<String>::new());
        Ok(())
    }

    #[test]
    fn image_env_splits_on_the_first_equals_sign() {
        let entries = vec![
            "PATH=/usr/bin".to_owned(),
            "GREETING=hi=there".to_owned(),
            "EMPTY=".to_owned(),
            "NO_VALUE".to_owned(),
        ];

        assert_eq!(
            image_env(&entries),
            [
                ("PATH".to_owned(), "/usr/bin".to_owned()),
                ("GREETING".to_owned(), "hi=there".to_owned()),
                ("EMPTY".to_owned(), String::new()),
            ]
        );
    }

    #[test]
    fn the_key_follows_the_reference() {
        let record = record();
        assert_eq!(record.key(), record.key());
        assert_eq!(record.id(), ImageId::new(digest(1).hex()));
    }

    #[test]
    fn a_new_pull_keeps_the_base_key_for_the_same_manifest() {
        let mut new = record();
        let mut old = record();
        old.base_key = Some("base".to_owned());

        super::carry_base_key(&mut new, Some(&old));
        assert_eq!(new.base_key.as_deref(), Some("base"));

        new.base_key = None;
        old.manifest = digest(9);
        super::carry_base_key(&mut new, Some(&old));
        assert_eq!(new.base_key, None);
    }

    #[test]
    fn one_reference_keeps_one_record_per_platform() {
        let amd64 = record();
        let mut arm64 = record();
        arm64.platform = Platform::linux_arm64();

        assert_ne!(amd64.key(), arm64.key());
        let mut moved = amd64.clone();
        moved.manifest = digest(9);
        assert_eq!(amd64.key(), moved.key());
    }
}
