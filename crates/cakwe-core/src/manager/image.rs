//! Image stage: resolve and pull an image, and keep the local image index.

use cakwe_image::{ImageBuilder, PulledImage};
use cakwe_progress::Progress;
use cakwe_store::{Digest, Store};
use serde::{Deserialize, Serialize};

use crate::error::{Error, HostError, ResourceError, Result};
use crate::resource::{Image, ImageId};

/// The index key prefix for image records.
const PREFIX: &str = "images.";

/// Pull `reference`, write its index record, and return the record.
///
/// The record replaces any earlier record for the same normalized reference, so
/// a moved tag points at its new manifest. The record is written only after the
/// layers and the manifest are in the store.
pub(crate) async fn pull(
    store: &Store,
    reference: &str,
    progress: &Progress,
) -> Result<ImageRecord> {
    let pulled = resolve(store, reference, progress).await?;
    let record = ImageRecord::from_pulled(&pulled);
    save(store, &record).await?;
    Ok(record)
}

/// Pull `reference` into `store` and return the resolved image.
pub(crate) async fn resolve(
    store: &Store,
    reference: &str,
    progress: &Progress,
) -> Result<PulledImage> {
    Ok(ImageBuilder::new(reference, store.clone())?
        .progress(progress.clone())
        .pull()
        .await?)
}

/// Write the index record for `record`.
pub(crate) async fn save(store: &Store, record: &ImageRecord) -> Result<()> {
    let bytes = record.to_json()?;
    store.put_named(&record.key(), bytes.as_slice()).await?;
    Ok(())
}

/// Return every image record in the index, ordered by reference.
pub(crate) async fn list(store: &Store) -> Result<Vec<ImageRecord>> {
    let mut records = Vec::new();
    for name in store.list_named(PREFIX).await? {
        if let Some(record) = read(store, &name).await? {
            records.push(record);
        }
    }
    records.sort_by(|left, right| left.reference.cmp(&right.reference));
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
    pub(crate) platform: String,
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
            platform: metadata.source.platform().to_string(),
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
            platform: self.platform.clone(),
            layer_bytes: self.size,
        }
    }

    /// Return the index key for this record.
    ///
    /// The key is derived from the normalized reference, so pulling the same
    /// reference again replaces the record instead of adding a duplicate.
    fn key(&self) -> String {
        let hash = Digest::from_bytes(self.reference.as_bytes());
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

/// Serialize a digest as its OCI text form.
mod digest_text {
    use cakwe_store::Digest;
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
    use cakwe_store::Digest;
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
        Digest::from_bytes([byte])
    }

    fn record() -> ImageRecord {
        ImageRecord {
            reference: "docker.io/library/alpine:3.20".to_owned(),
            platform: "linux/amd64".to_owned(),
            manifest: digest(1),
            layers: vec![digest(3), digest(4)],
            size: 42,
            env: vec!["PATH=/usr/bin".to_owned(), "GREETING=hi=there".to_owned()],
        }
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
}
