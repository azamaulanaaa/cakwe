//! The content-addressed object store.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use sha2::Digest as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::digest::Digest;
use crate::error::{Error, Result};

/// A buffered writer for one object.
///
/// The caller writes the object and calls `shutdown` to publish it. The writer
/// does not verify the digest.
pub type Writer = object_store::buffered::BufWriter;

/// A reader for one object.
///
/// The reader does not verify the digest. Use [`Store::get`] for a verified
/// copy.
pub struct Reader {
    stream: BoxStream<'static, object_store::Result<Bytes>>,
    buffer: Bytes,
    offset: usize,
    done: bool,
}

impl Reader {
    /// Create a reader from an object stream.
    fn new(stream: BoxStream<'static, object_store::Result<Bytes>>) -> Self {
        Self {
            stream,
            buffer: Bytes::new(),
            offset: 0,
            done: false,
        }
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.offset < self.buffer.len() {
                let start = self.offset;
                let end = self.buffer.len().min(start.saturating_add(buf.remaining()));
                buf.put_slice(&self.buffer[start..end]);
                self.offset = end;
                return Poll::Ready(Ok(()));
            }
            if self.done {
                return Poll::Ready(Ok(()));
            }
            match self.stream.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(bytes))) => {
                    self.buffer = bytes;
                    self.offset = 0;
                }
                Poll::Ready(Some(Err(error))) => {
                    self.done = true;
                    return Poll::Ready(Err(std::io::Error::other(error)));
                }
                Poll::Ready(None) => {
                    self.done = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// A content-addressed object store.
///
/// Every object is keyed by its SHA-256 digest. The caller chooses the backend:
/// `LocalFileSystem`, `InMemory`, S3, or a custom store.
#[derive(Clone)]
pub struct Store {
    objects: Arc<dyn ObjectStore>,
}

impl Store {
    /// Create a store from an object store.
    ///
    /// The caller chooses the backend and its location.
    pub fn new(objects: Arc<dyn ObjectStore>) -> Self {
        Self { objects }
    }

    /// Return the object store.
    pub fn objects(&self) -> &Arc<dyn ObjectStore> {
        &self.objects
    }

    /// Copy an object into the store.
    ///
    /// The function verifies the digest while it uploads the object. The
    /// function publishes the object only when the digest matches. The writer
    /// uses one PUT for a small object and a multipart upload for a large one.
    /// # Errors
    ///
    /// Returns [`crate::Error::DigestMismatch`] when the bytes do not match `digest`.
    /// Returns [`crate::Error::Stream`] when a read, write, or close fails.
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn put(&self, digest: &Digest, mut reader: impl AsyncRead + Unpin) -> Result<()> {
        let mut writer = self.writer(digest);
        let mut hasher = sha2::Sha256::new();
        let mut buffer = vec![0u8; 1024 * 1024];

        loop {
            let read = match reader.read(&mut buffer).await {
                Ok(read) => read,
                Err(source) => {
                    let _ = writer.abort().await;
                    return Err(Error::Stream {
                        operation: "read",
                        source,
                    });
                }
            };
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            if let Err(source) = writer.write_all(&buffer[..read]).await {
                let _ = writer.abort().await;
                return Err(Error::Stream {
                    operation: "write",
                    source,
                });
            }
        }

        let actual = Digest::from_sha256(&hasher.finalize());
        if actual != *digest {
            let _ = writer.abort().await;
            return Err(Error::DigestMismatch {
                expected: digest.to_string(),
                actual: actual.to_string(),
            });
        }

        writer.shutdown().await.map_err(|source| Error::Stream {
            operation: "close",
            source,
        })?;
        Ok(())
    }

    /// Copy a small object into the store.
    ///
    /// The function verifies the digest before it publishes the object. Use
    /// [`Store::put`] for a large object.
    /// # Errors
    ///
    /// Returns [`crate::Error::DigestMismatch`] when the bytes do not match `digest`.
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn put_bytes(&self, digest: &Digest, bytes: &[u8]) -> Result<()> {
        let actual = Digest::from_bytes(bytes);
        if actual != *digest {
            return Err(Error::DigestMismatch {
                expected: digest.to_string(),
                actual: actual.to_string(),
            });
        }
        self.objects
            .put(&content_path(digest), PutPayload::from(bytes.to_vec()))
            .await?;
        Ok(())
    }

    /// Copy an object to a writer.
    ///
    /// The function verifies the digest while it copies. The function writes
    /// the bytes before it checks the digest, so the caller must discard the
    /// output when the function returns an error.
    /// # Errors
    ///
    /// Returns [`crate::Error::NotFound`] when the object is absent.
    /// Returns [`crate::Error::DigestMismatch`] when the bytes do not match `digest`.
    /// Returns [`crate::Error::Stream`] when a read, write, or flush fails.
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn get(&self, digest: &Digest, mut writer: impl AsyncWrite + Unpin) -> Result<()> {
        let mut reader = self.reader(digest).await?;
        let mut hasher = sha2::Sha256::new();
        let mut buffer = vec![0u8; 1024 * 1024];

        loop {
            let read = reader
                .read(&mut buffer)
                .await
                .map_err(|source| Error::Stream {
                    operation: "read",
                    source,
                })?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            writer
                .write_all(&buffer[..read])
                .await
                .map_err(|source| Error::Stream {
                    operation: "write",
                    source,
                })?;
        }
        writer.flush().await.map_err(|source| Error::Stream {
            operation: "flush",
            source,
        })?;

        let actual = Digest::from_sha256(&hasher.finalize());
        if actual != *digest {
            return Err(Error::DigestMismatch {
                expected: digest.to_string(),
                actual: actual.to_string(),
            });
        }
        Ok(())
    }

    /// Read a small object.
    ///
    /// The function returns `None` when the object is absent.
    /// # Errors
    ///
    /// Returns [`crate::Error::DigestMismatch`] when the bytes do not match the digest.
    /// Returns [`crate::Error::Stream`] when a read, write, or flush fails.
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn get_bytes(&self, digest: &Digest) -> Result<Option<Vec<u8>>> {
        let mut bytes = Vec::new();
        match self.get(digest, &mut bytes).await {
            Ok(()) => Ok(Some(bytes)),
            Err(Error::NotFound { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Return `true` when the object is in the store.
    /// # Errors
    ///
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn has(&self, digest: &Digest) -> Result<bool> {
        let object = content_path(digest);
        match self.objects.head(&object).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Delete an object.
    ///
    /// The function does nothing when the object is absent. The function does
    /// not check references.
    /// # Errors
    ///
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn delete(&self, digest: &Digest) -> Result<()> {
        match self.objects.delete(&content_path(digest)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Create a buffered writer for an object.
    ///
    /// The caller writes the object and calls `shutdown` to publish it. The
    /// writer does not verify the digest.
    pub fn writer(&self, digest: &Digest) -> Writer {
        Writer::new(self.objects.clone(), content_path(digest))
    }

    /// Create a reader for an object.
    ///
    /// The reader does not verify the digest. Use [`Store::get`] for a verified
    /// copy.
    /// # Errors
    ///
    /// Returns [`crate::Error::NotFound`] when the object is absent.
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn reader(&self, digest: &Digest) -> Result<Reader> {
        let object = content_path(digest);
        let result = match self.objects.get(&object).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => {
                return Err(Error::NotFound {
                    key: digest.to_string(),
                });
            }
            Err(error) => return Err(error.into()),
        };
        Ok(Reader::new(result.into_stream()))
    }

    /// Store a named object.
    ///
    /// Named objects are not content-addressed. The function replaces any
    /// object with the same name, and it does not verify the bytes. Use named
    /// objects for mutable caches, not for image content.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidName`] when the name is not valid.
    /// Returns [`crate::Error::Stream`] when a read, write, or close fails.
    pub async fn put_named(&self, name: &str, mut reader: impl AsyncRead + Unpin) -> Result<()> {
        let object = named_path(name)?;
        let mut writer = Writer::new(self.objects.clone(), object);
        let mut buffer = vec![0u8; 1024 * 1024];

        loop {
            let read = match reader.read(&mut buffer).await {
                Ok(read) => read,
                Err(source) => {
                    let _ = writer.abort().await;
                    return Err(Error::Stream {
                        operation: "read",
                        source,
                    });
                }
            };
            if read == 0 {
                break;
            }
            writer
                .write_all(&buffer[..read])
                .await
                .map_err(|source| Error::Stream {
                    operation: "write",
                    source,
                })?;
        }

        writer.shutdown().await.map_err(|source| Error::Stream {
            operation: "close",
            source,
        })
    }

    /// Copy a named object to a writer.
    ///
    /// The function returns `false` when the object is absent.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidName`] when the name is not valid.
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    /// Returns [`crate::Error::Stream`] when a copy or flush fails.
    pub async fn get_named(&self, name: &str, mut writer: impl AsyncWrite + Unpin) -> Result<bool> {
        let object = named_path(name)?;
        let result = match self.objects.get(&object).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };

        let mut reader = Reader::new(result.into_stream());
        tokio::io::copy(&mut reader, &mut writer)
            .await
            .map_err(|source| Error::Stream {
                operation: "copy",
                source,
            })?;
        writer.flush().await.map_err(|source| Error::Stream {
            operation: "flush",
            source,
        })?;
        Ok(true)
    }

    /// Return `true` when the named object is in the store.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidName`] when the name is not valid.
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn has_named(&self, name: &str) -> Result<bool> {
        let object = named_path(name)?;
        match self.objects.head(&object).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Delete a named object.
    ///
    /// The function does nothing when the object is absent.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidName`] when the name is not valid.
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn delete_named(&self, name: &str) -> Result<()> {
        let object = named_path(name)?;
        match self.objects.delete(&object).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Return the size of a named object in bytes.
    ///
    /// The function returns `None` when the object is absent.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidName`] when the name is not valid.
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn size_named(&self, name: &str) -> Result<Option<u64>> {
        let object = named_path(name)?;
        match self.objects.head(&object).await {
            Ok(meta) => Ok(Some(meta.size)),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// List the names of the named objects that start with `prefix`.
    ///
    /// The names are returned without the `named/` part, in sorted order. An
    /// empty prefix lists every named object.
    ///
    /// The backend lists on path segments, and named objects are flat, so the
    /// function lists the `named/` directory and filters the names. A backend
    /// with many named objects returns them all to the caller's process; the
    /// manager keeps that set small.
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidPrefix`] when the prefix is not valid.
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn list_named(&self, prefix: &str) -> Result<Vec<String>> {
        if !prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        {
            return Err(Error::InvalidPrefix(prefix.to_owned()));
        }

        let root = ObjectPath::from("named");
        let mut stream = self.objects.list(Some(&root));
        let mut names = Vec::new();

        while let Some(item) = stream.next().await {
            let meta = item?;
            if let Some(name) = meta.location.to_string().strip_prefix("named/")
                && name.starts_with(prefix)
            {
                names.push(name.to_owned());
            }
        }

        names.sort();
        Ok(names)
    }

    /// List every content object with its size, ordered by digest.
    ///
    /// Content objects are the blobs under `blobs/sha256/`. Named objects are
    /// not content and do not appear in the list.
    /// # Errors
    ///
    /// Returns [`crate::Error::ObjectStore`] when the backend fails.
    pub async fn list_content(&self) -> Result<Vec<(Digest, u64)>> {
        let root = ObjectPath::from("blobs/sha256");
        let mut stream = self.objects.list(Some(&root));
        let mut objects = Vec::new();

        while let Some(item) = stream.next().await {
            let meta = item?;
            let location = meta.location.to_string();
            let Some(hex) = location.strip_prefix("blobs/sha256/") else {
                continue;
            };
            let Ok(digest) = Digest::parse(&format!("sha256:{hex}")) else {
                continue;
            };
            objects.push((digest, meta.size));
        }

        objects.sort();
        Ok(objects)
    }
}

/// Return the object path for a digest.
fn content_path(digest: &Digest) -> ObjectPath {
    ObjectPath::from(format!("blobs/sha256/{}", digest.hex()))
}

/// Return the object path for a named object.
fn named_path(name: &str) -> Result<ObjectPath> {
    if name.is_empty() || name.len() > 200 {
        return Err(Error::InvalidName(name.to_owned()));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(Error::InvalidName(name.to_owned()));
    }

    Ok(ObjectPath::from(format!("named/{name}")))
}
