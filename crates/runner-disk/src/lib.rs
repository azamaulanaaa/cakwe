//! Build bootable ext4 and qcow2 disks.
//!
//! The crate is the disk layer for `runner`:
//!
//! - [`ext4`] writes a raw ext4 image from tar streams
//! - [`qcow2`] converts the raw image into a standalone qcow2 image
//! - [`store`] compresses and stores the qcow2 artifact
//! - [`job`] creates a writable qcow2 overlay over a qcow2 base
//!
//! The crate is pure Rust. It does not call `mke2fs`, `qemu-img`, or any other
//! host tool. The ext4 formatter is [`arcbox_ext4`], which also applies OCI
//! whiteouts. The qcow2 writer is [`imago`], the same library that libkrun uses
//! to read qcow2.
//!
//! The crate does not know about registries, image manifests, or image
//! metadata. Layer resolution lives in a higher layer.
//!
//! # Size
//!
//! The ext4 image size must be a multiple of one block group, which is 128 MiB
//! with 4096-byte blocks. [`plan_size`] applies that rule.
//!
//! # Boot contract
//!
//! The stored artifact is a qcow2 image. Boot a job overlay as a qcow2 block
//! device; its backing file is the base qcow2.
//!
//! ```text
//! BlockDevice::new("vda", job_path, DiskFormat::Qcow2)
//! set_root_disk_remount("/dev/vda", Some("ext4"), None)
//! ```

pub mod error;
pub mod ext4;
pub mod job;
pub mod qcow2;
pub mod size;
pub mod store;
mod tar;

pub use error::{Error, Result};
pub use ext4::{Ext4Disk, Ext4Image};
pub use job::{JobDisk, create_job};
pub use qcow2::{QcowImage, convert};
pub use size::{BLOCK_SIZE, GROUP_ALIGN, MIN_IMAGE_SIZE, plan_size};
pub use store::StoredDisk;
