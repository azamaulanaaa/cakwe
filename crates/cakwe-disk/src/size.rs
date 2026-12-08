//! Image size planning.
//!
//! The ext4 formatter rounds the superblock block count up to a whole block
//! group. The kernel rejects an image when that count is larger than the
//! device, so the image size must be a multiple of one block group.
//!
//! With 4096-byte blocks, one block group is `8 * 4096 * 4096` bytes, which is
//! 128 MiB. Every planned size is rounded up to that boundary.

/// The block size of every image.
pub const BLOCK_SIZE: u32 = 4096;

/// The size of one ext4 block group.
///
/// The value is `8 * block_size * block_size`. The image size must be a
/// multiple of this value.
pub const GROUP_ALIGN: u64 = 8 * BLOCK_SIZE as u64 * BLOCK_SIZE as u64;

/// The smallest image that the builder creates.
pub const MIN_IMAGE_SIZE: u64 = GROUP_ALIGN;

/// The smallest slack that the planner adds to a measured payload.
///
/// A guest needs room to install tools and write build output.
/// The floor keeps that room on small images.
/// The base disk cache key includes this value. A policy change
/// therefore rebuilds cached base disks at the new size.
pub const PLAN_SLACK_MIN: u64 = 512 * 1024 * 1024;

/// Return the image size for a measured payload.
///
/// The function adds the larger of 20 percent and [`PLAN_SLACK_MIN`]
/// of slack, applies the minimum, and rounds up to [`GROUP_ALIGN`].
pub fn plan_size(measured: u64) -> u64 {
    let slack = (measured / 5).max(PLAN_SLACK_MIN);
    let wanted = measured.saturating_add(slack).max(MIN_IMAGE_SIZE);
    wanted.div_ceil(GROUP_ALIGN).saturating_mul(GROUP_ALIGN)
}

/// Return the number of bytes that one file needs on disk.
///
/// The function rounds the size up to a block, and adds one inode. It does not
/// count directory blocks.
pub fn file_footprint(size: u64) -> u64 {
    size.div_ceil(BLOCK_SIZE as u64)
        .saturating_mul(BLOCK_SIZE as u64)
        .saturating_add(256)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_minimum_is_one_group() {
        assert_eq!(MIN_IMAGE_SIZE, 128 * 1024 * 1024);
        assert_eq!(PLAN_SLACK_MIN, 512 * 1024 * 1024);
        assert_eq!(plan_size(0), PLAN_SLACK_MIN);
    }

    #[test]
    fn sizes_are_multiples_of_one_group() {
        for measured in [1, 4096, 10_000_000, 200 * 1024 * 1024] {
            assert_eq!(plan_size(measured) % GROUP_ALIGN, 0);
        }
    }

    #[test]
    fn a_small_image_gets_the_slack_floor() {
        assert_eq!(plan_size(10 * 1024 * 1024), 640 * 1024 * 1024);
    }

    #[test]
    fn a_large_image_gets_slack() {
        let measured = 300 * 1024 * 1024;
        let planned = plan_size(measured);
        assert!(planned > measured);
        assert!(planned >= measured + measured / 5);
    }

    #[test]
    fn the_planned_size_saturates_on_overflow() {
        assert_eq!(plan_size(u64::MAX), u64::MAX);
    }

    #[test]
    fn the_file_footprint_saturates_on_overflow() {
        assert_eq!(file_footprint(u64::MAX), u64::MAX);
    }

    #[test]
    fn a_file_rounds_up_to_a_block() {
        assert_eq!(file_footprint(0), 256);
        assert_eq!(file_footprint(1), 4096 + 256);
        assert_eq!(file_footprint(4096), 4096 + 256);
        assert_eq!(file_footprint(4097), 8192 + 256);
    }
}
