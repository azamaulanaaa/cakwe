/* SPDX-License-Identifier: LGPL-2.1-only */
#ifndef CAKWE_LIBKRUNFW_ZIG_ARM_NEON_H
#define CAKWE_LIBKRUNFW_ZIG_ARM_NEON_H

/*
 * Zig's arm_neon.h includes arm_vector_types.h before its stdint.h. Under the
 * kernel's -nostdinc, that either reaches Zig's musl headers or the uapi
 * integer types. Neither matches the kernel's types.
 *
 * Define the kernel integer types from the uapi __u8/__u64 types, then fall
 * through to Zig's header. The kernel's own int-ll64.h uses the same
 * underlying types, so a repeated typedef is harmless.
 */
#include <linux/types.h>

#ifndef __ASSEMBLY__
typedef __s8 s8;
typedef __u8 u8;
typedef __s16 s16;
typedef __u16 u16;
typedef __s32 s32;
typedef __u32 u32;
typedef __s64 s64;
typedef __u64 u64;

typedef u8 uint8_t;
typedef u16 uint16_t;
typedef u32 uint32_t;
typedef u64 uint64_t;

typedef s8 int8_t;
typedef s16 int16_t;
typedef s32 int32_t;
typedef s64 int64_t;
#endif

#include_next <arm_neon.h>

#endif
