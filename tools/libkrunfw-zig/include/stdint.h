/* SPDX-License-Identifier: LGPL-2.1-only */
#ifndef CAKWE_LIBKRUNFW_ZIG_STDINT_H
#define CAKWE_LIBKRUNFW_ZIG_STDINT_H

/*
 * Zig's arm_neon.h includes <stdint.h>. Under the kernel's -nostdinc it
 * otherwise reaches Zig's musl headers, which redefine the kernel's int64_t
 * and related typedefs. Use the kernel types instead.
 */
#include <linux/types.h>

#endif
