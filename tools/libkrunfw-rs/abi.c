// SPDX-License-Identifier: LGPL-2.1-only
/*
 * The libkrunfw ABI, implemented in C for each target.
 *
 * libkrun loads this as libkrunfw.so.6, libkrunfw.6.dylib, or
 * libkrunfw.dll and calls:
 *
 * - krunfw_get_version(), which must return 6
 * - krunfw_get_kernel(load, entry, size), which returns the kernel image
 *
 * libkrun mmaps the returned pointer, so the image must be page-aligned.
 * The first call copies the embedded blob into a 64 KiB-aligned
 * allocation and keeps it alive for the process.
 *
 * The build copies this file into the output directory next to blob.bin
 * and meta.h and compiles it there. The .incbin directive finds blob.bin
 * in the compiler working directory. The meta.h header holds the load
 * and entry addresses as the KRUNFW_LOAD and KRUNFW_ENTRY defines.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

#include "meta.h"

extern const unsigned char krunfw_blob_start[];
extern const unsigned char krunfw_blob_end[];

#if defined(__APPLE__)
__asm__(".section __TEXT,__const\n"
	"_krunfw_blob_start:\n"
	".incbin \"blob.bin\"\n"
	"_krunfw_blob_end:\n");
#elif defined(__ELF__)
__asm__(".section .rodata\n"
	".local krunfw_blob_start\n"
	".local krunfw_blob_end\n"
	"krunfw_blob_start:\n"
	".incbin \"blob.bin\"\n"
	"krunfw_blob_end:\n");
#else
/* COFF has no .local directive. Hidden visibility keeps the symbols local. */
__asm__(".section .rodata\n"
	"krunfw_blob_start:\n"
	".incbin \"blob.bin\"\n"
	"krunfw_blob_end:\n");
#endif

static atomic_flag kernel_spin = ATOMIC_FLAG_INIT;
static unsigned char *aligned_kernel;

static void lock_kernel(void)
{
	while (atomic_flag_test_and_set_explicit(&kernel_spin,
						 memory_order_acquire)) {
#if defined(__aarch64__)
		__builtin_arm_yield();
#elif defined(__x86_64__) || defined(__i386__)
		__builtin_ia32_pause();
#endif
	}
}

static void unlock_kernel(void)
{
	atomic_flag_clear_explicit(&kernel_spin, memory_order_release);
}

__attribute__((visibility("default")))
unsigned char *krunfw_get_kernel(size_t *load, size_t *entry, size_t *size)
{
	size_t blob_size = (size_t)(krunfw_blob_end - krunfw_blob_start);

	lock_kernel();
	if (aligned_kernel == NULL) {
		/* The allocation lives for the process lifetime. */
		void *raw = malloc(blob_size + 65536);
		uintptr_t aligned;

		if (raw == NULL) {
			unlock_kernel();
			return NULL;
		}
		aligned = ((uintptr_t)raw + 65535) & ~(uintptr_t)65535;
		aligned_kernel = (unsigned char *)aligned;
		memcpy(aligned_kernel, krunfw_blob_start, blob_size);
	}
	unlock_kernel();

	*load = (size_t)KRUNFW_LOAD;
	*entry = (size_t)KRUNFW_ENTRY;
	*size = blob_size;
	return aligned_kernel;
}

__attribute__((visibility("default")))
int krunfw_get_version(void)
{
	return 6;
}
