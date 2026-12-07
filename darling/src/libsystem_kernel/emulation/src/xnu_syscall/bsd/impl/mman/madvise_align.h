#ifndef _XSIM_MADVISE_ALIGN_H
#define _XSIM_MADVISE_ALIGN_H

#include <stdint.h>

#ifndef XSIM_MADVISE_PAGE_SIZE
#define XSIM_MADVISE_PAGE_SIZE 4096UL
#endif

/*
 * Align (addr, len) to page boundaries matching XNU madvise_sanitize
 * (bsd/kern/kern_mman.c:1395-1425, VM_SANITIZE_FLAGS_SIZE_ZERO_FALLTHROUGH).
 *
 * Returns:
 *   1  if aligned range is ready for Linux madvise(aligned_addr, aligned_len)
 *   0  if len == 0 (no-op success in XNU)
 *  -1  if address/length rounding overflows (caller returns -EINVAL)
 */
static inline int xsim_madvise_align_range(
    uintptr_t addr,
    unsigned long len,
    unsigned long page_size,
    uintptr_t *out_addr,
    unsigned long *out_len)
{
    if (page_size == 0 || (page_size & (page_size - 1UL)) != 0)
        return -1;
    if (len == 0)
        return 0;

    uintptr_t mask = (uintptr_t)(page_size - 1UL);
    uintptr_t start = addr & ~mask;
    unsigned long offset = (unsigned long)(addr - start);
    unsigned long max_ul = ~0UL;

    if (len > max_ul - offset)
        return -1;
    unsigned long span = len + offset;

    if (span > max_ul - (page_size - 1UL))
        return -1;
    unsigned long aligned_len = (span + (page_size - 1UL)) & ~(page_size - 1UL);

    if (start + (uintptr_t)aligned_len < start)
        return -1;

    *out_addr = start;
    *out_len = aligned_len;
    return 1;
}

#endif
