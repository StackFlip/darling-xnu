/*
 * Guest regression for mach_vm_allocate with VM_FLAGS_FIXED | VM_MAKE_TAG(VM_MEMORY_REALLOC)
 * (libmalloc large_try_realloc_in_place pattern) and VM_FLAGS_OVERWRITE / size == 0.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_statistics.h>

#define CHECK(expr)                                                                         \
    do {                                                                                    \
        if (!(expr)) {                                                                      \
            fprintf(stderr, "FAIL line %d: %s (errno=%d)\n", __LINE__, #expr, errno);       \
            return 1;                                                                       \
        }                                                                                   \
    } while (0)

int main(void)
{
    const size_t page = (size_t)sysconf(_SC_PAGESIZE);
    CHECK(page >= 4096);

    /* Reserve 4 pages, then release the upper 2 so pages [0..2) are backed and [2..4) are free. */
    mach_vm_address_t base = 0;
    CHECK(mach_vm_allocate(mach_task_self(), &base, page * 4, VM_FLAGS_ANYWHERE) == KERN_SUCCESS);
    CHECK(mach_vm_deallocate(mach_task_self(), base + page * 2, page * 2) == KERN_SUCCESS);

    unsigned char *buf = (unsigned char *)(uintptr_t)base;
    memset(buf, 0x5a, page * 2);
    buf[page * 2 - 1] = 0xa5;

    /* 1. In-place growth via VM_FLAGS_FIXED | VM_MAKE_TAG(VM_MEMORY_REALLOC) into the free gap. */
    mach_vm_address_t grow_addr = base + page * 2;
    kern_return_t kr = mach_vm_allocate(
        mach_task_self(),
        &grow_addr,
        page,
        VM_FLAGS_FIXED | VM_MAKE_TAG(VM_MEMORY_REALLOC));
    CHECK(kr == KERN_SUCCESS);
    CHECK(grow_addr == base + page * 2);
    /* Caller's last page must still be mapped with intact bytes, and the new page zero-filled. */
    CHECK(buf[page * 2 - 1] == 0xa5);
    CHECK(buf[page * 2] == 0);
    buf[page * 2] = 0x3c;

    /* 2. Negative space: VM_FLAGS_FIXED | VM_MEMORY_REALLOC onto an occupied page must fail
     *    with KERN_NO_SPACE without unmapping or corrupting either the previous or target page. */
    mach_vm_address_t occupied = base + page;
    kr = mach_vm_allocate(
        mach_task_self(),
        &occupied,
        page,
        VM_FLAGS_FIXED | VM_MAKE_TAG(VM_MEMORY_REALLOC));
    CHECK(kr == KERN_NO_SPACE);
    CHECK(buf[0] == 0x5a);
    CHECK(buf[page] == 0x5a);
    CHECK(buf[page * 2 - 1] == 0xa5);
    CHECK(buf[page * 2] == 0x3c);

    /* 3. VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE replaces the target page with fresh zero pages. */
    mach_vm_address_t ow = base + page;
    kr = mach_vm_allocate(mach_task_self(), &ow, page, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE);
    CHECK(kr == KERN_SUCCESS);
    CHECK(ow == base + page);
    CHECK(buf[0] == 0x5a);
    CHECK(buf[page] == 0);
    CHECK(buf[page * 2] == 0x3c);

    /* 4. Zero-size allocation succeeds without altering existing pages. */
    mach_vm_address_t zero_addr = base;
    CHECK(mach_vm_allocate(mach_task_self(), &zero_addr, 0, VM_FLAGS_FIXED) == KERN_SUCCESS);

    CHECK(mach_vm_deallocate(mach_task_self(), base, page * 3) == KERN_SUCCESS);
    puts("PASS: mach_vm_allocate VM_MEMORY_REALLOC in-place growth and negative space");
    return 0;
}
