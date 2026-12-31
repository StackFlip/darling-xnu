// New memory over old memory with the flags that allocators add, and malloc's purgeable zone. See vm-map-overwrite-flags.md.
#include <mach/mach.h>
#include <malloc/malloc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Not in the iOS SDK.
extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int, mem_entry_name_port_t,
    memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
extern kern_return_t mach_vm_purgable_control(mach_port_t, mach_vm_address_t, int, int *);

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

static void over(const char *name, int extra, kern_return_t want)
{
	const mach_vm_size_t size = 0x10000;
	const int tag = VM_MAKE_TAG(VM_MEMORY_MALLOC_LARGE);
	mach_vm_address_t base = 0;
	kern_return_t kr = mach_vm_map(mach_task_self(), &base, 3 * size, 0, VM_FLAGS_ANYWHERE | tag, 0, 0, FALSE,
	    VM_PROT_DEFAULT, VM_PROT_ALL, VM_INHERIT_DEFAULT);
	CHECK(kr == KERN_SUCCESS, "%s: setup kr=%d", name, kr);
	if (kr)
		return;
	memset((void *)(uintptr_t)base, 0xaa, 3 * size);
	mach_vm_address_t at = base + size;
	kr = mach_vm_map(mach_task_self(), &at, size, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE | tag | extra, 0, 0, FALSE,
	    VM_PROT_DEFAULT, VM_PROT_ALL, VM_INHERIT_DEFAULT);
	printf("%s: kr=%d\n", name, kr);
	CHECK(kr == want, "%s: kr=%d, want %d", name, kr, want);
	if (!kr) {
		const unsigned char *b = (const unsigned char *)(uintptr_t)base;
		CHECK(at == base + size && b[size - 1] == 0xaa && b[size] == 0 && b[2 * size - 1] == 0 && b[2 * size] == 0xaa,
		    "%s: the wrong bytes changed", name);
	}
	if (!kr && (extra & VM_FLAGS_PURGABLE)) {
		int state = VM_PURGABLE_VOLATILE;
		kr = mach_vm_purgable_control(mach_task_self(), at, VM_PURGABLE_SET_STATE, &state);
		CHECK(!kr && state == VM_PURGABLE_NONVOLATILE, "%s: set kr=%d state=%d", name, kr, state);
		kr = mach_vm_purgable_control(mach_task_self(), at, VM_PURGABLE_GET_STATE, &state);
		CHECK(!kr && state == VM_PURGABLE_VOLATILE, "%s: get kr=%d state=%d", name, kr, state);
	}
	mach_vm_deallocate(mach_task_self(), base, 3 * size);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	over("no extra flag", 0, KERN_SUCCESS);
	over("purgeable", VM_FLAGS_PURGABLE, KERN_SUCCESS);
	over("no cache", VM_FLAGS_NO_CACHE, KERN_SUCCESS);
	static const size_t sizes[] = { 0x10000, 0x14000, 0x18000, 0x20000, 0x24000, 0x104000 };
	malloc_zone_t *zone = malloc_default_purgeable_zone();
	printf("the purgeable zone is %s\n", zone == malloc_default_zone() ? "the default one" : "another one");
	for (int round = 0; round < 4; round++)
		for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
			void *blocks[8];
			for (int k = 0; k < 8; k++) {
				blocks[k] = malloc_zone_malloc(zone, sizes[i]);
				CHECK(blocks[k] != NULL, "no block of %#zx", sizes[i]);
				if (blocks[k])
					memset(blocks[k], 0x5a, sizes[i]);
			}
			if (blocks[0]) {
				malloc_make_purgeable(blocks[0]);
				malloc_make_nonpurgeable(blocks[0]);
			}
			for (int k = 0; k < 8; k++)
				free(blocks[k]);
			void *plain = calloc(1, sizes[i]);
			CHECK(plain && !*(char *)plain && !((char *)plain)[sizes[i] - 1], "an ordinary block of %#zx is not empty", sizes[i]);
			free(plain);
		}
	printf(failures ? "FAILED\n" : "PASS\n");
	return failures != 0;
}
