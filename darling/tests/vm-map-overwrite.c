// New memory at a fixed address with VM_FLAGS_OVERWRITE replaces whatever is there, also shared memory. See vm-map-overwrite.md.
#include <mach/mach.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t*, mach_vm_size_t, mach_vm_offset_t, int, mem_entry_name_port_t,
	memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);
extern kern_return_t mach_vm_region(vm_map_t, mach_vm_address_t*, mach_vm_size_t*, vm_region_flavor_t, vm_region_info_t,
	mach_msg_type_number_t*, mach_port_t*);
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);

enum { PART = 0x10000, ALL = 4 * PART };
static int failed;

static void check(const char* what, int good, int value)
{
	printf("%s %s: %d\n", good ? "ok  " : "FAIL", what, value);
	failed += !good;
}

static int is_all(const unsigned char* p, size_t size, int value)
{
	for (size_t i = 0; i < size; i++)
		if (p[i] != value)
			return 0;
	return 1;
}

static int is_mapped(const void* p, size_t size)
{
	mach_vm_address_t a = (uintptr_t) p;
	mach_vm_size_t found = 0;
	vm_region_basic_info_data_64_t info;
	mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
	mach_port_t object = MACH_PORT_NULL;
	return !mach_vm_region(mach_task_self(), &a, &found, VM_REGION_BASIC_INFO_64, (vm_region_info_t) &info, &count, &object) &&
		a < (uintptr_t) p + size;
}

static unsigned char* fresh(size_t size, int value)
{
	vm_address_t a = 0;
	if (vm_allocate(mach_task_self(), &a, size, VM_FLAGS_ANYWHERE)) {
		puts("FAIL no memory");
		exit(2);
	}
	memset((void*) a, value, size);
	return (unsigned char*) a;
}

static mach_port_t entry_of(void* p, size_t wanted)
{
	mach_port_t entry = MACH_PORT_NULL;
	vm_size_t size = wanted;
	int kr = mach_make_memory_entry(mach_task_self(), &size, (vm_address_t) p, VM_PROT_READ | VM_PROT_WRITE, &entry, MACH_PORT_NULL);
	if (kr) {
		printf("FAIL memory entry: %d\n", kr);
		exit(2);
	}
	return entry;
}

static int overwrite(void* p, size_t size)
{
	mach_vm_address_t a = (uintptr_t) p;
	int kr = mach_vm_map(mach_task_self(), &a, size, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE | VM_MAKE_TAG(VM_MEMORY_MALLOC_LARGE),
		MACH_PORT_NULL, 0, FALSE, VM_PROT_DEFAULT, VM_PROT_ALL, VM_INHERIT_DEFAULT);
	return kr ? kr : a == (uintptr_t) p ? 0 : -1;
}

static int map_entry(mach_port_t entry, void* where, size_t size)
{
	mach_vm_address_t a = (uintptr_t) where;
	return mach_vm_map(mach_task_self(), &a, size, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, entry, 0, FALSE, VM_PROT_DEFAULT,
		VM_PROT_DEFAULT, VM_INHERIT_NONE);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	unsigned char* own = fresh(ALL, 1);
	int kr = overwrite(own, ALL);
	check("over private memory", !kr && is_all(own, ALL, 0), kr);

	unsigned char* source = fresh(ALL, 2);
	mach_port_t entry = entry_of(source, ALL);
	kr = overwrite(source, ALL);
	check("over memory that an entry names", !kr && is_all(source, ALL, 0), kr);

	own = fresh(ALL, 3);
	kr = map_entry(entry, source, ALL) ?: overwrite(source, ALL);
	check("over a whole mapped entry", !kr && is_all(source, ALL, 0), kr);

	kr = map_entry(entry, own + PART, PART);
	check("an entry in the middle of private memory", !kr && is_all(own, PART, 3) && is_all(own + PART, PART, 2), kr);
	kr = overwrite(own, ALL);
	check("over private memory with a mapped entry in it", !kr && is_all(own, ALL, 0), kr);

	own = fresh(ALL, 3);
	kr = map_entry(entry, own, PART) ?: map_entry(entry, own + PART, PART) ?: overwrite(own, 2 * PART);
	check("over two mapped entries", !kr && is_all(own, 2 * PART, 0) && is_all(own + 2 * PART, 2 * PART, 3), kr);

	own = fresh(ALL, 3);
	kr = map_entry(entry, own, ALL) ?: overwrite(own + PART, PART);
	check("over a part of a mapped entry", !kr && is_all(own, PART, 2) && is_all(own + PART, PART, 0) && is_all(own + 2 * PART, 2 * PART, 2), kr);
	kr = overwrite(own + 2 * PART, PART);
	check("over the next part", !kr && is_all(own, PART, 2) && is_all(own + PART, 2 * PART, 0) && is_all(own + 3 * PART, PART, 2), kr);
	own[0] = 4;
	own[ALL - 1] = 5;
	kr = mach_vm_deallocate(mach_task_self(), (uintptr_t) own, ALL);
	check("free the parts together", !kr && !is_mapped(own, ALL), kr);

	own = fresh(ALL, 3);
	kr = map_entry(entry, own, ALL) ?: mach_vm_deallocate(mach_task_self(), (uintptr_t) own + PART, PART);
	check("free a part of a mapped entry", !kr && own[1] == 2 && !is_mapped(own + PART, PART) && is_all(own + 2 * PART, PART, 2), kr);
	kr = munmap(own + 2 * PART, PART) ? errno : 0;
	check("munmap a part of a mapped entry", !kr && own[1] == 2 && !is_mapped(own + PART, 2 * PART) && own[3 * PART] == 2, kr);
	void* placed = mmap(own + 3 * PART, PART, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0);
	kr = placed == MAP_FAILED ? errno : 0;
	check("mmap with MAP_FIXED over a part of a mapped entry", !kr && own[1] == 2 && is_all(own + 3 * PART, PART, 0), kr);

	own = fresh(ALL, 3);
	vm_address_t part = (vm_address_t) own + PART;
	kr = map_entry(entry, own, ALL) ?: vm_allocate(mach_task_self(), &part, PART, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE);
	check("vm_allocate over a part of a mapped entry", !kr && is_all(own + 1, PART - 1, 2) && is_all(own + PART, PART, 0) && own[2 * PART] == 2, kr);
	mach_port_t other = entry_of(own + PART, PART);
	kr = map_entry(other, own + 3 * PART, PART);
	own[PART + 9] = 7;
	check("and an entry for the new memory", !kr && own[3 * PART + 9] == 7 && own[2 * PART + 9] == 2, kr);

	// The entry still has its memory: nothing above changed it, apart from the two bytes.
	unsigned char* again = fresh(ALL, 6);
	kr = map_entry(entry, again, ALL);
	check("the entry keeps what was written through it", !kr && again[0] == 4 && again[ALL - 1] == 5 && is_all(again + 1, ALL - 2, 2), kr);

	// What an allocator does with a large block that comes back: calloc puts new memory over it.
	int dirty = 0, refused = 0;
	for (int i = 0; i < 200; i++) {
		size_t size = PART * (1 + i % 4);
		unsigned char* block = malloc(size);
		memset(block, 7, size);
		mach_port_t shared = MACH_PORT_NULL;
		vm_size_t given = size;
		if (i % 3 && mach_make_memory_entry(mach_task_self(), &given, (vm_address_t) block, VM_PROT_READ | VM_PROT_WRITE, &shared, MACH_PORT_NULL))
			refused++;
		if (i % 3 == 2 && shared) {
			mach_vm_address_t a = 0;
			if (mach_vm_map(mach_task_self(), &a, size, 0, VM_FLAGS_ANYWHERE, shared, 0, FALSE, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE) ||
				mach_vm_deallocate(mach_task_self(), a, size))
				dirty++;
		}
		free(block);
		block = calloc(1, size);
		dirty += !is_all(block, size, 0);
		memset(block, 8, size);
		free(block);
		if (shared)
			mach_port_deallocate(mach_task_self(), shared);
	}
	check("200 times calloc after sharing and freeing a block", !dirty, dirty);
	printf("note: %d of these blocks could not be shared\n%d failures\n", refused, failed);
	return failed != 0;
}
