// Shared entries for a program's own memory, made the way WebKit's SharedMemory makes them: READ with
// VM_PROT_IS_MASK, MAP_MEM_VM_SHARE and MAP_MEM_USE_DATA_ADDR. XNU (vm_memory_entry.c,
// mach_make_memory_entry_share) accepts all of it: large ranges, ranges that were shared in part before, constants,
// data, the stack, files. Without it Safari's processes stop with "Failed to create memory entry for shared memory".
#include <fcntl.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t *, mach_vm_size_t, int);
extern kern_return_t mach_vm_copy(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t);
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int,
	mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);

#define P 16384ul
static const char constant[100000] = {1, 2, 3};
static char filled[100000] = {1};
static int failures;

static char *get(size_t n)
{
	mach_vm_address_t a = 0;
	return mach_vm_allocate(mach_task_self(), &a, n, VM_FLAGS_ANYWHERE) ? NULL : (char *)(uintptr_t)a;
}

// Makes an entry of the range, maps it and compares. With `live`, a later change has to show in the mapping.
static void entry(const char *what, char *a, size_t n, int protection, int live)
{
	memory_object_size_t size = n;
	mach_port_t port = MACH_PORT_NULL;
	mach_vm_address_t b = 0;
	int kr = mach_make_memory_entry_64(mach_task_self(), &size, (uintptr_t)a,
		protection | VM_PROT_IS_MASK | MAP_MEM_VM_SHARE | MAP_MEM_USE_DATA_ADDR, &port, MACH_PORT_NULL);
	if (kr != KERN_SUCCESS || size < n) {
		failures++;
		printf("FAIL: %s: entry refused (%d), size %llu of %zu\n", what, kr, (unsigned long long)size, n);
		return;
	}
	kr = mach_vm_map(mach_task_self(), &b, n, 0, VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR, port, 0, FALSE,
		VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE);
	if (kr == KERN_SUCCESS && live)
		a[n - 1]++;
	if (kr != KERN_SUCCESS || memcmp((char *)(uintptr_t)b, a, n)) {
		failures++;
		printf("FAIL: %s: %s (%d)\n", what, kr ? "not mapped" : "other contents", kr);
	}
	if (kr == KERN_SUCCESS && (kr = mach_vm_deallocate(mach_task_self(), b, n))) {
		failures++;
		printf("FAIL: %s: not freed (%d)\n", what, kr);
	}
	mach_port_deallocate(mach_task_self(), port);
}

// A copy as CoreServices makes one of its app database.
static char *copy_of(char *a, size_t n)
{
	char *b = get(n);
	if (mach_vm_copy(mach_task_self(), (uintptr_t)a, n, (uintptr_t)b) || memcmp(a, b, n)) {
		failures++;
		printf("FAIL: a copy of %zu bytes\n", n);
	}
	return b;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	// From the second copy on, programs can share the pages until they write to them.
	for (size_t n = 65536; n <= 16777216; n *= 4) {
		char *from = get(n);
		for (size_t i = 0; i < n; i++)
			from[i] = (char)(i * 13 >> 6);
		char *first = copy_of(from, n), *second = copy_of(from, n), *third = copy_of(from, n);
		entry("a copy", second, n, 3, 1);
		second[1]++;
		if (first[1] != from[1] || third[1] != from[1] || memcmp(second + 2, from + 2, n - 3) || memcmp(third, from, n)) {
			failures++;
			printf("FAIL: copies of %zu bytes change each other\n", n);
		}
		entry("a part of a copy", third + P, P, 3, 1);
		entry("a copy of a copy", copy_of(second, n), n, 3, 1);
	}
	for (size_t megabytes = 1; megabytes <= 64; megabytes *= 4)
		for (int extra = -1; extra < 2; extra++) {
			size_t n = megabytes * 1048576 + extra * (long)P;
			char *a = get(n);
			a[n / 2] = 5;
			entry("a large range", a, n, 3, 1);
			mach_vm_deallocate(mach_task_self(), (uintptr_t)a, n);
		}
	char *a = get(8 * P);
	entry("a part", a + 2 * P, 2 * P, 3, 1);
	entry("then a part of the part", a + 3 * P, P, 3, 1);
	entry("constants", (char *)constant + 5, 90000, 1, 0);
	entry("data", filled + 5, 90000, 1, 0);
	a = malloc(200);
	memset(a, 5, 200);
	entry("a small malloc", a, 200, 1, 0);
	entry("a small constant", (char *)"hello there", 12, 1, 0);
	a = malloc(20000000);
	memset(a, 5, 20000000);
	entry("a large malloc", a, 20000000, 1, 0);
	char local[5000];
	memset(local, 3, sizeof(local));
	// The thread that asks goes on using this memory, and the child gets it too.
	entry("the stack", local, sizeof(local), 1, 0);
	pid_t child = fork();
	if (!child)
		_exit(local[0] != 3 || local[sizeof(local) - 1] != 3);
	int status = -1;
	if (child < 0 || waitpid(child, &status, 0) != child || status) {
		failures++;
		printf("FAIL: a child after the stack was shared: status %d\n", status);
	}
	int fd = open(argv[argc > 1], O_RDONLY); // this program, or a file that was given
	off_t length = lseek(fd, 0, SEEK_END);
	if (length > 0) {
		entry("a private file", mmap(NULL, length, PROT_READ, MAP_PRIVATE, fd, 0), length, 1, 0);
		entry("a shared file", mmap(NULL, length, PROT_READ, MAP_SHARED, fd, 0), length, 1, 0);
		a = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	}
	// The whole pages of a short file, as logd asks for them: zeros after its end.
	char name[] = "/tmp/memory-entry-XXXXXX";
	int small = mkstemp(name);
	unlink(name);
	for (int size = 100; size < 40000; size += 4096) {
		ftruncate(small, size);
		pwrite(small, "end", 3, size - 3);
		char *map = mmap(NULL, size, PROT_READ, MAP_PRIVATE, small, 0);
		size_t whole = (size + vm_page_size - 1) & ~(size_t)(vm_page_size - 1);
		for (int kind = 0; kind < 2; kind++) {
			memory_object_size_t n = whole;
			mach_port_t port = MACH_PORT_NULL;
			mach_vm_address_t b = 0;
			int kr = mach_make_memory_entry_64(mach_task_self(), &n, (uintptr_t)map,
				VM_PROT_READ | (kind ? MAP_MEM_VM_SHARE : MAP_MEM_VM_COPY), &port, MACH_PORT_NULL);
			if (!kr)
				kr = mach_vm_map(mach_task_self(), &b, whole, 0, VM_FLAGS_ANYWHERE, port, 0, FALSE,
					VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE);
			const char *got = (const char *)(uintptr_t)b;
			if (kr || memcmp(got + size - 3, "end", 3) || (whole > (size_t)size && got[whole - 1])) {
				failures++;
				printf("FAIL: whole pages of a file of %d bytes, %s: %d\n", size, kind ? "share" : "copy", kr);
			}
		}
	}
	if (length > 0) {
		entry("a private writable file", a, length, 1, 0);
		a[0]++;
		entry("the file with a change", a, length, 1, 0);
	}
	puts(failures ? "FAILED" : "PASSED");
	return failures != 0;
}
