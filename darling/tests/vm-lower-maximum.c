// Lowering the maximum protection (mach_vm_protect with set_maximum) of any memory that is there: a whole
// vm_allocate, a part of it, parts with different protections, malloc, mmap. ColorSync does it to each profile
// it copies. XNU (vm_map.c, vm_map_protect): the current protection loses what the maximum loses, the maximum
// cannot rise again, the pages beside the range keep theirs, and new memory at the address starts over.
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t *, mach_vm_size_t, int);
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
extern kern_return_t mach_vm_protect(vm_map_t, mach_vm_address_t, mach_vm_size_t, boolean_t, vm_prot_t);

#define P 16384ul
static int failures;
static void is(const char *what, int got, int wanted)
{
	if (got != wanted) { failures++; printf("FAIL: %s: %d, not %d\n", what, got, wanted); }
}
static int set(char *a, size_t n, int maximum, int protection)
{
	return mach_vm_protect(mach_task_self(), (mach_vm_address_t)(uintptr_t)a, n, maximum, protection);
}
static char *get(size_t n)
{
	mach_vm_address_t a = 0;
	return mach_vm_allocate(mach_task_self(), &a, n, VM_FLAGS_ANYWHERE) ? NULL : (char *)(uintptr_t)a;
}
static int writes(char *a) // in a child, which also shows that the record survives a fork
{
	int status = 0;
	fflush(stdout);
	pid_t child = fork();
	if (!child) { *(volatile char *)a = 1; _exit(0); }
	waitpid(child, &status, 0);
	return status == 0;
}

int main(void)
{
	char *a = get(4 * P);
	memset(a, 7, 4 * P);
	is("all of it", set(a, 4 * P, 1, VM_PROT_READ), KERN_SUCCESS);
	is("still readable", a[P], 7);
	is("a write", writes(a), 0);
	is("write access again", set(a, 4 * P, 0, 3), KERN_PROTECTION_FAILURE);
	is("mprotect", mprotect(a, P, PROT_READ | PROT_WRITE), -1);
	is("a higher maximum", set(a, 4 * P, 1, 3), KERN_PROTECTION_FAILURE);
	is("free it", mach_vm_deallocate(mach_task_self(), (uintptr_t)a, 4 * P), KERN_SUCCESS);
	mach_vm_address_t again = (uintptr_t)a;
	is("the same place", mach_vm_allocate(mach_task_self(), &again, 4 * P, VM_FLAGS_FIXED), KERN_SUCCESS);
	is("a write to new memory there", writes(a), 1);
	is("its maximum", set(a, 4 * P, 0, 3), KERN_SUCCESS);

	a = get(6 * P);
	is("one page read only", mprotect(a + 2 * P, P, PROT_READ), 0);
	is("the middle", set(a + P, 4 * P, 1, VM_PROT_READ), KERN_SUCCESS);
	is("the page before", writes(a), 1);
	is("the first page", writes(a + P), 0);
	is("the read-only page", writes(a + 2 * P), 0);
	is("the last page", writes(a + 4 * P), 0);
	is("the page after", writes(a + 5 * P), 1);
	is("the page after keeps its maximum", set(a + 5 * P, P, 0, 3), KERN_SUCCESS);
	is("a range over the edge", set(a, 6 * P, 0, 3), KERN_PROTECTION_FAILURE);
	is("none for all of it", set(a, 6 * P, 1, 0), KERN_SUCCESS);
	is("reading after that", set(a, P, 0, VM_PROT_READ), KERN_PROTECTION_FAILURE);

	a = mmap(NULL, 4 * P, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	is("the same rights as maximum", set(a, 4 * P, 1, 3), KERN_SUCCESS);
	is("a write after it", writes(a), 1);
	is("mmap", set(a, 4 * P, 1, VM_PROT_READ), KERN_SUCCESS);
	is("replace it", mmap(a, 4 * P, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0) == a, 1);
	is("a write to the replacement", writes(a), 1);

	a = get(4 * P);
	munmap(a + 2 * P, P);
	is("a range with a hole", set(a, 4 * P, 1, VM_PROT_READ), KERN_INVALID_ADDRESS);
	is("nothing changed", writes(a), 1);

	int refused = 0;
	for (int i = 0; i < 3000; i++) {
		a = get(P);
		refused += set(a, P, 1, VM_PROT_READ) != KERN_SUCCESS;
		mach_vm_deallocate(mach_task_self(), (uintptr_t)a, P);
	}
	is("one after another", refused, 0);
	puts(failures ? "FAILED" : "PASSED");
	return failures != 0;
}
