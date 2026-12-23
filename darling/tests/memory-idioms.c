/*
 * The ways in which programs map memory twice, share it and control it: ring buffers whose second half shows the
 * first (TPCircularBuffer with vm_remap, Apple's VirtualRingBuffer with a memory entry), trampolines made from a code
 * page (libffi), shared files, inheritance across fork, and purgeable memory. Prints one line per check, and exits
 * with the number of failed ones. Output goes to $HOME/Documents/memory-idioms.txt when it runs as an iOS app.
 */
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int, mem_entry_name_port_t,
    memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);

#define SIZE 0x10000
#define SELF mach_task_self()

static int failed;

static void check(const char *name, int error, int good)
{
	failed += error || !good;
	printf("%-48s %s", name, error ? "FAILED" : good ? "ok" : "WRONG");
	if (error) printf(" (0x%x)", error);
	puts("");
	fflush(stdout);
}

/* Both addresses show the same memory. */
static int alias(volatile char *a, volatile char *b)
{
	a[1] = 11;
	b[2] = 22;
	return b[1] == 11 && a[2] == 22;
}

/* What a child's write does: 1 when this process sees it, 0 when not, 2 when the child has no such memory. */
static int child_shares(volatile char *memory)
{
	memory[3] = 1;
	pid_t child = fork();
	if (child == 0) {
		signal(SIGSEGV, SIG_DFL);
		signal(SIGBUS, SIG_DFL);
		if (memory[3] != 1) _exit(9);
		memory[3] = 2;
		_exit(0);
	}
	int status = -1;
	waitpid(child, &status, 0);
	if (WIFSIGNALED(status)) return 2;
	return status ? -1 : memory[3] == 2;
}

static vm_address_t allocate(size_t size)
{
	vm_address_t memory = 0;
	return vm_allocate(SELF, &memory, size, VM_FLAGS_ANYWHERE) ? 0 : memory;
}

static int remap(vm_address_t *to, vm_address_t from, int flags, vm_inherit_t inherit)
{
	vm_prot_t current = 0, maximum = 0;
	return vm_remap(SELF, to, SIZE, 0, flags, SELF, from, FALSE, &current, &maximum, inherit);
}

static void ring_buffers(void)
{
	vm_address_t buffer = allocate(2 * SIZE);
	int error = vm_deallocate(SELF, buffer + SIZE, SIZE);
	vm_address_t mirror = buffer + SIZE;
	if (!error) error = remap(&mirror, buffer, 0, VM_INHERIT_DEFAULT);
	check("ring buffer with vm_remap", error, mirror == buffer + SIZE && alias((char *)buffer, (char *)mirror));
	if (!error) {
		check("  a child gets a copy", 0, child_shares((char *)buffer) == 0 && child_shares((char *)mirror) == 0);
		check("  still one memory after fork", 0, alias((char *)buffer, (char *)mirror));
		vm_address_t taken = buffer;
		check("  a used range is refused", remap(&taken, buffer, 0, VM_INHERIT_DEFAULT) != KERN_NO_SPACE, 1);
	}
	check("  free the whole buffer", vm_deallocate(SELF, buffer, 2 * SIZE), 1);

	buffer = allocate(2 * SIZE);
	mirror = buffer + SIZE;
	error = remap(&mirror, buffer, VM_FLAGS_OVERWRITE, VM_INHERIT_DEFAULT);
	check("ring buffer over used memory", error, alias((char *)buffer, (char *)mirror));
	if (!error) {
		check("  free half of the mirror", vm_deallocate(SELF, mirror + SIZE / 2, SIZE / 2), alias((char *)buffer, (char *)mirror));
		void *reused = mmap((void *)mirror, SIZE / 4, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE | MAP_FIXED, -1, 0);
		check("  map over a part of it", reused == (void *)mirror ? 0 : errno, !alias((char *)buffer, (char *)mirror));
		check("  fork with the parts", 0, child_shares((char *)mirror) == 0 && child_shares((char *)mirror + SIZE / 4) == 0);
	}

	buffer = allocate(2 * SIZE);
	vm_deallocate(SELF, buffer + SIZE, SIZE);
	mach_port_t entry = 0;
	vm_size_t size = SIZE;
	error = mach_make_memory_entry(SELF, &size, buffer, VM_PROT_DEFAULT, &entry, 0);
	mirror = buffer + SIZE;
	if (!error) error = vm_map(SELF, &mirror, SIZE, 0, FALSE, entry, 0, FALSE, VM_PROT_DEFAULT, VM_PROT_DEFAULT, VM_INHERIT_DEFAULT);
	check("ring buffer with a memory entry", error, mirror == buffer + SIZE && alias((char *)buffer, (char *)mirror));
	if (!error) check("  a child gets a copy", 0, child_shares((char *)buffer) == 0 && child_shares((char *)mirror) == 0);
}

static void inheritance(void)
{
	static const char *const names[] = { "share", "copy", "none" };
	static const int expected[] = { 1, 0, 2 };
	char name[80];
	for (int inherit = 0; inherit < 3; inherit++) {
		vm_address_t memory = allocate(SIZE), other = 0;
		int error = remap(&other, memory, VM_FLAGS_ANYWHERE, inherit);
		snprintf(name, sizeof(name), "vm_remap, inherit %s", names[inherit]);
		check(name, error, alias((char *)memory, (char *)other) && child_shares((char *)other) == expected[inherit]);

		for (int wide = 0; wide < 2; wide++) {
			memory = allocate(SIZE);
			memory_object_size_t size = SIZE;
			mach_port_t entry = 0;
			error = mach_make_memory_entry_64(SELF, &size, memory, VM_PROT_DEFAULT, &entry, 0);
			other = 0;
			if (!error && wide) error = mach_vm_map(SELF, (mach_vm_address_t *)&other, SIZE, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, 3, 3, inherit);
			else if (!error) error = vm_map(SELF, &other, SIZE, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, 3, 3, inherit);
			snprintf(name, sizeof(name), "%s of an entry, inherit %s", wide ? "mach_vm_map" : "vm_map", names[inherit]);
			check(name, error, !error && alias((char *)memory, (char *)other) && child_shares((char *)other) == expected[inherit]);
		}

		other = 0;
		error = vm_map(SELF, &other, SIZE, 0, VM_FLAGS_ANYWHERE, 0, 0, FALSE, 3, 7, inherit);
		snprintf(name, sizeof(name), "vm_map of new memory, inherit %s", names[inherit]);
		check(name, error, !error && child_shares((char *)other) == expected[inherit]);

		memory = allocate(SIZE);
		snprintf(name, sizeof(name), "vm_inherit %s", names[inherit]);
		check(name, vm_inherit(SELF, memory, SIZE, inherit), child_shares((char *)memory) == expected[inherit]);
		snprintf(name, sizeof(name), "minherit back from %s", names[inherit]);
		check(name, minherit((void *)memory, SIZE, VM_INHERIT_COPY) ? errno : 0, child_shares((char *)memory) == 0);
	}
}

static int code(void) { return 42; }

static void other_uses(const char *file)
{
	vm_address_t other = 0, page = (vm_address_t)code & ~(vm_address_t)0xfff;
	int error = vm_allocate(SELF, &other, 2 * SIZE, VM_FLAGS_ANYWHERE);
	vm_prot_t current, maximum;
	if (!error) error = vm_remap(SELF, &other, 0x1000, 0, VM_FLAGS_OVERWRITE, SELF, page, FALSE, &current, &maximum, VM_INHERIT_DEFAULT);
	check("vm_remap of code", error, !error && ((int (*)(void))(other + ((vm_address_t)code & 0xfff)))() == 42);

	int fd = open(file, O_RDWR | O_CREAT, 0644);
	ftruncate(fd, SIZE);
	char *mapped = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	other = 0;
	error = remap(&other, (vm_address_t)mapped, VM_FLAGS_ANYWHERE, VM_INHERIT_DEFAULT);
	check("vm_remap of a shared file", error, !error && alias(mapped, (char *)other));
	char byte = 0;
	pread(fd, &byte, 1, 2);
	check("  the file has it", 0, byte == 22);
	close(fd);
	unlink(file);

	vm_address_t memory = allocate(SIZE);
	strcpy((char *)memory, "first");
	memory_object_size_t size = SIZE;
	mach_port_t entry = 0;
	error = mach_make_memory_entry_64(SELF, &size, memory, 3 | MAP_MEM_VM_COPY, &entry, 0);
	strcpy((char *)memory, "later");
	other = 0;
	if (!error) error = vm_map(SELF, &other, SIZE, 0, VM_FLAGS_ANYWHERE, entry, 0, TRUE, 3, 3, VM_INHERIT_DEFAULT);
	check("entry with a copy", error, !error && !strcmp((char *)other, "first"));

	other = 0;
	error = vm_map(SELF, &other, SIZE, 0x3ffff, VM_FLAGS_ANYWHERE, 0, 0, FALSE, 3, 7, VM_INHERIT_DEFAULT);
	check("vm_map with alignment", error, !(other & 0x3ffff));
	vm_address_t aligned = 0;
	error = vm_remap(SELF, &aligned, SIZE, 0x3ffff, VM_FLAGS_ANYWHERE, SELF, other, FALSE, &current, &maximum, VM_INHERIT_DEFAULT);
	check("vm_remap with alignment", error, !error && !(aligned & 0x3ffff) && alias((char *)other, (char *)aligned));

	/* A new mapping in the middle of a reservation with a protection limit leaves the limit on both sides. */
	vm_address_t reserved = 0;
	error = vm_map(SELF, &reserved, 3 * SIZE, 0, VM_FLAGS_ANYWHERE, 0, 0, FALSE, 1, 1, VM_INHERIT_DEFAULT);
	vm_address_t middle = reserved + SIZE;
	if (!error) error = vm_map(SELF, &middle, SIZE, 0, VM_FLAGS_OVERWRITE, 0, 0, FALSE, 3, 7, VM_INHERIT_DEFAULT);
	*(char *)middle = 1;
	check("map inside a read-only reservation", error, vm_protect(SELF, reserved, SIZE, FALSE, 3) == KERN_PROTECTION_FAILURE &&
	    vm_protect(SELF, reserved + 2 * SIZE, SIZE, FALSE, 3) == KERN_PROTECTION_FAILURE &&
	    vm_protect(SELF, middle, SIZE, FALSE, 1) == KERN_SUCCESS);

	int rounds = 0;
	for (; rounds < 20000; rounds++) {
		vm_address_t source = allocate(SIZE), again = 0;
		if (remap(&again, source, VM_FLAGS_ANYWHERE, VM_INHERIT_DEFAULT) || !alias((char *)source, (char *)again) ||
		    vm_deallocate(SELF, source, SIZE) || vm_deallocate(SELF, again, SIZE)) break;
	}
	check("20,000 remaps leave nothing behind", 0, rounds == 20000);

	vm_address_t purgeable = 0;
	check("allocate purgeable memory", vm_allocate(SELF, &purgeable, SIZE, VM_FLAGS_ANYWHERE | VM_FLAGS_PURGABLE), 1);
	*(int *)purgeable = 5;
	int state = VM_PURGABLE_VOLATILE;
	check("  volatile", vm_purgable_control(SELF, purgeable, VM_PURGABLE_SET_STATE, &state), state == VM_PURGABLE_NONVOLATILE);
	state = VM_PURGABLE_NONVOLATILE;
	check("  nonvolatile", vm_purgable_control(SELF, purgeable, VM_PURGABLE_SET_STATE, &state), state != VM_PURGABLE_EMPTY && *(int *)purgeable == 5);
	state = VM_PURGABLE_VOLATILE;
	check("  an unmapped address is refused", !vm_purgable_control(SELF, 0x1000, VM_PURGABLE_SET_STATE, &state), 1);
}

int main(void)
{
	const char *home = getenv("HOME");
	char path[1024], file[1024];
	snprintf(file, sizeof(file), "%s/Documents/memory-idioms.bin", home ? home : "");
	snprintf(path, sizeof(path), "%s/Documents/memory-idioms.txt", home ? home : "");
	FILE *output = fopen(path, "a");
	if (output) dup2(fileno(output), STDOUT_FILENO);
	else snprintf(file, sizeof(file), "/tmp/memory-idioms.%d", getpid());
	ring_buffers();
	inheritance();
	other_uses(file);
	printf("done, %d failed\n", failed);
	return failed;
}
