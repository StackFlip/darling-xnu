// Mapping a memory entry on new threads while other threads allocate, in the first moments of a program. The kernel
// library kept its lock for memory changes while it set up a thread-local variable, which allocates; the allocator
// changes memory with its own lock held. The two locks in opposite order stopped logd, and with it the start of a
// simulator, about once in 20 times.
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t, mach_vm_size_t);
extern kern_return_t mach_vm_map(vm_map_t, mach_vm_address_t *, mach_vm_size_t, mach_vm_offset_t, int,
	mem_entry_name_port_t, memory_object_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);

enum { SIZE = 65536, PAIRS = 4, PROGRAMS = 150 };
static mach_port_t entry;
static atomic_int ready, failures;

static void together(void)
{
	atomic_fetch_add(&ready, 1);
	while (atomic_load(&ready) < 2 * PAIRS)
		;
}

static void *allocate(void *seed)
{
	unsigned next = (unsigned)(uintptr_t)seed;
	together();
	for (int i = 0; i < 400; i++)
		*(volatile char *)malloc(16u << (next = next * 1103515245 + 12345) / 65536 % 12) = 1;
	return NULL;
}

static void *map_once(void *order)
{
	mach_vm_address_t a = 0;
	together();
	for (volatile int i = (int)(uintptr_t)order * 3000; i; i--)
		;
	int kr = mach_vm_map(mach_task_self(), &a, SIZE, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE, VM_PROT_READ, VM_PROT_READ,
		VM_INHERIT_NONE);
	if (kr || ((char *)(uintptr_t)a)[SIZE - 1] != 7 || mach_vm_deallocate(mach_task_self(), a, SIZE))
		atomic_fetch_add(&failures, 1);
	return NULL;
}

static int program(int number)
{
	vm_address_t a = 0;
	vm_size_t size = SIZE;
	pthread_t threads[2 * PAIRS];
	if (vm_allocate(mach_task_self(), &a, SIZE, VM_FLAGS_ANYWHERE))
		return 2;
	memset((void *)a, 7, SIZE);
	if (mach_make_memory_entry(mach_task_self(), &size, a, VM_PROT_READ, &entry, MACH_PORT_NULL))
		return 2;
	for (uintptr_t i = 0; i < 2 * PAIRS; i++)
		if (pthread_create(&threads[i], NULL, i % 2 ? allocate : map_once, (void *)(i % 2 ? i + number * 16 : i)))
			return 2;
	for (int i = 0; i < 2 * PAIRS; i++)
		pthread_join(threads[i], NULL);
	return atomic_load(&failures) != 0;
}

int main(int argc, char **argv)
{
	if (argc > 1)
		return program(atoi(argv[1]));
	int stopped = 0, failed = 0;
	setvbuf(stdout, NULL, _IOLBF, 0);
	for (int i = 0; i < PROGRAMS && stopped < 3; i++) {
		char number[16];
		snprintf(number, sizeof(number), "%d", i);
		char *arguments[] = {argv[0], number, NULL};
		pid_t child;
		int status = -1;
		if (posix_spawn(&child, argv[0], NULL, NULL, arguments, environ))
			return 2;
		// A thread in the lock has its signals blocked, so an alarm in the program would not end it.
		int waited = 0, ended;
		while (!(ended = waitpid(child, &status, WNOHANG)) && waited++ < 1000)
			usleep(10000);
		if (!ended) {
			printf("program %d stands still\n", i), stopped++;
			kill(child, SIGKILL);
			waitpid(child, &status, 0);
		} else if (ended != child || status)
			printf("program %d ends with status %x\n", i, status), failed++;
	}
	printf("%s: %d programs stood still, %d failed\n", stopped || failed ? "FAILED" : "PASSED", stopped, failed);
	return stopped || failed;
}
