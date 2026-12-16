// Guest integration test. Requires task_for_pid access to a forked child.
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile unsigned word;
static volatile int done;

static void *sleeper(void *arg)
{
	for (;;) pause();
	return arg;
}

static int scan(int ready)
{
	alarm(30);
	pthread_t other;
	if (pthread_create(&other, NULL, sleeper, NULL)) return 1;
	unsigned rounds = 0;
	do {
		thread_act_array_t threads;
		mach_msg_type_number_t count;
		if (task_threads(mach_task_self(), &threads, &count) || count < 2) return 2;
		for (unsigned i = 0; i < count; ++i)
			if (mach_port_deallocate(mach_task_self(), threads[i])) return 3;
		if (vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof(*threads))) return 4;
		if (!rounds++ && write(ready, "x", 1) != 1) return 5;
	} while (!done);
	return rounds < 2;
}

int main(void)
{
	int ready[2];
	if (pipe(ready)) return 1;
	pid_t child = fork();
	if (child < 0) return 1;
	if (!child) {
		close(ready[0]);
		_exit(scan(ready[1]));
	}
	close(ready[1]);
	char byte;
	int error = 1, status;
	task_t task;
	if (read(ready[0], &byte, 1) != 1) goto cleanup;
	if (task_for_pid(mach_task_self(), child, &task)) {
		fprintf(stderr, "SKIP task_for_pid denied\n");
		error = 77;
		goto cleanup;
	}
	for (unsigned i = 1; i <= 1024; ++i) {
		vm_offset_t data;
		mach_msg_type_number_t size;
		if (mach_vm_write(task, (uintptr_t)&word, (vm_offset_t)&i, sizeof(i))) goto cleanup;
		if (mach_vm_read(task, (uintptr_t)&word, sizeof(i), &data, &size)) goto cleanup;
		if (size != sizeof(i) || *(unsigned *)data != i) goto cleanup;
		if (vm_deallocate(mach_task_self(), data, size)) goto cleanup;
	}
	int stop = 1;
	if (mach_vm_write(task, (uintptr_t)&done, (vm_offset_t)&stop, sizeof(stop))) goto cleanup;
	error = 0;
cleanup:
	if (error) kill(child, SIGKILL);
	if (waitpid(child, &status, 0) != child) return 1;
	if (!error && !status) puts("PASS remote VM during thread scans");
	return error ? error : status != 0;
}
