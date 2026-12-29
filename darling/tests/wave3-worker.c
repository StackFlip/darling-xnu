#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "workqueue.h"

static unsigned active_workers, constrained_busy, constrained_waking, completions, stalled;
static int callbacks;
static uint64_t baseline;
static long host_call(int n, long a, long b, long c, long d, long e, long f)
{
	if (n == __NR_setpriority)
		return 0;
	long result = syscall(n, a, b, c, d, e, f);
	return result == -1 ? -errno : result;
}
#define xsim_syscall(n,a,b,c,d,e,f) host_call(n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define lock() ((void)0)
#define unlock() ((void)0)
#define _pthread_setspecific_static(key, value) ((void)0)
#define trace_enabled() 0
#define _simple_dprintf(...) ((void)0)
static int schedule_pending(void);
#define sec tv_sec
#define nsec tv_nsec
#include "worker.inc"

static uint64_t mask(void)
{
	uint64_t current;
	assert(!syscall(__NR_rt_sigprocmask, 0, NULL, &current, 8));
	return current;
}

static void callback(unsigned long priority)
{
	assert(priority == 1 && mask() == baseline);
	uint64_t changed = baseline ^ (1ull << (SIGUSR2 - 1)) ^ (1ull << 58);
	assert(!syscall(__NR_rt_sigprocmask, 2, &changed, NULL, 8));
	++callbacks;
}

static int schedule_pending(void)
{
	assert(mask() == baseline);
	if (callbacks == 2) {
		puts("worker: two callbacks started with the mask of a worker");
		exit(0);
	}
	return 0;
}

int main(void)
{
	/* A worker takes over only the realtime signals of the thread that asked for it. */
	uint64_t inherited = (1ull << (SIGSEGV - 1)) | (1ull << 60);
	assert(!syscall(__NR_rt_sigprocmask, 2, &inherited, NULL, 8));
	baseline = (0x7fffffff & ~(1ull << (SIGKILL - 1)) & ~(1ull << (SIGSTOP - 1))) | (1ull << 60);
	const int arrive[] = { SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGPIPE, SIGPROF, SIGSYS };
	for (unsigned i = 0; i < sizeof(arrive) / sizeof(*arrive); i++)
		baseline &= ~(1ull << (arrive[i] - 1));
	configuration.worker_callback = callback;
	struct worker_start start = { .bucket = buckets };
	buckets[0] = (struct bucket){ .priority = 1, .pool = buckets, .workers = 1,
		.reserved = 2, .waking = 2, .pending = 2, .wake.count = 2 };
	constrained_waking = 2;
	worker(&start);
	return 1;
}
