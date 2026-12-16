#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <unistd.h>
#undef __sigset_t_defined
#undef linux
#include <darling/emulation/linux_premigration/signal/atomic_rpc.h>
#include "fault_capture.h"
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/disable_threadsignal.h>

#undef si_addr
#undef si_band
#undef si_pid
#undef si_uid
#undef si_status
#undef si_value
#undef __SI_MAX_SIZE
#undef __SI_PAD_SIZE
#define _fpstate darling_fpstate
#include <darling/emulation/conversion/signal/sigaction.h>
#define LINUX_SIGRTMIN SIGRTMIN
#define SIGNAL_SIGEXC_SUSPEND LINUX_SIGRTMIN
static void sigexc_handler(int, struct linux_siginfo*, struct linux_ucontext*);
static void sig_restorer(void) { _exit(2); }

static int real_write, fake_tid;
static volatile char* fault_page;
static volatile sig_atomic_t crash_mode;
enum { FAULT_IN_WRITE = 6, FAULT_IN_DELIVERY, FAULT_FALLBACK };
static char output[2048], storage[65536];
static size_t written;
static int writes, fail_map, fail_protect, fail_install, released, installed, registered;
static uintptr_t test_slot;
static int tsd_allowed;
static size_t default_sigaltstack_size = 49152;
#define SIGEXC_THREAD_GUARD 4096
#define _pthread_getspecific_direct(key) (assert(registered && tsd_allowed), test_slot)
#define _pthread_setspecific_direct(key, value) (assert(registered && tsd_allowed), test_slot = (uintptr_t)(value))
#define bsdthread_registered() registered
#define __darling_fast_getpid() getpid()
#define __darling_fast_gettid() ((int)syscall(__NR_gettid))
#define sys_mmap(a,b,c,d,e,f) (fail_map ? (void*)(intptr_t)-ENOMEM : storage)
#define sys_mprotect(base,guard,prot) (fail_protect ? -EPERM : 0)
#define sys_munmap(base,length) ((void)(length), ++released, 0)

static unsigned last_lock_pid;
static int max_used_slot;
static struct object { int pid, fixed_anon, size, named; } objects[1];
#define xsim_fast_pid() getpid()
#define xsim_fast_tid() syscall(__NR_gettid)
#define xsim_syscall(n,a,b,c,d,e,f) linux_syscall(a,b,c,d,e,f,n)
#include "arena.inc"
static void sigexc_deliver_signal(int, struct linux_siginfo*, struct linux_ucontext*, bool);
#include "signal.inc"

long linux_syscall(long a, long b, long c, long d, long e, long f, int nr)
{
	if (nr == __NR_gettid && fake_tid)
		return fake_tid;
	if (nr == __NR_sigaltstack) {
		struct linux_stack* stack = (void*)a;
		assert(stack->ss_sp == storage + SIGEXC_THREAD_GUARD + SIGEXC_STATE_SIZE);
		assert(stack->ss_size == default_sigaltstack_size);
		++installed;
		return fail_install ? -ENOMEM : 0;
	}
	if (nr == __NR_write && crash_mode == FAULT_IN_WRITE) {
		crash_mode = 0;
		(void)*fault_page;
	}
	if (nr == __NR_tgkill && crash_mode == FAULT_FALLBACK)
		return -EPERM;
	if (nr == __NR_write && !real_write) {
		assert(a == 2);
		if (!writes++)
			return -EINTR;
		if (c > 11)
			c = 11;
		assert(written + c < sizeof(output));
		memcpy(output + written, (void*)b, c);
		written += c;
		output[written] = 0;
		return c;
	}
	long result = syscall(nr, a, b, c, d, e, f);
	return result == -1 ? -errno : result;
}

static uint64_t current_mask(void)
{
	uint64_t mask;
	assert(!syscall(__NR_rt_sigprocmask, 0, NULL, &mask, 8));
	return mask;
}

static int current_rpc(void)
{
	return in_atomic_rpc_for(getpid(), (int)syscall(__NR_gettid));
}

static int cancel_disabled;
long sys_pthread_canceled(int action)
{
	assert(action == 2);
	++cancel_disabled;
	return 0;
}

int errno_linux_to_bsd(int err)
{
	return err;
}

static void disable_threadsignal(uint64_t faults)
{
	uint64_t original, empty = 0;
	assert(!syscall(__NR_rt_sigprocmask, 2, &empty, &original, 8));
	assert(sys_disable_threadsignal(0) == -ENOTSUP && !cancel_disabled && !current_mask());
	assert(!sys_disable_threadsignal(1) && cancel_disabled == 1);
	uint64_t mask = current_mask();
	uint64_t async = (1ull << (SIGTERM-1)) | (1ull << (SIGUSR1-1)) | (1ull << (SIGHUP-1));
	assert(!(mask & faults) && (mask & async) == async);
	assert(!syscall(__NR_rt_sigprocmask, 2, &original, NULL, 8));
}

static void masks(void)
{
	uint64_t faults = (1ull << (SIGSEGV-1)) | (1ull << (SIGBUS-1)) | (1ull << (SIGILL-1)) |
		(1ull << (SIGFPE-1)) | (1ull << (SIGTRAP-1)) | (1ull << (SIGSYS-1));
	assert(linux_async_mask(~0ull) == ~faults);
	disable_threadsignal(faults);
	uint64_t inherited = (1ull << 59) | (1ull << (SIGBUS-1)), original;
	assert(!syscall(__NR_rt_sigprocmask, 2, &inherited, &original, 8));
	struct sigexc_rpc_save outer, inner;
	for (registered = 0; registered < 2; registered++) {
		sigexc_rpc_begin(&outer);
		assert(current_rpc() && (current_mask() & faults) == (inherited & faults));
		assert((current_mask() >> 31) == (inherited >> 31));
		assert(outer.slot_index >= 0);
		sigexc_rpc_begin(&inner);
		assert(inner.slot_index == -1);
		sigexc_rpc_end(&inner);
		assert(current_rpc());
		sigexc_rpc_end(&outer);
		assert(!current_rpc() && current_mask() == inherited);
	}
	uint64_t owner = (uint64_t)getpid() << 32 | xsim_fast_tid();
	struct lock_token first = lock(), nested = lock();
	assert(xsim_vm_lock_held(owner) && (current_mask() & faults) == (inherited & faults));
	unlock(nested);
	assert(xsim_vm_lock_held(owner));
	unlock(first);
	assert(!xsim_vm_lock_held(owner) && current_mask() == inherited);
	uint64_t saved = xsim_arena_lock(&xsim_prod_spin, getpid());
	assert(xsim_vm_lock_held(owner) && !xsim_vm_lock_held(owner + 1));
	assert((current_mask() & faults) == (inherited & faults));
	xsim_arena_unlock(&xsim_prod_spin, saved);
	assert(!xsim_vm_lock_held(owner) && current_mask() == inherited);
	assert(!syscall(__NR_rt_sigprocmask, 2, &original, NULL, 8));
}

static void tsd_access(void)
{
	registered = 0;
	test_slot = SIGBUS;
	assert(!guard_signal() && !recorded_state() && !sigexc_handlers_run());
	set_guard_signal(SIGSEGV);
	record_state(&sigexc_no_altstack);
	assert(test_slot == SIGBUS);

	registered = 1;
	assert(guard_signal() == SIGSEGV);
	set_guard_signal(35);
	tsd_allowed = 1;
	record_state(&sigexc_no_altstack);
	assert(guard_signal() == 35 && recorded_state() == &sigexc_no_altstack);
	tsd_allowed = 0;
	struct sigexc_rpc_save saved;
	sigexc_rpc_begin(&saved);
	sigexc_rpc_end(&saved);
	tsd_allowed = 1;
	assert(guard_signal() == 35 && recorded_state() == &sigexc_no_altstack);
	tsd_allowed = 0;
	set_guard_signal(0);
	assert(!guard_signal() && test_slot == (uintptr_t)&sigexc_no_altstack);
	test_slot = 0;
}

enum { THREADS = 8 };
static pthread_barrier_t barrier;
static int tids[THREADS];

static void rendezvous(void)
{
	int rc = pthread_barrier_wait(&barrier);
	assert(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void* rpc_worker(void* arg)
{
	int* tid = arg;
	*tid = (int)syscall(__NR_gettid);
	int sig = 32 + (int)(tid - tids);
	assert(!guard_signal());
	set_guard_signal(sig);
	struct sigexc_rpc_save outer, inner;
	sigexc_rpc_begin(&outer);
	rendezvous();
	sigexc_rpc_begin(&inner);
	assert(inner.slot_index == -1);
	sigexc_rpc_end(&inner);
	assert(current_rpc());
	rendezvous();
	sigexc_rpc_end(&outer);
	assert(!current_rpc());
	assert(guard_signal() == sig);
	sigexc_thread_retire();
	assert(!guard_signal());
	return NULL;
}

static void concurrent_rpc(void)
{
	pthread_t threads[THREADS];
	tsd_allowed = 0;
	assert(!pthread_barrier_init(&barrier, NULL, THREADS + 1));
	for (int i = 0; i < THREADS; ++i)
		assert(!pthread_create(&threads[i], NULL, rpc_worker, &tids[i]));
	rendezvous();
	assert(!current_rpc() && !guard_signal());
	for (int i = 0; i < THREADS; ++i)
		assert(in_atomic_rpc_for(getpid(), tids[i]));
	rendezvous();
	for (int i = 0; i < THREADS; ++i) {
		assert(!pthread_join(threads[i], NULL));
		assert(!in_atomic_rpc_for(getpid(), tids[i]));
	}
	assert(!pthread_barrier_destroy(&barrier));
	tsd_allowed = 1;
}

static void rpc_capacity(void)
{
	int pid = getpid(), tid = (int)syscall(__NR_gettid);
	struct sigexc_rpc_save outer, inner;
	// Force a collision, then open a hole before nesting.
	int first = sigexc_atomic_rpc_enter(pid, 0);
	assert(first >= 0 && in_atomic_rpc_for(pid, 0));
	int second = sigexc_atomic_rpc_enter(pid, RPC_SLOT_COUNT);
	assert(second >= 0 && second != first);
	sigexc_atomic_rpc_leave(first);
	assert(sigexc_atomic_rpc_enter(pid, RPC_SLOT_COUNT) == -1);
	sigexc_atomic_rpc_leave(second);
	assert(!in_atomic_rpc_for(pid, RPC_SLOT_COUNT));

	for (int i = 0; i < RPC_SLOT_COUNT; ++i)
		assert(sigexc_atomic_rpc_enter(pid, tid + i + 1) >= 0);
	assert(!current_rpc());
	sigexc_rpc_begin(&outer);
	sigexc_rpc_begin(&inner);
	assert(current_rpc() && rpc_overflow == 2);
	sigexc_rpc_end(&inner);
	assert(current_rpc() && rpc_overflow == 1);

	pid_t child = fork();
	assert(child >= 0);
	if (!child) {
		sigexc_atomic_rpc_postfork_child();
		// Returning through an inherited frame must not undo the reset.
		sigexc_rpc_end(&outer);
		assert(!rpc_overflow && !current_rpc());
		for (int i = 0; i < RPC_SLOT_COUNT; ++i)
			assert(!rpc_slots[i]);
		_exit(0);
	}
	int status;
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	assert(current_rpc() && rpc_overflow == 1);
	sigexc_rpc_end(&outer);
	assert(!current_rpc() && !rpc_overflow);

	// A child can enter even before the fork hook clears the parent's full table.
	child = fork();
	assert(child >= 0);
	if (!child) {
		assert(!in_atomic_rpc_for(getpid(), tid + 1));
		sigexc_rpc_begin(&outer);
		assert(outer.slot_index >= 0 && current_rpc() && !rpc_overflow);
		sigexc_rpc_end(&outer);
		assert(!current_rpc());
		_exit(0);
	}
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	assert(in_atomic_rpc_for(pid, tid + 1));
	sigexc_atomic_rpc_postfork_child();
}

void handler_linux_to_bsd(int sig, struct linux_siginfo* info, void* ctxt)
{
	assert(sig == SIGBUS && !info && !ctxt);
	assert(!guard_signal());
}

static void guard_capacity(void)
{
	tsd_allowed = 0;
	// Direct indexing covers every Linux TID without probing or eviction.
	for (int i = 1; i <= RPC_SLOT_COUNT + 1; ++i) {
		fake_tid = i;
		set_guard_signal(32 + i % 32);
	}
	fake_tid = SIGEXC_TID_LIMIT - 1;
	set_guard_signal(SIGBUS | SIGEXC_FAULT_ACTIVE);
	call_app_handler(SIGBUS, NULL, NULL);
	assert(guard_signal() == (SIGBUS | SIGEXC_FAULT_ACTIVE));
	assert(!guard_for(getpid() == 1 ? 2 : 1, fake_tid));
	fake_tid = SIGEXC_TID_LIMIT;
	set_guard_signal(SIGILL);
	assert(guard_signal() == SIGEXC_FAULT_ACTIVE);
	--fake_tid;
	assert(guard_signal() == (SIGBUS | SIGEXC_FAULT_ACTIVE));
	set_guard_signal(0);
	for (int i = 1; i <= RPC_SLOT_COUNT + 1; ++i) {
		fake_tid = i;
		assert(guard_signal() == 32 + i % 32);
		set_guard_signal(0);
	}
	fake_tid = 0;
}

static void thread_lifetime(void)
{
	int tid = (int)syscall(__NR_gettid);
	sigexc_thread_activate();
	assert(sigexc_thread_ready(tid));
	tsd_allowed = 0;
	set_guard_signal(SIGBUS | SIGEXC_FAULT_ACTIVE);
	int parent = getpid();
	pid_t child = fork();
	assert(child >= 0);
	if (!child) {
		assert(!guard_signal() && !guard_for(getpid(), tid));
		assert(guard_for(parent, tid) == (SIGBUS | SIGEXC_FAULT_ACTIVE));
		set_guard_signal(SIGILL | SIGEXC_FAULT_ACTIVE);
		sigexc_atomic_rpc_postfork_child();
		assert(!guard_signal() && !guard_for(parent, tid));
		assert(!sigexc_thread_ready(tid) && sigexc_thread_ready(getpid()));
		set_guard_signal(SIGTRAP | SIGEXC_FAULT_ACTIVE);
		sigexc_thread_retire();
		assert(!guard_signal() && !sigexc_thread_ready(getpid()));
		uint64_t mask = current_mask();
		assert(linux_async_mask(mask) == mask);
		assert(mask & (1ull << (SIGTERM - 1)));
		assert(mask & (1ull << (LINUX_SIGRTMIN - 1)));
		sigexc_thread_activate();
		assert(sigexc_thread_ready(getpid()));
		_exit(0);
	}
	int status;
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	assert(sigexc_thread_ready(tid));
	assert(guard_signal() == (SIGBUS | SIGEXC_FAULT_ACTIVE));
	set_guard_signal(0);
}

static void frames(void)
{
	uintptr_t pairs[10][2], out[8], start = (uintptr_t)pairs;
	for (int i = 0; i < 10; ++i) {
		pairs[i][0] = (uintptr_t)&pairs[i + 1];
		pairs[i][1] = i + 1;
	}
	assert(fault_frames(getpid(), start, start, out) == 8 && out[7] == 8);
	pairs[0][0] = start;
	assert(fault_frames(getpid(), start, start, out) == 1);
	assert(!fault_frames(getpid(), start + 8, start, out));
	assert(!fault_frames(getpid(), start, start + 1, out));
	assert(!fault_frames(getpid(), UINTPTR_MAX - 7, UINTPTR_MAX - 7, out));
	size_t page = sysconf(_SC_PAGESIZE);
	char* p = mmap(NULL, page * 2, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	assert(p != MAP_FAILED && !mprotect(p + page, page, PROT_NONE));
	assert(!fault_frames(getpid(), (uintptr_t)p, (uintptr_t)(p + page - 8), out));
	assert(!fault_frames(getpid(), (uintptr_t)p, (uintptr_t)(p + page), out));
	assert(!munmap(p, page * 2));
}

// Keep the real signal entry and logging code. Fault at the first point
// where normal delivery could consult an already unmapped pthread_t.
static void sigexc_deliver_signal(int sig, struct linux_siginfo* info, struct linux_ucontext* ctxt, bool ready)
{
	assert(ready && sig == SIGSEGV && info && ctxt);
	assert(guard_signal() == (SIGSEGV | SIGEXC_FAULT_ACTIVE));
	if (crash_mode == FAULT_IN_DELIVERY || crash_mode == FAULT_FALLBACK)
		(void)*fault_page;
}

static void crash_child(int mode, int fd)
{
	assert(!prctl(PR_SET_DUMPABLE, 0));
	assert(dup2(fd, 2) == 2);
	real_write = 1;
	volatile char* p = mmap(NULL, 4096, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0);
	assert(p != MAP_FAILED);
	fault_page = p;
	crash_mode = mode;
	tsd_allowed = 0;
	install_sigexc_handler(SIGSEGV, true, true);
	struct linux_sigaction action;
	assert(!syscall(__NR_rt_sigaction, SIGSEGV, NULL, &action, 8));
	assert((action.sa_flags & LINUX_SA_NODEFER) && linux_async_mask(action.sa_mask) == action.sa_mask);
	struct sigexc_rpc_save saved;
	// A new thread cannot use TSD or RPC until it has checked in.
	int tid = (int)syscall(__NR_gettid);
	assert(!sigexc_thread_ready(tid));
	if (mode != 5) {
		sigexc_thread_activate();
		assert(sigexc_thread_ready(tid));
	}
	if (mode == 0) sigexc_rpc_begin(&saved);
	if (mode == 1) xsim_arena_lock(&xsim_cons_spin, getpid());
	if (mode == 2) set_guard_signal(SIGSEGV);
	if (mode == 3) lock();
	if (mode == 4) {
		sigexc_thread_retire();
		assert(!sigexc_thread_ready(tid));
	}
	(void)*p;
	_exit(3);
}

static void capture(void)
{
	struct linux_siginfo info = { .si_code = 1, .si_addr = (void*)0x1234 };
	struct linux_ucontext ctxt = { .uc_mcontext.gregs = {.rip = 0xab, .rsp = 0x42}, .uc_sigmask = 1ull << 63 };
	assert(!tsd_allowed);
	registered = 0;
	sigexc_handler(SIGSEGV, &info, &ctxt);
	assert(!guard_signal());
	registered = 1;
	sigexc_handler(SIGSEGV, &info, &ctxt);
	assert(!guard_signal());
	assert(writes > 2 && strstr(output, "XSIM_SIGEXC_FAULT pid=") && strstr(output, " tid="));
	assert(strstr(output, " sig=11 si_code=1 si_addr=0x1234 rip=0xab rsp=0x42 rbp=0x0"));
	assert(strstr(output, " ucontext_sigmask=0x8000000000000000 in_atomic_rpc=0 vm_lock=0\n"));
	for (int mode = 0; mode <= FAULT_FALLBACK; mode++) {
		int fds[2];
		assert(!pipe(fds));
		pid_t child = fork();
		assert(child >= 0);
		if (!child)
			crash_child(mode, fds[1]);
		close(fds[1]);
		int status;
		assert(waitpid(child, &status, 0) == child);
		if (mode == FAULT_FALLBACK)
			assert(WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGSEGV);
		else
			assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
		char line[513] = {0}, extra;
		ssize_t n = read(fds[0], line, sizeof(line)-1);
		assert(n >= 0 && read(fds[0], &extra, 1) == 0);
		close(fds[0]);
		if (mode == FAULT_IN_WRITE) {
			assert(!n);
			continue;
		}
		assert(n > 0 && strchr(line, '\n') == line + n - 1);
		assert(strstr(line, "XSIM_SIGEXC_FAULT pid=") && strstr(line, " sig=11 si_code=2 "));
		assert(strstr(line, mode == 0 ? "in_atomic_rpc=1" : "in_atomic_rpc=0"));
		assert(strstr(line, (mode == 1 || mode == 3) ? "vm_lock=1" : "vm_lock=0"));
	}
}

static void altstack(void)
{
	tsd_allowed = 1;
	fail_map = 1;
	sigexc_thread_setup();
	assert(strstr(output, "op=mmap") && !installed && !released);
	fail_map = 0;
	fail_protect = 1;
	sigexc_thread_setup();
	assert(strstr(output, "op=mprotect") && installed == 1 && !released);
	fail_protect = 0;
	fail_install = 1;
	sigexc_thread_setup();
	assert(strstr(output, "op=sigaltstack") && installed == 2 && released == 1);
	fail_install = 0;
	assert(install_altstack(storage, SIGEXC_THREAD_GUARD, default_sigaltstack_size));
	assert(installed == 3 && released == 1);
}

int main(void)
{
	masks();
	tsd_access();
	concurrent_rpc();
	rpc_capacity();
	guard_capacity();
	thread_lifetime();
	frames();
	capture();
	altstack();
	puts("signal: masks, disable_threadsignal, TSD, concurrent RPC, fork, overflow, frames, startup, teardown, guard isolation, fault reentry, capture and altstack passed");
}
