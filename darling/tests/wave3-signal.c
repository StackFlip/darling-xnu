#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#undef __sigset_t_defined
#undef linux
#include <darling/emulation/linux_premigration/signal/atomic_rpc.h>
#include "fault_capture.h"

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
#define SIGNAL_SIGEXC_SUSPEND 35
static void sigexc_handler(int, struct linux_siginfo*, struct linux_ucontext*);
static void sig_restorer(void) { _exit(2); }

static int real_write;
static char output[2048], storage[65536];
static size_t written;
static int writes, fail_map, fail_protect, fail_install, released, installed, registered;
static uintptr_t test_slot;
static size_t default_sigaltstack_size = 49152;
#define SIGEXC_THREAD_GUARD 4096
#define SIGEXC_STATE_SIZE 64
#define _pthread_getspecific_direct(key) test_slot
#define _pthread_setspecific_direct(key, value) (test_slot = (uintptr_t)(value))
#define bsdthread_registered() registered
#define record_state(state) ((void)0)
#define sys_mmap(a,b,c,d,e,f) (fail_map ? (void*)(intptr_t)-ENOMEM : storage)
#define sys_mprotect(base,guard,prot) (fail_protect ? -EPERM : 0)
#define sys_munmap(base,length) ((void)(length), ++released, 0)

long linux_syscall(long a, long b, long c, long d, long e, long f, int nr)
{
	if (nr == __NR_sigaltstack) {
		struct linux_stack* stack = (void*)a;
		assert(stack->ss_sp == storage + SIGEXC_THREAD_GUARD + SIGEXC_STATE_SIZE);
		assert(stack->ss_size == default_sigaltstack_size);
		++installed;
		return fail_install ? -ENOMEM : 0;
	}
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

static unsigned last_lock_pid;
static int max_used_slot;
static struct object { int pid, fixed_anon, size, named; } objects[1];
#define xsim_fast_pid() getpid()
#define xsim_fast_tid() syscall(__NR_gettid)
#define xsim_syscall(n,a,b,c,d,e,f) linux_syscall(a,b,c,d,e,f,n)
#include "arena.inc"
#include "signal.inc"

static uint64_t current_mask(void)
{
	uint64_t mask;
	assert(!syscall(__NR_rt_sigprocmask, 0, NULL, &mask, 8));
	return mask;
}

static void masks(void)
{
	uint64_t faults = (1ull << (SIGSEGV-1)) | (1ull << (SIGBUS-1)) | (1ull << (SIGILL-1)) |
		(1ull << (SIGFPE-1)) | (1ull << (SIGTRAP-1)) | (1ull << (SIGSYS-1));
	assert(linux_async_mask(~0ull) == ~faults);
	uint64_t inherited = (1ull << 59) | (1ull << (SIGBUS-1)), original;
	assert(!syscall(__NR_rt_sigprocmask, 2, &inherited, &original, 8));
	struct sigexc_rpc_save outer, inner;
	for (registered = 0; registered < 2; registered++) {
		sigexc_rpc_begin(&outer);
		assert(in_atomic_rpc() && (current_mask() & faults) == (inherited & faults));
		assert((current_mask() >> 31) == (inherited >> 31));
		sigexc_rpc_begin(&inner);
		sigexc_rpc_end(&inner);
		assert(in_atomic_rpc());
		sigexc_rpc_end(&outer);
		assert(!in_atomic_rpc() && current_mask() == inherited);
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

// Use the production action, machine context, masks, logger and fatal
// path in a child. Returning would reenter the faulting instruction.
static void sigexc_handler(int sig, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	log_sigexc_fault(sig, info, ctxt);
	_exit(1);
}

static void crash_child(int mode, int fd)
{
	assert(dup2(fd, 2) == 2);
	real_write = 1;
	volatile char* p = mmap(NULL, 4096, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0);
	assert(p != MAP_FAILED);
	install_sigexc_handler(SIGSEGV, true, true);
	struct linux_sigaction action;
	assert(!syscall(__NR_rt_sigaction, SIGSEGV, NULL, &action, 8));
	assert((action.sa_flags & LINUX_SA_NODEFER) && linux_async_mask(action.sa_mask) == action.sa_mask);
	struct sigexc_rpc_save saved;
	if (mode == 0) sigexc_rpc_begin(&saved);
	if (mode == 1) xsim_arena_lock(&xsim_cons_spin, getpid());
	if (mode == 2) set_guard_signal(SIGSEGV);
	if (mode == 3) lock();
	(void)*p;
	_exit(3);
}

static void capture(void)
{
	struct linux_siginfo info = { .si_code = 1, .si_addr = (void*)0x1234 };
	struct linux_ucontext ctxt = { .uc_mcontext.gregs = {.rip = 0xab, .rsp = 0x42}, .uc_sigmask = 1ull << 63 };
	log_sigexc_fault(SIGSEGV, &info, &ctxt);
	assert(writes > 2 && strstr(output, "XSIM_SIGEXC_FAULT pid=") && strstr(output, " tid="));
	assert(strstr(output, " sig=11 si_code=1 si_addr=0x1234 rip=0xab rsp=0x42 rbp=0x0"));
	assert(strstr(output, " ucontext_sigmask=0x8000000000000000 in_atomic_rpc=0 vm_lock=0\n"));
	for (int mode = 0; mode < 4; mode++) {
		int fds[2];
		assert(!pipe(fds));
		pid_t child = fork();
		assert(child >= 0);
		if (!child)
			crash_child(mode, fds[1]);
		close(fds[1]);
		int status;
		assert(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
		char line[513] = {0};
		assert(read(fds[0], line, sizeof(line)-1) > 0);
		close(fds[0]);
		assert(strstr(line, "XSIM_SIGEXC_FAULT pid=") && strstr(line, " sig=11 si_code=2 "));
		assert(strstr(line, mode == 0 ? "in_atomic_rpc=1" : "in_atomic_rpc=0"));
		assert(strstr(line, (mode == 1 || mode == 3) ? "vm_lock=1" : "vm_lock=0"));
	}
}

static void altstack(void)
{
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
	frames();
	capture();
	altstack();
	puts("signal: masks, frames, capture and altstack passed");
}
