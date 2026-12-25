#include <darling/emulation/linux_premigration/signal/sigexc.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/errno.h>
#include <sys/signal.h>
#include <sys/mman.h>
#include <mach/vm_page_size.h>
#include <_libkernel_init.h>

#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigaction.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/exit.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigaltstack.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/kill.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_canceled.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_inproc.h>
#include <darling/emulation/xnu_syscall/mach/impl/mach_sq.h>
#include <darling/emulation/common/tsd.h>
#include <darling/emulation/other/restartable.h>
#include <darling/emulation/xnu_syscall/machdep/impl/tls.h>
#include <darling/emulation/linux_premigration/signal/tsd_trap.h>
#include <darling/emulation/linux_premigration/signal/arm64_insn_emu.h>

#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/linux_premigration/signal/atomic_rpc.h>
#include <darlingserver/rpc-supplement.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_register.h>
#include "fault_capture.h"
#include <xsim_rpc_features.h>

// Support for Darwin debugging.
// Unlike other Unix-like systems, macOS doesn't use wait() to handle events in the debugged process.
// wait() only receives termination events.

static volatile bool am_i_ptraced = false;
static void handle_rt_signal(int signum);
static void sigexc_fake_suspend(struct linux_ucontext* ctxt);
extern void sig_restorer(void);
extern int getpid(void);

extern _libkernel_functions_t _libkernel_functions;

void darling_sigexc_uninstall(void);
// The interrupted PC of a thread inside a restartable range is replaced by the range's recovery
// address (see restartable.c); no server call, so it is safe in the middle of any RPC.
static void restartable_sync_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
#if defined(__x86_64__)
	ctxt->uc_mcontext.gregs.rip = darling_restartable_sync_interrupted(ctxt->uc_mcontext.gregs.rip);
#elif defined(__i386__)
	ctxt->uc_mcontext.gregs.eip = (int) darling_restartable_sync_interrupted((unsigned int) ctxt->uc_mcontext.gregs.eip);
#elif defined(__aarch64__) || defined(__arm64__)
	ctxt->uc_mcontext.gregs.pc = darling_restartable_sync_interrupted(ctxt->uc_mcontext.gregs.pc);
#elif defined(__ppc__)
	ctxt->uc_mcontext.gregs.srr0 = darling_restartable_sync_interrupted(ctxt->uc_mcontext.gregs.srr0);
#endif
}

void sigrt_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt);

#define SIGEXC_STACK_SIZE (48ULL * 1024ULL)

#ifndef SIGALTSTACK_GUARD
	#define SIGALTSTACK_GUARD 1
#endif

// Each thread's state for running handlers off Darling's alternate stack. It sits right below that
// stack (in memory the stack's allocation reserves for it) and is found through the thread's
// __PTK_DARLING_SIGEXC_SIGNAL slot. Only alternate-stack state uses this slot.
struct sigexc_thread_state
{
	// Darling's alternate stack of this thread
	struct linux_stack darling;
	// the alternate stack taken away while an application handler runs on the interrupted stack
	// (LINUX_SS_DISABLE in ss_flags when none is), and where that handler's stack started
	struct linux_stack parked;
	uintptr_t handler_sp;
};
#define SIGEXC_STATE_SIZE 64
_Static_assert(sizeof(struct sigexc_thread_state) <= SIGEXC_STATE_SIZE, "state must fit its reserve");

#if SIGALTSTACK_GUARD
// The guard is one page, and mprotect needs its address page-aligned. A static array's
// alignment is fixed at compile time, so reserve the largest page we cater for and take
// vm_page_size within it.
#define SIGEXC_GUARD_RESERVE (16ULL * 1024ULL)
static char sigexc_altstack[SIGEXC_GUARD_RESERVE + SIGEXC_STATE_SIZE + SIGEXC_STACK_SIZE]
		__attribute__((aligned(SIGEXC_GUARD_RESERVE)));
#else
static char sigexc_altstack[SIGEXC_STATE_SIZE + SIGEXC_STACK_SIZE] __attribute__((aligned(SIGEXC_STATE_SIZE)));
#endif
size_t default_sigaltstack_size = SIGEXC_STACK_SIZE;

// A joiner can unmap the caller's TSD before the wake RPC returns.
// Keep ownership entirely in process storage, including during startup.
enum { RPC_SLOT_COUNT = 1024, RPC_NESTED = -1, RPC_OVERFLOW = -2 };
static _Atomic uint64_t rpc_slots[RPC_SLOT_COUNT];
static _Atomic int rpc_overflow;
static _Atomic unsigned rpc_generation;
static _Atomic unsigned rpc_probe_limit[RPC_SLOT_COUNT];

static uint64_t rpc_owner(int pid, int tid)
{
	// Linux PIDs are positive, so even TID zero cannot encode an empty slot.
	return ((uint64_t)(uint32_t)pid << 32) | (uint32_t)tid;
}

static int in_atomic_rpc_for(int pid, int tid)
{
	uint64_t owner = rpc_owner(pid, tid);
	// If the table filled up, conservatively avoid reentry on any thread.
	if (atomic_load_explicit(&rpc_overflow, memory_order_relaxed))
		return 1;
	for (unsigned i = 0; i < RPC_SLOT_COUNT; ++i)
		if (atomic_load_explicit(&rpc_slots[i], memory_order_relaxed) == owner)
			return 1;
	return 0;
}

static int sigexc_atomic_rpc_enter(int pid, int tid)
{
	uint64_t owner = rpc_owner(pid, tid);
	unsigned home = (uint32_t)tid % RPC_SLOT_COUNT;
	// A collision can leave an outer frame behind a newly opened hole.
	// Remember the furthest displacement per home so ordinary calls only
	// check their own slot and nested calls never claim a second one.
	unsigned limit = atomic_load_explicit(&rpc_probe_limit[home], memory_order_relaxed);
	for (unsigned i = 0; i <= limit; ++i) {
		unsigned index = (home + i) % RPC_SLOT_COUNT;
		if (atomic_load_explicit(&rpc_slots[index], memory_order_relaxed) == owner)
			return RPC_NESTED;
	}
	for (unsigned i = 0; i < RPC_SLOT_COUNT; ++i) {
		unsigned index = (home + i) % RPC_SLOT_COUNT;
		uint64_t val = atomic_load_explicit(&rpc_slots[index], memory_order_relaxed);
		if ((uint32_t)(val >> 32) == (uint32_t)pid)
			continue;
		// Publish the bound first in case a signal nests immediately after the claim.
		while (i > limit && !atomic_compare_exchange_strong_explicit(&rpc_probe_limit[home],
				&limit, i, memory_order_relaxed, memory_order_relaxed))
			;
		if (atomic_compare_exchange_strong_explicit(&rpc_slots[index], &val, owner,
				memory_order_relaxed, memory_order_relaxed))
			return (int)index;
	}
	atomic_fetch_add_explicit(&rpc_overflow, 1, memory_order_relaxed);
	return RPC_OVERFLOW;
}

static void sigexc_atomic_rpc_leave(int slot_index)
{
	if (slot_index >= 0)
		atomic_store_explicit(&rpc_slots[slot_index], 0, memory_order_relaxed);
	else if (slot_index == RPC_OVERFLOW)
		atomic_fetch_sub_explicit(&rpc_overflow, 1, memory_order_relaxed);
}

void sigexc_rpc_begin(struct sigexc_rpc_save* save)
{
	linux_sigset_t block = linux_async_mask(0x7fffffff);
	if (LINUX_SYSCALL(__NR_rt_sigprocmask, 0, &block, &save->mask, sizeof(block)))
		__builtin_trap();
	save->generation = atomic_load_explicit(&rpc_generation, memory_order_relaxed);
	save->slot_index = sigexc_atomic_rpc_enter(__darling_fast_getpid(), __darling_fast_gettid());
}

void sigexc_rpc_end(struct sigexc_rpc_save* save)
{
	// An inherited frame must not release a child's slot or decrement its reset counter.
	if (save->generation == atomic_load_explicit(&rpc_generation, memory_order_relaxed))
		sigexc_atomic_rpc_leave(save->slot_index);
	if (LINUX_SYSCALL(__NR_rt_sigprocmask, 2, &save->mask, 0, sizeof(save->mask)))
		__builtin_trap();
}

// The socket accessor uses loader TLS and can restore the main thread's
// cached descriptor. Track readiness without either TLS or guest TSD.
// One bit per Linux TID (PID_MAX_LIMIT), initially clear even on reuse
// because retirement precedes the join wake. Only touched pages cost RAM.
enum { SIGEXC_TID_LIMIT = 1u << 22 };
static _Atomic unsigned ready_threads[SIGEXC_TID_LIMIT / 32];
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal readiness must be lock-free");

static bool sigexc_thread_ready(unsigned tid)
{
	return tid < SIGEXC_TID_LIMIT &&
		(atomic_load_explicit(&ready_threads[tid / 32], memory_order_relaxed) & (1u << (tid % 32)));
}

static void sigexc_thread_activate(void)
{
	unsigned tid = LINUX_SYSCALL0(__NR_gettid);
	if (tid < SIGEXC_TID_LIMIT)
		atomic_fetch_or_explicit(&ready_threads[tid / 32], 1u << (tid % 32), memory_order_relaxed);
}

// A joiner can unmap the pthread_t addressed by %gs before retirement.
// Index by Linux TID and tag each word with the PID so even a pre-hook
// child ignores inherited guards. The low byte holds the outer signal and
// the fault reentry bit. Only the owning thread writes its entry.
// Reserve the full TID range without committing pages for idle threads.
// Track touched blocks so fork need not scan the entire 16 MiB array.
enum { SIGEXC_FAULT_ACTIVE = 0x80, SIGEXC_GUARD_BLOCK = 1024 };
static _Atomic unsigned signal_guards[SIGEXC_TID_LIMIT];
static _Atomic unsigned guard_blocks[SIGEXC_TID_LIMIT / SIGEXC_GUARD_BLOCK];

static int guard_for(unsigned pid, unsigned tid)
{
	// Fail closed if the host ever extends the Linux PID range.
	if (tid >= SIGEXC_TID_LIMIT || pid >= SIGEXC_TID_LIMIT)
		return SIGEXC_FAULT_ACTIVE;
	unsigned state = atomic_load_explicit(&signal_guards[tid], memory_order_relaxed);
	return (state >> 8) == pid ? (int)(state & 0xff) : 0;
}

static int guard_signal(void)
{
	return guard_for(LINUX_SYSCALL0(__NR_getpid), LINUX_SYSCALL0(__NR_gettid));
}

static void set_guard_for(unsigned pid, unsigned tid, int state)
{
	if (tid >= SIGEXC_TID_LIMIT || pid >= SIGEXC_TID_LIMIT)
		return;
	if (state)
		atomic_store_explicit(&guard_blocks[tid / SIGEXC_GUARD_BLOCK], 1, memory_order_relaxed);
	unsigned value = state ? (pid << 8) | (unsigned)state : 0;
	atomic_store_explicit(&signal_guards[tid], value, memory_order_relaxed);
}

static void set_guard_signal(int state)
{
	set_guard_for(state ? LINUX_SYSCALL0(__NR_getpid) : 0, LINUX_SYSCALL0(__NR_gettid), state);
}

void sigexc_thread_retire(void)
{
	// Close the window before the loader takes over, including signals
	// used by the server. Leave the host pthread library's signals alone.
	linux_sigset_t mask = linux_async_mask(0x7fffffffULL | (~0ULL << (LINUX_SIGRTMIN - 1)));
	if (LINUX_SYSCALL(__NR_rt_sigprocmask, 2, &mask, NULL, sizeof(mask)))
		__builtin_trap();
	unsigned tid = LINUX_SYSCALL0(__NR_gettid);
	if (tid < SIGEXC_TID_LIMIT) {
		atomic_fetch_and_explicit(&ready_threads[tid / 32], ~(1u << (tid % 32)), memory_order_relaxed);
		if (atomic_load_explicit(&signal_guards[tid], memory_order_relaxed))
			atomic_store_explicit(&signal_guards[tid], 0, memory_order_relaxed);
	}
}

void sigexc_atomic_rpc_postfork_child(void)
{
	// Only the caller survived. Skip untouched guard blocks and bitmap pages.
	for (unsigned i = 0; i < SIGEXC_TID_LIMIT / SIGEXC_GUARD_BLOCK; ++i) {
		if (!atomic_load_explicit(&guard_blocks[i], memory_order_relaxed))
			continue;
		for (unsigned j = 0; j < SIGEXC_GUARD_BLOCK; ++j) {
			unsigned tid = i * SIGEXC_GUARD_BLOCK + j;
			if (atomic_load_explicit(&signal_guards[tid], memory_order_relaxed))
				atomic_store_explicit(&signal_guards[tid], 0, memory_order_relaxed);
		}
		atomic_store_explicit(&guard_blocks[i], 0, memory_order_relaxed);
	}
	for (unsigned i = 0; i < SIGEXC_TID_LIMIT / 32; ++i)
		if (atomic_load_explicit(&ready_threads[i], memory_order_relaxed))
			atomic_store_explicit(&ready_threads[i], 0, memory_order_relaxed);
	sigexc_thread_activate();
	atomic_fetch_add_explicit(&rpc_generation, 1, memory_order_relaxed);
	for (unsigned i = 0; i < RPC_SLOT_COUNT; ++i) {
		atomic_store_explicit(&rpc_slots[i], 0, memory_order_relaxed);
		atomic_store_explicit(&rpc_probe_limit[i], 0, memory_order_relaxed);
	}
	atomic_store_explicit(&rpc_overflow, 0, memory_order_relaxed);
}

// Recorded for a thread that has no alternate stack of Darling's (its allocation failed), so that a
// stack the application installs later is never taken for Darling's.
static struct sigexc_thread_state sigexc_no_altstack;

// The state as recorded so far: NULL before the first change, or &sigexc_no_altstack.
static struct sigexc_thread_state* recorded_state(void)
{
	if (!bsdthread_registered())
		return NULL;
	return (struct sigexc_thread_state*) _pthread_getspecific_direct(__PTK_DARLING_SIGEXC_SIGNAL);
}

static void record_state(struct sigexc_thread_state* state)
{
	if (!bsdthread_registered())
		return;
	_pthread_setspecific_direct(__PTK_DARLING_SIGEXC_SIGNAL, state);
}

// The thread's state, recorded the first time Darling's alternate stack is about to change (the
// application installs its own, or Darling takes it away). Until then the alternate stack the kernel
// has is Darling's, so the state is found below it. NULL when the thread has no alternate stack.
static struct sigexc_thread_state* thread_state(void)
{
	struct sigexc_thread_state* state = recorded_state();
	if (state == &sigexc_no_altstack)
		return NULL;
	if (state != NULL)
		return state;

	struct linux_stack current;
	if (LINUX_SYSCALL(__NR_sigaltstack, NULL, &current) != 0 || (current.ss_flags & LINUX_SS_DISABLE))
	{
		record_state(&sigexc_no_altstack);
		return NULL;
	}

	state = (struct sigexc_thread_state*) ((char*) current.ss_sp - SIGEXC_STATE_SIZE);
	state->darling = current;
	state->darling.ss_flags = 0;
	state->parked.ss_flags = LINUX_SS_DISABLE;
	state->handler_sp = 0;
	record_state(state);
	return state;
}

void sigexc_altstack_will_change(void)
{
	// The application's stack replaces whatever Darling parked, live handler or not.
	struct sigexc_thread_state* state = thread_state();
	if (state != NULL)
		state->parked.ss_flags = LINUX_SS_DISABLE;
}

void sigexc_altstack_app_view(struct linux_stack* stack)
{
	struct sigexc_thread_state* state = thread_state();
	if (state == NULL)
		return;
	if ((stack->ss_flags & LINUX_SS_DISABLE) && !(state->parked.ss_flags & LINUX_SS_DISABLE))
		*stack = state->parked;
	if (!(stack->ss_flags & LINUX_SS_DISABLE) && stack->ss_sp == state->darling.ss_sp)
	{
		stack->ss_sp = NULL;
		stack->ss_flags = LINUX_SS_DISABLE;
		stack->ss_size = 0;
	}
}

// void sigexc_call_on_stack(uintptr_t sp, void (*fn)(void*), void* arg): calls fn(arg) with the stack
// pointer set to sp (16-byte aligned) and returns on the caller's stack. The frame pointer links fn's
// frames to the caller's, so backtraces go through.
void sigexc_call_on_stack(uintptr_t sp, void (*fn)(void*), void* arg);
__asm__(
	".text\n"
	".private_extern _sigexc_call_on_stack\n"
#if defined(__x86_64__)
	"_sigexc_call_on_stack:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	movq %rdi, %rsp\n"
	"	movq %rdx, %rdi\n"
	"	callq *%rsi\n"
	"	movq %rbp, %rsp\n"
	"	popq %rbp\n"
	"	retq\n"
#elif defined(__i386__)
	"_sigexc_call_on_stack:\n"
	"	pushl %ebp\n"
	"	movl %esp, %ebp\n"
	"	movl 8(%ebp), %esp\n"
	"	subl $12, %esp\n" // keeps the stack 16-byte aligned at the call
	"	pushl 16(%ebp)\n"
	"	calll *12(%ebp)\n"
	"	movl %ebp, %esp\n"
	"	popl %ebp\n"
	"	retl\n"
#elif defined(__aarch64__) || defined(__arm64__)
	".p2align 2\n"
	"_sigexc_call_on_stack:\n"
	"	stp x29, x30, [sp, #-16]!\n"
	"	mov x29, sp\n"
	"	mov sp, x0\n"
	"	mov x0, x2\n"
	"	blr x1\n"
	"	mov sp, x29\n"
	"	ldp x29, x30, [sp], #16\n"
	"	ret\n"
#elif defined(__ppc__)
	// a frame on the new stack whose back chain is the old stack pointer
	".align 2\n"
	"_sigexc_call_on_stack:\n"
	"	mflr r0\n"
	"	stw r0, 8(r1)\n"
	"	addi r3, r3, -64\n"
	"	rlwinm r3, r3, 0, 0, 27\n"
	"	stw r1, 0(r3)\n"
	"	mr r1, r3\n"
	"	mtctr r4\n"
	"	mr r3, r5\n"
	"	bctrl\n"
	"	lwz r1, 0(r1)\n"
	"	lwz r0, 8(r1)\n"
	"	mtlr r0\n"
	"	blr\n"
#endif
);

// Darwin's x86_64 and arm64 ABIs let a function use the 128 bytes below its stack pointer, and XNU
// leaves them alone when it puts a signal frame on that stack.
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm64__)
#define SIGEXC_RED_ZONE 128
#else
#define SIGEXC_RED_ZONE 0
#endif

static uintptr_t interrupted_sp(const struct linux_ucontext* ctxt)
{
#if defined(__x86_64__)
	return ctxt->uc_mcontext.gregs.rsp;
#elif defined(__i386__)
	return ctxt->uc_mcontext.gregs.esp;
#elif defined(__aarch64__) || defined(__arm64__)
	return ctxt->uc_mcontext.gregs.sp;
#elif defined(__ppc__)
	return ctxt->uc_mcontext.gregs.r[1];
#endif
}

// Where the application's handler for the signal of ctxt runs: 0 for right here, on the stack the
// kernel gave sigexc_handler, or the stack pointer to run it at on the interrupted stack. The kernel
// switched to the alternate stack because the handler asked for it (SA_ONSTACK), or because the
// signal is a fault that may come from an overflowed stack. The handler stays there only if it asked
// for it and the stack is the application's: Darling's means the application installed none.
static uintptr_t app_handler_stack(int linux_signum, const struct linux_ucontext* ctxt)
{
	const struct linux_stack* altstack = &ctxt->uc_stack;
	uintptr_t base = (uintptr_t) altstack->ss_sp;
	uintptr_t here = (uintptr_t) __builtin_frame_address(0);
	uintptr_t sp = interrupted_sp(ctxt);

	bool here_on_altstack = here > base && here - base <= altstack->ss_size;
	bool interrupted_on_altstack = sp > base && sp - base <= altstack->ss_size;
	if ((altstack->ss_flags & LINUX_SS_DISABLE) || !here_on_altstack || interrupted_on_altstack)
		return 0;

	struct sigexc_thread_state* state = recorded_state();
	bool darling_altstack = state == NULL
		|| (state != &sigexc_no_altstack && state->darling.ss_sp == altstack->ss_sp);
	if (!darling_altstack && (sig_flags[linux_signum] & BSD_SA_ONSTACK))
		return 0;

	return (sp - SIGEXC_RED_ZONE) & ~(uintptr_t) 15;
}

// A handler that left by longjmp() never gave back the alternate stack it parked. A signal that
// interrupts the thread above where that handler started (a nested one is always below) gives it
// back, if nothing installed another since, and makes sure this signal's return keeps it.
// Known limit: the test compares addresses, so a handler that switches to a stack at higher addresses
// (swapcontext() to a fiber) and is interrupted there gets the stack back while its frames are live.
void sigexc_unpark_abandoned_altstack(struct linux_ucontext* ctxt)
{
	struct sigexc_thread_state* state = recorded_state();
	if (state == NULL || state == &sigexc_no_altstack || (state->parked.ss_flags & LINUX_SS_DISABLE)
			|| interrupted_sp(ctxt) <= state->handler_sp)
		return;

	struct linux_stack current;
	if (LINUX_SYSCALL(__NR_sigaltstack, NULL, &current) == 0 && (current.ss_flags & LINUX_SS_DISABLE)
			&& LINUX_SYSCALL(__NR_sigaltstack, &state->parked, NULL) == 0)
		ctxt->uc_stack = state->parked;
	state->parked.ss_flags = LINUX_SS_DISABLE;
}

// Linux's sigreturn reinstalls the alternate stack the signal found (uc_stack); XNU's leaves the
// one the handler ended with, which may be one the handler installed or disabled itself.
static void keep_current_altstack(struct linux_ucontext* ctxt)
{
	struct linux_stack current;
	if (LINUX_SYSCALL(__NR_sigaltstack, NULL, &current) != 0)
		return;
	current.ss_flags &= ~LINUX_SS_ONSTACK;
	ctxt->uc_stack = current;
}

struct app_handler_call
{
	int linux_signum;
	struct linux_siginfo* info;
	struct linux_ucontext* ctxt;
	linux_sigset_t mask;
	uintptr_t sp;
};

// The application may intentionally handle nested faults. Lift both guards
// only for the callback, keeping TSD and alternate-stack setup protected.
static void call_app_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	int saved = guard_signal();
	set_guard_signal(0);
	handler_linux_to_bsd(signum, info, ctxt);
	set_guard_signal(saved);
}

// Runs the application's handler on the interrupted stack while sigexc_handler's frames stay on the
// alternate stack. Asynchronous signals are blocked on the way in and out. A signal arriving while the handler
// runs must not be delivered on top of those frames, so the alternate stack is taken away for the time
// and given back afterwards, unless the handler installed a stack of its own.
static void run_app_handler_off_altstack(void* arg)
{
	const struct app_handler_call* call = (const struct app_handler_call*) arg;
	struct sigexc_thread_state* state = thread_state();
	const struct linux_stack off = { .ss_sp = NULL, .ss_flags = LINUX_SS_DISABLE, .ss_size = 0 };
	const linux_sigset_t all = linux_async_mask(~0ull) | call->ctxt->uc_sigmask;

	if (state != NULL && LINUX_SYSCALL(__NR_sigaltstack, &off, &state->parked) == 0)
	{
		state->parked.ss_flags = 0;
		state->handler_sp = call->sp;
	}

	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */, &call->mask, NULL, sizeof(linux_sigset_t));
	call_app_handler(call->linux_signum, call->info, call->ctxt);
	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */, &all, NULL, sizeof(linux_sigset_t));

	if (state != NULL && !(state->parked.ss_flags & LINUX_SS_DISABLE))
	{
		struct linux_stack now;
		if (LINUX_SYSCALL(__NR_sigaltstack, NULL, &now) == 0 && (now.ss_flags & LINUX_SS_DISABLE))
			LINUX_SYSCALL(__NR_sigaltstack, &state->parked, NULL);
		state->parked.ss_flags = LINUX_SS_DISABLE;
	}
}

void sigexc_run_app_handler(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt,
		const linux_sigset_t* mask)
{
	// On another stack, the mask is applied there (run_app_handler_off_altstack()); until then every
	// asynchronous signal stays blocked, and so it stays after that handler (the rest of the caller,
	// dserver_rpc_interrupt_exit() included, runs with it until sigreturn restores the interrupted
	// mask).
	if (bsdthread_registered())
		_pthread_setspecific_direct(__PTK_DARLING_SIGNAL_HANDLERS_RUN,
				(void*)((uintptr_t)_pthread_getspecific_direct(__PTK_DARLING_SIGNAL_HANDLERS_RUN) + 1));

	uintptr_t stack = ctxt ? app_handler_stack(linux_signum, ctxt) : 0;
	const linux_sigset_t all = linux_async_mask(~0ull) | (ctxt ? ctxt->uc_sigmask : 0);
	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */,
		(stack != 0 ? &all : mask), NULL, sizeof(linux_sigset_t));

	if (stack != 0)
	{
		struct app_handler_call call = { linux_signum, info, ctxt, *mask, stack };
		sigexc_call_on_stack(stack, run_app_handler_off_altstack, &call);
	}
	else
		call_app_handler(linux_signum, info, ctxt);

	if (ctxt != NULL)
		keep_current_altstack(ctxt);
}

#if defined(__x86_64__)
static void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state64_t* s);
static void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state64_t* s);
static void thread_state_to_mcontext(const x86_thread_state64_t* s, struct linux_gregset* regs);
static void float_state_to_mcontext(const x86_float_state64_t* s, linux_fpregset_t fx);
#elif defined(__i386__)
static void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state32_t* s);
static void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state32_t* s);
static void thread_state_to_mcontext(const x86_thread_state32_t* s, struct linux_gregset* regs);
static void float_state_to_mcontext(const x86_float_state32_t* s, linux_fpregset_t fx);
#elif defined(__aarch64__) || defined(__arm64__)
#include <mach/arm/thread_status.h>
/* RPC exchanges Darwin arm_neon_state64_t, not Linux's FPSIMD record layout. */
typedef struct { __uint128_t vregs[32]; unsigned int fpsr; unsigned int fpcr; } arm_neon_state64_t_linux;
static void mcontext_to_thread_state(const struct linux_gregset* regs, arm_thread_state64_t* s);
static void mcontext_to_float_state(const unsigned char* reserved, arm_neon_state64_t_linux* s);
static void thread_state_to_mcontext(const arm_thread_state64_t* s, struct linux_gregset* regs);
static void float_state_to_mcontext(const arm_neon_state64_t_linux* s, unsigned char* reserved);
#endif

static void state_from_kernel(struct linux_ucontext* ctxt, const void* tstate, const void* fstate);
static void state_to_kernel(struct linux_ucontext* ctxt, void* tstate, void* fstate);

// Each kern_printf is a darlingserver request, and a handled signal makes
// dozens of them (register dumps included). Build with -DDEBUG_SIGEXC to trace.
#ifdef DEBUG_SIGEXC
#define kern_printf(...) __simple_kprintf(__VA_ARGS__)
#else
#define kern_printf(...)
#endif

static void restartable_sync_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt);

void sigexc_setup1(void)
{
	struct linux_sigaction sa;

	handle_rt_signal(SIGNAL_SIGEXC_SUSPEND);
	handle_rt_signal(SIGNAL_S2C);

	sa.sa_sigaction = (linux_sig_handler*)restartable_sync_handler;
	sa.sa_mask = 0;
	sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO | LINUX_SA_RESTART | LINUX_SA_ONSTACK;
	sa.sa_restorer = sig_restorer;
	LINUX_SYSCALL(__NR_rt_sigaction, SIGNAL_RESTARTABLE_SYNC, &sa, NULL, sizeof(sa.sa_mask));
}

void sigexc_setup2(void)
{
	linux_sigset_t set;
	set = (1ull << (SIGNAL_SIGEXC_SUSPEND-1));
	set |= (1ull << (SIGNAL_S2C-1));
	set |= (1ull << (SIGNAL_RESTARTABLE_SYNC-1));

	LINUX_SYSCALL(__NR_rt_sigprocmask, 1 /* LINUX_SIG_UNBLOCK */,
		&set, NULL, sizeof(linux_sigset_t));
}

int sigexc_interrupt_enter(bool transparent)
{
	// a handler that ran while we wait for this reply would call interrupt_enter as well and take our reply for
	// its own (they're indistinguishable); from then on, every call of both handlers would receive the reply meant
	// for the call before it. so block the signals that run such handlers (all but the ones the kernel raises for
	// a fault, which are synchronous and can't be held back) until the server has answered.
	linux_sigset_t block = linux_async_mask(~0ull);
	linux_sigset_t previous;

	LINUX_SYSCALL(__NR_rt_sigprocmask, 0 /* LINUX_SIG_BLOCK */,
		&block, &previous, sizeof(linux_sigset_t));

#ifdef XSIM_RPC_EXTENDED_INTERRUPT_ENTER
	int status = dserver_rpc_interrupt_enter(transparent);
#else
	int status = dserver_rpc_interrupt_enter();
#endif

	LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */,
		&previous, NULL, sizeof(linux_sigset_t));

	return status;
}

static void dump_gregs(const struct linux_gregset* regs)
{
	unsigned long long* p = (unsigned long long*) regs;
	for (int i = 0; i < 23; i++)
	{
		kern_printf("sigexc:   gregs 0x%llx\n", p[i]);
	}
}

static void handle_rt_signal(int signum)
{
	int rv;
	struct linux_sigaction sa;

	sa.sa_sigaction = (linux_sig_handler*)sigrt_handler;
	sa.sa_mask = (1ull << (SIGNAL_SIGEXC_SUSPEND-1)) | (1ull << (signum-1));
	if (signum == SIGNAL_SIGEXC_SUSPEND) {
		// a suspended thread runs no handlers: ordinary signals stay pending until it is resumed
		sa.sa_mask |= linux_async_mask(0x7fffffff);
	}
	sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO | LINUX_SA_RESTART | LINUX_SA_ONSTACK;
	sa.sa_restorer = sig_restorer;

	rv = LINUX_SYSCALL(__NR_rt_sigaction, signum,
			&sa, NULL,
			sizeof(sa.sa_mask));

	//char buf[128];
	//__simple_sprintf(xyzbuf, "Setting handler for RT signal %d: %d", signum, rv);
	//external/lkm_call(0x1028, buf);
}

void sigexc_setup(void)
{
	darling_sigexc_self();
	sigexc_setup1();
	sigexc_setup2();

#ifdef VARIANT_DYLD
	bool started_suspended;
	int code = dserver_rpc_started_suspended(&started_suspended);
	if (code < 0) {
		__simple_printf("Failed to get started_suspended status: %d\n", code);
		__simple_abort();
	}
	if (started_suspended) {
		kern_printf("sigexc: start_suspended -> suspending (ret to %p)\n", __builtin_return_address(0));
		// Stop the process, as POSIX_SPAWN_START_SUSPENDED documents: its parent sees it with waitpid(WUNTRACED) and
		// resumes it with SIGCONT. This takes a Linux SIGSTOP directly: a SIGSTOP sent with kill() is turned into
		// SIGSTKFLT so that sigexc can report it to a debugger, which is not wanted for a process that is not traced yet.
		LINUX_SYSCALL(__NR_kill, LINUX_SYSCALL0(__NR_getpid), LINUX_SIGSTOP);
		kern_printf("sigexc: start_suspended -> wokenup (ret to %p)\n", __builtin_return_address(0));
		// resumed: darlingserver stops reporting this process as stopped at start-up (see wait4)
		code = dserver_rpc_started_suspended(&started_suspended);
		if (code < 0) {
			__simple_printf("Failed to clear started_suspended status: %d\n", code);
			__simple_abort();
		}
	} else {
		int32_t tracer;
		code = dserver_rpc_get_tracer(&tracer);
		if (code < 0) {
			__simple_printf("Failed to get tracer status: %d\n", code);
			__simple_abort();
		}
		if (tracer != 0) {
			kern_printf("sigexc: already traced -> SIGTRAP\n");
			sys_kill(getpid(), SIGTRAP, 0);
		}
	}
#else

#endif
}

static void cancel_interrupted_syscall(struct linux_ucontext* ctxt)
{
#if defined(__x86_64__)
	ctxt->uc_mcontext.gregs.rip = pthread_cancelable_syscall_interrupted(ctxt->uc_mcontext.gregs.rip);
#elif defined(__i386__)
	ctxt->uc_mcontext.gregs.eip = pthread_cancelable_syscall_interrupted(ctxt->uc_mcontext.gregs.eip);
#elif defined(__aarch64__) || defined(__arm64__)
	ctxt->uc_mcontext.gregs.pc = pthread_cancelable_syscall_interrupted(ctxt->uc_mcontext.gregs.pc);
#elif defined(__ppc__)
	ctxt->uc_mcontext.gregs.srr0 = pthread_cancelable_syscall_interrupted(ctxt->uc_mcontext.gregs.srr0);
#endif
}

void sigrt_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	// a suspension must wait until this thread has woken the waiter of a message it just queued
	if (signum == SIGNAL_SIGEXC_SUSPEND && mach_sq_defer_signal(signum, info))
		return;

	int status = sigexc_interrupt_enter(true);

	if (status != 0) {
		__simple_printf("*** dserver_rpc_interrupt_enter failed with code %d ***\n", status);
		__simple_abort();
	}

	if (signum == SIGNAL_SIGEXC_SUSPEND) {
#if defined(__x86_64__)
	x86_thread_state64_t tstate;
	x86_float_state64_t fstate;
#elif defined(__i386__)
	x86_thread_state32_t tstate;
	x86_float_state32_t fstate;
#elif defined(__aarch64__) || defined(__arm64__)
	arm_thread_state64_t tstate;
	arm_neon_state64_t_linux fstate;
#elif defined(__ppc__)
	// Darwin's ppc thread and float states (the frame holds them already, sigaction.h)
	struct bsd_thread_state tstate;
	struct bsd_float_state fstate;
#endif

	kern_printf("sigexc: sigrt_handler SUSPEND\n");

	thread_t thread = mach_thread_self();
	state_to_kernel(ctxt, &tstate, &fstate);

	int ret;
	do {
		// ends early to let this thread perform a server-to-client call; it stays suspended after that
		ret = dserver_rpc_thread_suspended(&tstate, &fstate);
	} while (ret == -DSERVER_RPC_RESTART);
	if (ret < 0) {
		__simple_printf("dserver_rpc_thread_suspended failed internally: %d", ret);
		__simple_abort();
	}

	state_from_kernel(ctxt, &tstate, &fstate);

	// darlingserver also sends this signal to interrupt a cancelable syscall
	// when it marks the thread for cancellation
	cancel_interrupted_syscall(ctxt);
	} else if (signum == SIGNAL_S2C) {
		__simple_kprintf("sigexc: sigrt_handler S2C");

		int ret = dserver_rpc_s2c_perform();
		if (ret < 0) {
			__simple_printf("dserver_rpc_s2c_perform failed internally: %d", ret);
			__simple_abort();
		}
	} else {
		__simple_printf("Unknown/unrecognized real-time signal: %d", signum);
	}

	if (ctxt)
		restart_if_in_restartable_range(ctxt);

	status = dserver_rpc_interrupt_exit();

	if (status != 0) {
		__simple_printf("*** dserver_rpc_interrupt_exit failed with code %d ***\n", status);
		__simple_abort();
	}
}


// Makes sigexc_handler the Linux handler of a signal. Whether the kernel restarts a
// blocking syscall that this handler interrupted, and whether it runs the handler on the
// alternate stack, is what the application asked for with SA_RESTART and SA_ONSTACK (see
// sigexc_set_disposition()), because the application's handler runs within this one.
static void install_sigexc_handler(int linux_signum, bool restart, bool onstack)
{
	struct linux_sigaction sa;
	sa.sa_sigaction = (linux_sig_handler*) sigexc_handler;
	sa.sa_mask = linux_async_mask(0x7fffffff);
	sa.sa_mask |= (1ull << (SIGNAL_SIGEXC_SUSPEND-1));
	sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO;
	// Linux otherwise blocks the current signal implicitly. The guest's
	// own deferral policy is applied before entering its handler.
	if (linux_fault_signal(linux_signum))
		sa.sa_flags |= LINUX_SA_NODEFER;
	if (restart)
		sa.sa_flags |= LINUX_SA_RESTART;
	if (onstack)
		sa.sa_flags |= LINUX_SA_ONSTACK;
	sa.sa_restorer = sig_restorer;

	LINUX_SYSCALL(__NR_rt_sigaction, linux_signum,
			&sa, NULL,
			sizeof(sa.sa_mask));
}

bool sigexc_handles_signal(int linux_signum)
{
	return linux_signum >= 1 && linux_signum <= 31
		&& linux_signum != LINUX_SIGSTOP && linux_signum != LINUX_SIGKILL
		&& linux_signum != LINUX_SIGCHLD && linux_signum != LINUX_SIGTTOU
		&& linux_signum != LINUX_SIGTTIN;
}

void sigexc_set_disposition(int linux_signum, bool has_handler, int bsd_flags)
{
	if (!sigexc_handles_signal(linux_signum))
		return;
	// Without an application handler, nothing but Darling's own code runs. SIGSEGV and SIGBUS may
	// come from an overflowed stack, which has no room for sigexc_handler: it runs on the alternate
	// stack to report them as a Mach exception, as XNU does before any handler runs, and moves a
	// handler without SA_ONSTACK to the interrupted stack (app_handler_stack()).
	bool fault = linux_signum == LINUX_SIGSEGV || linux_signum == LINUX_SIGBUS;
	if (!has_handler)
		install_sigexc_handler(linux_signum, true, true);
	else
		install_sigexc_handler(linux_signum, bsd_flags & BSD_SA_RESTART, fault || (bsd_flags & BSD_SA_ONSTACK));
}

static void altstack_error(const char* operation, int status)
{
	struct fault_line line;
	line.used = 0;
	fault_text(&line, "XSIM_SIGEXC_ALTSTACK_FAILED op=");
	fault_text(&line, operation);
	fault_number(&line, " tid=", LINUX_SYSCALL0(__NR_gettid));
	fault_number(&line, " status=", status);
	fault_write(&line);
}

// Bypass sys_sigaltstack, which records changes made by the guest. Retain
// a usable unguarded stack if protection fails. Only a failed installation
// leaves a new mapping unreferenced by the kernel and safe to release.
static bool install_altstack(char* base, size_t guard, size_t size)
{
	if (guard) {
		int status = sys_mprotect(base, guard, PROT_NONE);
		if (status < 0)
			altstack_error("mprotect", status);
	}
	struct linux_stack stack = {
		.ss_sp = base + guard + SIGEXC_STATE_SIZE,
		.ss_flags = 0,
		.ss_size = size
	};
	int status = LINUX_SYSCALL(__NR_sigaltstack, &stack, NULL);
	if (status)
		altstack_error("sigaltstack", status);
	return status == 0;
}

void darling_sigexc_self(void)
{
	sigexc_thread_activate();
	am_i_ptraced = true;

	__simple_kprintf("darling_sigexc_self()\n");
	// Keep kernel dispositions that must survive exec.
	for (int i = 1; i <= 31; i++)
	{
		if (i == LINUX_SIGSTOP || i == LINUX_SIGKILL || i == LINUX_SIGCHLD)
			continue;

		// As in sys_sigaction, the terminal driver itself needs to see SIG_IGN
		// for background read() and tcsetpgrp(). Keep normal exception delivery
		// for a default disposition or if the query fails.
		if (i == LINUX_SIGTTIN || i == LINUX_SIGTTOU)
		{
			struct linux_sigaction old;
			if (LINUX_SYSCALL(__NR_rt_sigaction, i, NULL, &old, sizeof(old.sa_mask)) == 0 &&
					(bsd_sig_handler*) old.sa_sigaction == XNU_SIG_IGN)
				continue;
		}

		install_sigexc_handler(i, true, true);
	}

	size_t guard = 0;
#if SIGALTSTACK_GUARD
	if (vm_page_size && vm_page_size <= SIGEXC_GUARD_RESERVE)
		guard = vm_page_size;
	else
		altstack_error("guard_size", -LINUX_EINVAL);
#endif
	// On failure there may be no pthread TSD yet. thread_state() will
	// discover SS_DISABLE before the guest can replace the stack.
	install_altstack(sigexc_altstack, guard, SIGEXC_STACK_SIZE);
}


static void state_to_kernel(struct linux_ucontext* ctxt, void* tstate, void* fstate)
{
#if defined(__x86_64__)

	dump_gregs(&ctxt->uc_mcontext.gregs);
	mcontext_to_thread_state(&ctxt->uc_mcontext.gregs, (x86_thread_state64_t*) tstate);
	mcontext_to_float_state(ctxt->uc_mcontext.fpregs, (x86_float_state64_t*) fstate);

#elif defined(__i386__)
	mcontext_to_thread_state(&ctxt->uc_mcontext.gregs, (x86_thread_state32_t*) tstate);
	mcontext_to_float_state(ctxt->uc_mcontext.fpregs, (x86_float_state32_t*) fstate);
#elif defined(__aarch64__) || defined(__arm64__)
	mcontext_to_thread_state(&ctxt->uc_mcontext.gregs, (arm_thread_state64_t*) tstate);
	mcontext_to_float_state(ctxt->uc_mcontext.__reserved, (arm_neon_state64_t_linux*) fstate);
#elif defined(__ppc__)
	memcpy(tstate, &ctxt->uc_mcontext.gregs, sizeof(struct bsd_thread_state));
	memcpy(fstate, &ctxt->uc_mcontext.fs, sizeof(struct bsd_float_state));
#endif

}

static void state_from_kernel(struct linux_ucontext* ctxt, const void* tstate, const void* fstate)
{
#if defined(__x86_64__)

	thread_state_to_mcontext((const x86_thread_state64_t*) tstate, &ctxt->uc_mcontext.gregs);
	float_state_to_mcontext((const x86_float_state64_t*) fstate, ctxt->uc_mcontext.fpregs);

	dump_gregs(&ctxt->uc_mcontext.gregs);

#elif defined(__i386__)
	thread_state_to_mcontext((const x86_thread_state32_t*) tstate, &ctxt->uc_mcontext.gregs);
	float_state_to_mcontext((const x86_float_state32_t*) fstate, ctxt->uc_mcontext.fpregs);
#elif defined(__aarch64__) || defined(__arm64__)
	thread_state_to_mcontext((const arm_thread_state64_t*) tstate, &ctxt->uc_mcontext.gregs);
	float_state_to_mcontext((const arm_neon_state64_t_linux*) fstate, ctxt->uc_mcontext.__reserved);
#elif defined(__ppc__)
	memcpy(&ctxt->uc_mcontext.gregs, tstate, sizeof(struct bsd_thread_state));
	memcpy(&ctxt->uc_mcontext.fs, fstate, sizeof(struct bsd_float_state));
#endif
}

// Whether the kernel raised this signal for a fault in the current thread.
// Such a signal can only be handled by the thread that caused it.
static bool is_thread_fault(int linux_signum, const struct linux_siginfo* info)
{
	return info && info->si_code > 0 && linux_fault_signal(linux_signum);
}

// kqueue signal filters (EVFILT_SIGNAL) count every attempt to deliver a
// signal to the process, whatever the signal's disposition (including
// SIG_IGN) and whichever thread takes it. A signal that reaches a handler here
// is gone before a signalfd could see it, so libkqueue registers an eventfd
// for each signal filter and every such signal is counted on those eventfds.
#define SIGEXC_KQUEUE_WATCHERS 16

// A slot holds an eventfd plus one; zero means free.
static int kqueue_watchers[32][SIGEXC_KQUEUE_WATCHERS];
// Number of threads currently writing to the eventfds above.
static int kqueue_notifiers;

int sigexc_kqueue_watch(int linux_signum, int fd)
{
	if (linux_signum <= 0 || linux_signum >= 32 || fd < 0)
		return -EINVAL;

	for (int i = 0; i < SIGEXC_KQUEUE_WATCHERS; i++)
	{
		int expected = 0;
		if (__atomic_compare_exchange_n(&kqueue_watchers[linux_signum][i], &expected, fd + 1,
				false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			return 0;
	}
	return -ENOSPC;
}

void sigexc_kqueue_unwatch(int linux_signum, int fd)
{
	if (linux_signum <= 0 || linux_signum >= 32 || fd < 0)
		return;

	for (int i = 0; i < SIGEXC_KQUEUE_WATCHERS; i++)
	{
		int expected = fd + 1;
		if (__atomic_compare_exchange_n(&kqueue_watchers[linux_signum][i], &expected, 0,
				false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			break;
	}

	// The caller closes the eventfd next. Wait until no thread can still be
	// writing to it, so that a reused descriptor never receives a count.
	// The writers run with standard signals blocked and never wait, so this
	// cannot spin on a writer interrupted on the same thread.
	while (__atomic_load_n(&kqueue_notifiers, __ATOMIC_ACQUIRE) != 0)
		LINUX_SYSCALL0(__NR_sched_yield);
}

static void sigexc_kqueue_notify(int linux_signum)
{
	static const uint64_t one = 1;

	if (linux_signum <= 0 || linux_signum >= 32)
		return;

	__atomic_add_fetch(&kqueue_notifiers, 1, __ATOMIC_ACQ_REL);
	for (int i = 0; i < SIGEXC_KQUEUE_WATCHERS; i++)
	{
		int slot = __atomic_load_n(&kqueue_watchers[linux_signum][i], __ATOMIC_ACQUIRE);
		if (slot != 0)
			LINUX_SYSCALL(__NR_write, slot - 1, &one, sizeof(one));
	}
	__atomic_sub_fetch(&kqueue_notifiers, 1, __ATOMIC_ACQ_REL);
}

#define SIGEXC_SI_TKILL (-6)

// The signal arrived on a thread that cannot talk to darlingserver: one that
// was not created as a Darwin thread (it never had a connection), or any
// thread once the server is gone. The signal cannot be processed here.
static void handle_signal_without_server(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	int pid = LINUX_SYSCALL0(__NR_getpid);
	int tid = LINUX_SYSCALL0(__NR_gettid);

	// A signal sent to the process may be handled by any of its threads.
	// Keep it blocked on this thread once the handler returns and send it to
	// the process again, so that a thread that can process it takes it (or it
	// stays pending until one can). A signal sent to this very thread cannot
	// be processed here either, so it is passed on to the process the same way.
	if (!is_thread_fault(linux_signum, info) && tid != pid && info != NULL && ctxt != NULL)
	{
		long requeued;

		ctxt->uc_sigmask |= (1ull << (linux_signum - 1));

		// The kernel lets a thread other than the main one use rt_sigqueueinfo() only for signals
		// that carry data (sigqueue(), timers, ...): it refuses the siginfo of kill() and tgkill()
		// (SI_USER and SI_TKILL), which have to be sent again with kill().
		if (info->si_code < 0 && info->si_code != SIGEXC_SI_TKILL)
			requeued = LINUX_SYSCALL(__NR_rt_sigqueueinfo, pid, linux_signum, info);
		else
			requeued = LINUX_SYSCALL(__NR_kill, pid, linux_signum);

		if (requeued == 0)
			return;
		ctxt->uc_sigmask &= ~(1ull << (linux_signum - 1));
	}

	// Otherwise apply the default action, as if no handler were installed.
	// Returning from a fault handler would just fault again.
	struct linux_sigaction sa;
	sa.sa_sigaction = (linux_sig_handler*) NULL; // SIG_DFL
	sa.sa_mask = 0;
	sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO;
	sa.sa_restorer = sig_restorer;

	LINUX_SYSCALL(__NR_rt_sigaction, linux_signum, &sa, NULL, sizeof(sa.sa_mask));

	linux_sigset_t unblock = (1ull << (linux_signum - 1));
	LINUX_SYSCALL(__NR_rt_sigprocmask, 1 /* LINUX_SIG_UNBLOCK */,
			&unblock, NULL, sizeof(linux_sigset_t));

	LINUX_SYSCALL(__NR_tgkill, pid, tid, linux_signum);
}

unsigned long sigexc_handlers_run(void)
{
	if (!bsdthread_registered())
		return 0;
	return (unsigned long)(uintptr_t)_pthread_getspecific_direct(__PTK_DARLING_SIGNAL_HANDLERS_RUN);
}

#if defined(__aarch64__) || defined(__arm64__)
// Emulates trapped ARM64 EL0 register reads before RPC and Mach exception delivery:
// - Darling-private TSD read trap (see tsd_trap.h) that dyld leaves in place of
//   a Darwin TPIDRRO_EL0 read; Linux owns TPIDR_EL0.
// - Darwin `mrs Xt, CNTPCT_EL0` where the host kernel traps it (seen on Asahi
//   aarch64, where CNTVCT_EL0 and CNTFRQ_EL0 are readable). CNTVCT_EL0 equals
//   CNTPCT_EL0 only when CNTVOFF_EL2 is zero, which EL0 cannot read.
// - instructions of later architecture extensions that the host CPU lacks
//   (arm64_insn_emu.h). This is a fix for the host CPU, so it comes before the
//   application's handlers and a debugger see anything.
static bool emulate_arm64_sigill(const struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	struct linux_gregset* regs = &ctxt->uc_mcontext.gregs;
	// Only a synchronous undefined-instruction trap at the saved PC: the
	// instruction word is not read for any other SIGILL.
	if (info->si_code != 1 /* ILL_ILLOPC */ || (uintptr_t)info->si_addr != (uintptr_t)regs->pc)
		return false;

	uint32_t insn = *(const uint32_t*)regs->pc;
	uint32_t destination;
	uint64_t value;

	if (darling_tsd_trap_decode(insn, &destination))
	{
		value = (uintptr_t)sys_thread_get_tsd_base();
	}
	else if ((insn & 0xFFFFFFE0u) == 0xD53BE020u)
	{
		__asm__ volatile("mrs %0, cntvct_el0" : "=r"(value));
		destination = insn & 0x1F;
	}
	else
	{
		return arm64_insn_emu_sigill(regs, arm64_insn_emu_fpsimd(&ctxt->uc_mcontext));
	}

	if (destination != 31)
		regs->regs[destination] = value;
	regs->pc += sizeof(uint32_t);
	return true;
}

#endif

// Darwin signals whose default action is to ignore them (SIGCONT also continues the process); on Linux
// SIGIO and SIGPWR, which SIGINFO maps to, end it.
static bool default_action_ignores(int bsd_signum)
{
	switch (bsd_signum)
	{
		case SIGURG:
		case SIGCONT:
		case SIGCHLD:
		case SIGIO:
		case SIGWINCH:
		case SIGINFO:
			return true;
		default:
			return false;
	}
}

// Whether this handler will run a handler of the application for the signal (unless the server changes the signal,
// as a debugger can). Only such a signal ends a wait of the thread in XNU: psignal_internal() calls
// thread_abort_safely() for a signal it delivers, not for one that is ignored, by SIG_IGN or by default, nor for
// SIGCONT, which this handler passes over. For any other, the interrupt is transparent, as Darling's own are.
static bool runs_app_handler(int linux_signum)
{
	if (linux_signum == LINUX_SIGCONT || linux_signum <= 0 || linux_signum >= 32)
		return false;
	if (signum_linux_to_bsd(linux_signum) <= 0)
		return false;
	return sig_handlers[linux_signum] != SIG_IGN && sig_handlers[linux_signum] != SIG_DFL;
}

// xnu forces the restartable-ranges PC check on every sigreturn, because the PC saved in a signal
// frame is invisible to task_restartable_ranges_synchronize while the handler runs.
void restart_if_in_restartable_range(struct linux_ucontext* ctxt)
{
#if defined(__x86_64__)
	uint64_t recovery = darling_restartable_recovery_pc(ctxt->uc_mcontext.gregs.rip);

	if (recovery)
		ctxt->uc_mcontext.gregs.rip = recovery;
#elif defined(__i386__)
	uint64_t recovery = darling_restartable_recovery_pc((unsigned int) ctxt->uc_mcontext.gregs.eip);

	if (recovery)
		ctxt->uc_mcontext.gregs.eip = (int) recovery;
#elif defined(__aarch64__) || defined(__arm64__)
	uint64_t recovery = darling_restartable_recovery_pc(ctxt->uc_mcontext.gregs.pc);

	if (recovery)
		ctxt->uc_mcontext.gregs.pc = recovery;
#elif defined(__ppc__)
	uint64_t recovery = darling_restartable_recovery_pc(ctxt->uc_mcontext.gregs.srr0);

	if (recovery)
		ctxt->uc_mcontext.gregs.srr0 = (unsigned int) recovery;
#endif
}

#if defined(__aarch64__) || defined(__arm64__)
// Emulates unmodified Darwin ARM64 binaries (dyld_sim, the simulator's libdyld) whose `mrs xN,
// TPIDRRO_EL0; and xN, xN, #~7; ldr wM, [xN, <offset>]` faults near address 0 on
// Linux/aarch64 because Linux clears EL0 TPIDRRO_EL0.
static bool emulate_arm64_sigsegv_tpidrro(const struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	if (!ctxt || !info || info->si_code != 1 /* SEGV_MAPERR */)
		return false;

	uint64_t fault_addr = (uint64_t)(uintptr_t)info->si_addr;
	if (fault_addr >= DARLING_TSD_SIZE)
		return false;

	struct linux_gregset* regs = &ctxt->uc_mcontext.gregs;
	uintptr_t pc = (uintptr_t)regs->pc;
	if ((pc & 3u) != 0 || pc < 4096ULL)
		return false;

	// Stay on the same 4K minimum code page so reading backward never crosses an unmapped guard page.
	uintptr_t page_start = pc & ~(uintptr_t)0xFFFULL;
	uintptr_t avail = ((pc - page_start) / sizeof(uint32_t)) + 1;
	uint32_t count = (uint32_t)(avail > 9 ? 9 : avail);
	const uint32_t* window = (const uint32_t*)(pc - (count - 1) * sizeof(uint32_t));

	uint32_t rt = 0, rn = 0;
	uint64_t offset = 0;
	bool is_64 = false;
	if (!darling_tpidrro_sigsegv_decode(window, count, regs->regs, fault_addr, &rt, &rn, &offset, &is_64))
		return false;

	uintptr_t tsd_base = (uintptr_t)sys_thread_get_tsd_base();
	if (tsd_base < 4096ULL)
		return false;

	uint64_t val = is_64
		? *(const uint64_t*)(tsd_base + offset)
		: (uint64_t)*(const uint32_t*)(tsd_base + offset);
	if (rn != rt && rn < 31)
		regs->regs[rn] = tsd_base;
	if (rt != 31)
		regs->regs[rt] = val;
	regs->pc += sizeof(uint32_t);
	return true;
}
#endif

static void terminate_fault(int signum, int pid, int tid)
{
	struct linux_sigaction action = {0}; // SIG_DFL
	linux_sigset_t bit = 1ull << (signum - 1);
	if (!LINUX_SYSCALL(__NR_rt_sigaction, signum, &action, NULL, sizeof(bit)) &&
			!LINUX_SYSCALL(__NR_rt_sigprocmask, 1, &bit, NULL, sizeof(bit)))
		LINUX_SYSCALL(__NR_tgkill, pid, tid, signum);
	LINUX_SYSCALL(__NR_exit_group, 128 + signum);
}

// Claim the fault before reading the interrupted context, including during
// register emulation. Keep it claimed through the rest of signal delivery.
// Return false when emulation has already handled the signal.
static bool log_sigexc_fault(int signum, const struct linux_siginfo* info, struct linux_ucontext* ctxt,
		bool ready, int* previous)
{
	int pid = LINUX_SYSCALL0(__NR_getpid);
	int tid = LINUX_SYSCALL0(__NR_gettid);
	int outer = guard_for(pid, tid);
	bool fault = signum == LINUX_SIGABRT || linux_fault_signal(signum);
	if (fault && (outer & SIGEXC_FAULT_ACTIVE)) {
		terminate_fault(signum, pid, tid);
		return false;
	}
	*previous = outer;
	set_guard_for(pid, tid, (outer ? outer : signum) | (fault ? SIGEXC_FAULT_ACTIVE : 0));
	if (!fault || !info || !ctxt)
		return true;

#if defined(__aarch64__) || defined(__arm64__)
	// Consume the emulated register reads before RPC and Mach exception delivery.
	if (ready && signum == LINUX_SIGILL && emulate_arm64_sigill(info, ctxt))
		return false;
	if (ready && signum == LINUX_SIGSEGV && emulate_arm64_sigsegv_tpidrro(info, ctxt))
		return false;
#endif
	const struct linux_gregset* regs = &ctxt->uc_mcontext.gregs;
#if defined(__x86_64__)
	uintptr_t pc = regs->rip, sp = regs->rsp, fp = regs->rbp;
#elif defined(__i386__)
	uintptr_t pc = regs->eip, sp = regs->esp, fp = regs->ebp;
#elif defined(__aarch64__) || defined(__arm64__)
	uintptr_t pc = regs->pc, sp = regs->sp, fp = regs->regs[29];
#elif defined(__ppc__)
	uintptr_t pc = regs->srr0, sp = regs->r[1], fp = 0;
#endif
	int rpc = in_atomic_rpc_for(pid, tid), vm = 0;
#ifndef VARIANT_DYLD
	extern int xsim_vm_lock_held(uint64_t owner);
	vm = xsim_vm_lock_held(((uint64_t)pid << 32) | (unsigned)tid);
#endif
	struct fault_line line;
	line.used = 0;
	fault_number(&line, "XSIM_SIGEXC_FAULT pid=", pid);
	fault_number(&line, " tid=", tid);
	fault_number(&line, " sig=", signum);
	fault_number(&line, " si_code=", info->si_code);
	fault_hex(&line, " si_addr=", info->si_code > 0 ? (uintptr_t)info->si_addr : 0);
	fault_hex(&line, " rip=", pc);
	fault_hex(&line, " rsp=", sp);
	fault_hex(&line, " rbp=", fp);
	fault_hex(&line, " ucontext_sigmask=", ctxt->uc_sigmask);
	fault_number(&line, " in_atomic_rpc=", rpc);
	fault_number(&line, " vm_lock=", vm);
	uintptr_t frames[8];
	unsigned count = fault_frames(pid, sp, fp, frames);
	for (unsigned i = 0; i < count; ++i)
		fault_hex(&line, i ? "," : " frames=", frames[i]);
	fault_write(&line);

	// Never enter the server, VM allocator or diagnostic printf on this path.
	if (is_thread_fault(signum, info) && (!ready || rpc || vm || outer)) {
		terminate_fault(signum, pid, tid);
		return false;
	}
	return true;
}

static void sigexc_deliver_signal(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt, bool ready);

void sigexc_handler(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	// Only the six fault signals can arrive across the loader transition.
	// Other signals resume normally when the loader restores the guest mask.
	bool ready = !linux_fault_signal(linux_signum) || sigexc_thread_ready(LINUX_SYSCALL0(__NR_gettid));
	int previous = 0;
	if (log_sigexc_fault(linux_signum, info, ctxt, ready, &previous))
		sigexc_deliver_signal(linux_signum, info, ctxt, ready);
	set_guard_signal(previous);
}

static void sigexc_deliver_signal(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt, bool ready)
{
	if (!ready) {
		// A fault signal number can also be sent asynchronously.
		handle_signal_without_server(linux_signum, info, ctxt);
		return;
	}
	// Only asynchronous delivery may wait for the shared queue wake.
	if (!is_thread_fault(linux_signum, info) && mach_sq_defer_signal(linux_signum, info))
		return;
	if (ctxt != NULL)
		sigexc_unpark_abandoned_altstack(ctxt);

	int status = sigexc_interrupt_enter(!runs_app_handler(linux_signum));

	if (status != 0) {
		handle_signal_without_server(linux_signum, info, ctxt);
		return;
	}

	if (!is_thread_fault(linux_signum, info))
		sigexc_kqueue_notify(linux_signum);

	kern_printf("sigexc_handler(%d, %p, %p)\n", linux_signum, info, ctxt);


	if (linux_signum == LINUX_SIGCONT)
		goto out;

	int bsd_signum = signum_linux_to_bsd(linux_signum);
	if (bsd_signum <= 0)
	{
		kern_printf("sigexc: Unmapped signal!\n");
		goto out;
	}

#ifdef __x86_64__
	kern_printf("sigexc: have RIP 0x%llx\n", ctxt->uc_mcontext.gregs.rip);
#elif defined(__aarch64__) || defined(__arm64__)
	if (linux_signum == LINUX_SIGSEGV || linux_signum == LINUX_SIGBUS || linux_signum == LINUX_SIGILL)
		kern_printf("sigexc: fatal signal %d in PID %d at PC 0x%llx, fault_addr 0x%llx, SP 0x%llx\n",
			linux_signum, getpid(),
			(unsigned long long)ctxt->uc_mcontext.gregs.pc,
			(unsigned long long)ctxt->uc_mcontext.gregs.fault_address,
			(unsigned long long)ctxt->uc_mcontext.gregs.sp);
#endif

	thread_t thread = mach_thread_self();

#if defined(__x86_64__)
	x86_thread_state64_t tstate;
	x86_float_state64_t fstate;
#elif defined(__i386__)
	x86_thread_state32_t tstate;
	x86_float_state32_t fstate;
#elif defined(__aarch64__) || defined(__arm64__)
	arm_thread_state64_t tstate;
	arm_neon_state64_t_linux fstate;
#elif defined(__ppc__)
	// Darwin's ppc thread and float states (the frame holds them already, sigaction.h)
	struct bsd_thread_state tstate;
	struct bsd_float_state fstate;
#endif

	state_to_kernel(ctxt, &tstate, &fstate);

	// info is NULL for signals the kernel raises itself rather than delivering
	// from another process, so its fields cannot be read unconditionally.
	int sig_pid = info ? info->si_pid : 0;
	int sig_code = info ? info->si_code : 0;
	unsigned long long sig_addr = info ? (unsigned long long) info->si_addr : 0;

#ifdef XSIM_RPC_EXTENDED_SIGPROCESS
	// the exception state that thread_get_state() reports for a fault, as the kernel recorded it in the frame
	bool has_exception_state = false;
	uint64_t exception_fault_address = 0;
	uint32_t exception_trapno = 0, exception_err = 0;
#if defined(__x86_64__)
	if (is_thread_fault(linux_signum, info))
	{
		has_exception_state = true;
		exception_fault_address = ctxt->uc_mcontext.gregs.cr2;
		exception_trapno = ctxt->uc_mcontext.gregs.trapno;
		exception_err = ctxt->uc_mcontext.gregs.err;
	}
#endif

	int ret = dserver_rpc_sigprocess(bsd_signum, linux_signum, sig_pid, sig_code, (void *) sig_addr, &tstate, &fstate,
			exception_fault_address, exception_trapno, exception_err, has_exception_state, &bsd_signum);
#else
	int ret = dserver_rpc_sigprocess(bsd_signum, linux_signum, sig_pid, sig_code, sig_addr,
			(uintptr_t)&tstate, (uintptr_t)&fstate, &bsd_signum);
#endif
	if (ret < 0) {
#if defined(__x86_64__)
		__simple_printf("sigprocess failed internally while processing Linux signal %d: %d in PID %d (RIP 0x%llx)\n", linux_signum, ret, getpid(), (unsigned long long)ctxt->uc_mcontext.gregs.rip);
#else
		__simple_printf("sigprocess failed internally while processing Linux signal %d: %d in PID %d\n", linux_signum, ret, getpid());
#endif
		__simple_abort();
	}
	state_from_kernel(ctxt, &tstate, &fstate);

	if (!bsd_signum)
	{
		kern_printf("sigexc: drop signal\n");
		goto out;
	}

	linux_signum = signum_bsd_to_linux(bsd_signum);

	if (sig_handlers[linux_signum] != SIG_IGN
			&& !(sig_handlers[linux_signum] == SIG_DFL && default_action_ignores(bsd_signum)))
	{
		if (sig_handlers[linux_signum])
		{
			kern_printf("sigexc: will forward signal to app handler (%p)\n", sig_handlers[linux_signum]);

			// a psynch wait this signal interrupts ends before the handler runs, as in XNU
			psynch_inproc_signal_arrived();

			// Update the signal mask to what the application actually wanted
			// sig_masks holds the Darwin-numbered mask given to sigaction()
			sigset_t bsd_mask = sig_masks[linux_signum];
			linux_sigset_t set;
			sigset_bsd_to_linux(&bsd_mask, &set);
			if (ctxt)
				set |= ctxt->uc_sigmask;

			// Keep the current signal blocked, which is the default behavior
			// (sig_flags holds the Darwin flags given to sigaction())
			if (!(sig_flags[linux_signum] & BSD_SA_NODEFER))
				set |= (1ull << (linux_signum-1));

			sigexc_run_app_handler(linux_signum, info, ctxt, &set);
		}
		else
		{
			if (bsd_signum == SIGTSTP || bsd_signum == SIGSTOP)
			{
				kern_printf("sigexc: emulating SIGTSTP/SIGSTOP\n");
				LINUX_SYSCALL(__NR_kill, LINUX_SYSCALL0(__NR_getpid), LINUX_SIGSTOP);
			}
			else
			{
				kern_printf("sigexc: emulating default signal effects\n");
				// Set handler to SIG_DFL
				struct linux_sigaction sa;
				sa.sa_sigaction = (linux_sig_handler*) NULL; // SIG_DFL
				sa.sa_mask = 0x7fffffff; // all other standard Unix signals should be blocked while the handler is run
				sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO | LINUX_SA_RESTART | LINUX_SA_ONSTACK;
				sa.sa_restorer = sig_restorer;

				LINUX_SYSCALL(__NR_rt_sigaction, linux_signum,
						&sa, NULL,
						sizeof(sa.sa_mask));

				// Target the faulting thread. kill(0, sig) is process-directed, and
				// sa_mask above blocks this signal here, so the kernel had to deliver it
				// to some other thread - which then appears in the core as the crasher.
				// Unblocking first is required or a thread-directed signal stays pending.
				linux_sigset_t unblock = (1ull << (linux_signum - 1));
				LINUX_SYSCALL(__NR_rt_sigprocmask, 1 /* LINUX_SIG_UNBLOCK */,
						&unblock, NULL, sizeof(linux_sigset_t));

				int pid = LINUX_SYSCALL(__NR_getpid);
				int tid = LINUX_SYSCALL(__NR_gettid);
				LINUX_SYSCALL(__NR_tgkill, pid, tid, linux_signum);
			}
		}
	}

	kern_printf("sigexc: handler (%d) returning\n", linux_signum);

out:
	if (ctxt)
		restart_if_in_restartable_range(ctxt);

	status = dserver_rpc_interrupt_exit();

	if (status != 0) {
		__simple_printf("*** dserver_rpc_interrupt_exit failed with code %d ***\n", status);
		__simple_abort();
	}
}

#define DUMPREG(regname) kern_printf("sigexc:   " #regname ": 0x%llx\n", regs->regname);

#if defined(__x86_64__)
void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state64_t* s)
{
	s->__rax = regs->rax;
	s->__rbx = regs->rbx;
	s->__rcx = regs->rcx;
	s->__rdx = regs->rdx;
	s->__rdi = regs->rdi;
	s->__rsi = regs->rsi;
	s->__rbp = regs->rbp;
	s->__rsp = regs->rsp;
	s->__r8 = regs->r8;
	s->__r9 = regs->r9;
	s->__r10 = regs->r10;
	s->__r11 = regs->r11;
	s->__r12 = regs->r12;
	s->__r13 = regs->r13;
	s->__r14 = regs->r14;
	s->__r15 = regs->r15;
	s->__rip = regs->rip;
	s->__rflags = regs->efl;
	s->__cs = regs->cs;
	s->__fs = regs->fs;
	s->__gs = regs->gs;

	kern_printf("sigexc: saving to kernel:\n");
	DUMPREG(rip);
	DUMPREG(efl);
	DUMPREG(rax);
	DUMPREG(rbx);
	DUMPREG(rcx);
	DUMPREG(rdx);
	DUMPREG(rdi);
	DUMPREG(rsi);
	DUMPREG(rbp);
	DUMPREG(rsp);
}

void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state64_t* s)
{
	// fpregs is NULL on WSL1. See https://github.com/microsoft/WSL/issues/2555.
	if (fx == NULL)
	{
		memset(s, 0, sizeof(x86_float_state64_t));
		return;
	}

	kern_printf("sigexc: fcw out: 0x%x", fx->cwd);
	kern_printf("sigexc: xmm0 out: 0x%x", fx->_xmm[0].element[0]);
	*((uint16_t*)&s->__fpu_fcw) = fx->cwd;
	*((uint16_t*)&s->__fpu_fsw) = fx->swd;
	s->__fpu_ftw = fx->ftw;
	s->__fpu_fop = fx->fop;
	s->__fpu_ip = fx->rip;
	s->__fpu_cs = 0;
	s->__fpu_dp = fx->rdp;
	s->__fpu_ds = 0;
	s->__fpu_mxcsr = fx->mxcsr;
	s->__fpu_mxcsrmask = fx->mxcr_mask;

	memcpy(&s->__fpu_stmm0, fx->_st, 128);
	memcpy(&s->__fpu_xmm0, fx->_xmm, 256);
}

void thread_state_to_mcontext(const x86_thread_state64_t* s, struct linux_gregset* regs)
{
	regs->rax = s->__rax;
	regs->rbx = s->__rbx;
	regs->rcx = s->__rcx;
	regs->rdx = s->__rdx;
	regs->rdi = s->__rdi;
	regs->rsi = s->__rsi;
	regs->rbp = s->__rbp;
	regs->rsp = s->__rsp;
	regs->r8 = s->__r8;
	regs->r9 = s->__r9;
	regs->r10 = s->__r10;
	regs->r11 = s->__r11;
	regs->r12 = s->__r12;
	regs->r13 = s->__r13;
	regs->r14 = s->__r14;
	regs->r15 = s->__r15;
	regs->rip = s->__rip;
	regs->efl = s->__rflags;
	regs->cs = s->__cs;
	regs->fs = s->__fs;
	regs->gs = s->__gs;

	kern_printf("sigexc: restored from kernel:\n");
	DUMPREG(rip);
	DUMPREG(efl);
	DUMPREG(rax);
	DUMPREG(rbx);
	DUMPREG(rcx);
	DUMPREG(rdx);
	DUMPREG(rdi);
	DUMPREG(rsi);
	DUMPREG(rbp);
	DUMPREG(rsp);
}

void float_state_to_mcontext(const x86_float_state64_t* s, linux_fpregset_t fx)
{
	if (fx == NULL)
	{
		return;
	}

	fx->cwd = *((uint16_t*)&s->__fpu_fcw);
	fx->swd = *((uint16_t*)&s->__fpu_fsw);
	fx->ftw = s->__fpu_ftw;
	fx->fop = s->__fpu_fop;
	fx->rip = s->__fpu_ip;
	fx->rdp = s->__fpu_dp;
	fx->mxcsr = s->__fpu_mxcsr;
	fx->mxcr_mask = s->__fpu_mxcsrmask;

	memcpy(fx->_st, &s->__fpu_stmm0, 128);
	memcpy(fx->_xmm, &s->__fpu_xmm0, 256);
	kern_printf("sigexc: fcw in: 0x%x", fx->cwd);
	kern_printf("sigexc: xmm0 in: 0x%x", fx->_xmm[0].element[0]);
}

#elif defined(__i386__)
void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state32_t* s)
{
	s->__eax = regs->eax;
	s->__ebx = regs->ebx;
	s->__ecx = regs->ecx;
	s->__edx = regs->edx;
	s->__edi = regs->edi;
	s->__esi = regs->esi;
	s->__ebp = regs->ebp;
	s->__esp = regs->esp;
	s->__ss = regs->ss;
	s->__eflags = regs->efl;
	s->__eip = regs->eip;
	s->__cs = regs->cs;
	s->__ds = regs->ds;
	s->__es = regs->es;
	s->__fs = regs->fs;
	s->__gs = regs->gs;
}

// Linux gives an i386 signal handler the x87 state in the legacy FSAVE layout
// (full tag word, packed 10-byte registers, opcode in the top of the CS
// selector word), followed by an FXSAVE image unless `magic` says it's
// missing. On sigreturn the kernel takes the x87 state from the legacy part
// and MXCSR and the XMM registers from the FXSAVE image. Darwin's float state
// is in the FXSAVE layout (abridged tag word, 16-byte register slots).
#define LINUX_FPSTATE_MAGIC_NO_FXSR 0xffff

static uint8_t x87_tag_to_abridged(unsigned long tag)
{
	uint8_t abridged = 0;
	for (int i = 0; i < 8; i++) {
		// 11 marks an empty register
		if (((tag >> (2 * i)) & 3) != 3)
			abridged |= 1 << i;
	}
	return abridged;
}

static unsigned long x87_tag_from_abridged(uint8_t abridged)
{
	// the kernel only distinguishes empty registers from the others
	unsigned long tag = 0;
	for (int i = 0; i < 8; i++) {
		if (!(abridged & (1 << i)))
			tag |= 3UL << (2 * i);
	}
	return tag;
}

void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state32_t* s)
{
	memset(s, 0, sizeof(*s));
	if (fx == NULL)
		return;

	*((uint16_t*)&s->__fpu_fcw) = fx->cw;
	*((uint16_t*)&s->__fpu_fsw) = fx->sw;
	s->__fpu_ftw = x87_tag_to_abridged(fx->tag);
	s->__fpu_fop = (fx->cssel >> 16) & 0x7ff;
	s->__fpu_ip = fx->ipoff;
	s->__fpu_cs = fx->cssel & 0xffff;
	s->__fpu_dp = fx->dataoff;
	s->__fpu_ds = fx->datasel & 0xffff;

	struct __darwin_mmst_reg* st = &s->__fpu_stmm0;
	for (int i = 0; i < 8; i++)
		memcpy(st[i].__mmst_reg, &fx->_st[i], sizeof(fx->_st[i]));

	if (fx->magic != LINUX_FPSTATE_MAGIC_NO_FXSR) {
		s->__fpu_mxcsr = fx->mxcsr;
		memcpy(&s->__fpu_xmm0, fx->_xmm, sizeof(fx->_xmm));
	} else {
		s->__fpu_mxcsr = 0x1f80;
	}
}

void thread_state_to_mcontext(const x86_thread_state32_t* s, struct linux_gregset* regs)
{
	regs->eax = s->__eax;
	regs->ebx = s->__ebx;
	regs->ecx = s->__ecx;
	regs->edx = s->__edx;
	regs->edi = s->__edi;
	regs->esi = s->__esi;
	regs->ebp = s->__ebp;
	regs->esp = s->__esp;
	regs->ss = s->__ss;
	regs->efl = s->__eflags;
	regs->eip = s->__eip;
	regs->cs = s->__cs;
	regs->ds = s->__ds;
	regs->es = s->__es;
	regs->fs = s->__fs;
	regs->gs = s->__gs;
}

void float_state_to_mcontext(const x86_float_state32_t* s, linux_fpregset_t fx)
{
	if (fx == NULL)
		return;

	const uint16_t fcw = *((const uint16_t*)&s->__fpu_fcw);
	const uint16_t fsw = *((const uint16_t*)&s->__fpu_fsw);
	const struct __darwin_mmst_reg* st = &s->__fpu_stmm0;

	fx->cw = fcw;
	fx->sw = fsw;
	fx->tag = x87_tag_from_abridged(s->__fpu_ftw);
	fx->ipoff = s->__fpu_ip;
	fx->cssel = s->__fpu_cs | ((unsigned long)(s->__fpu_fop & 0x7ff) << 16);
	fx->dataoff = s->__fpu_dp;
	fx->datasel = s->__fpu_ds;
	for (int i = 0; i < 8; i++)
		memcpy(&fx->_st[i], st[i].__mmst_reg, sizeof(fx->_st[i]));

	if (fx->magic != LINUX_FPSTATE_MAGIC_NO_FXSR) {
		// keep the FXSAVE image consistent with the legacy part
		fx->_fxsr_env[0] = fcw | ((uint32_t)fsw << 16);
		fx->_fxsr_env[1] = s->__fpu_ftw | ((uint32_t)s->__fpu_fop << 16);
		fx->_fxsr_env[2] = s->__fpu_ip;
		fx->_fxsr_env[3] = s->__fpu_cs;
		fx->_fxsr_env[4] = s->__fpu_dp;
		fx->_fxsr_env[5] = s->__fpu_ds;
		fx->mxcsr = s->__fpu_mxcsr;
		for (int i = 0; i < 8; i++) {
			memset(&fx->_fxsr_st[i], 0, sizeof(fx->_fxsr_st[i]));
			memcpy(&fx->_fxsr_st[i], st[i].__mmst_reg, 10);
		}
		memcpy(fx->_xmm, &s->__fpu_xmm0, sizeof(fx->_xmm));
	}
}
#endif

#if defined(__aarch64__) || defined(__arm64__)

#define FPSIMD_MAGIC 0x46508001

void mcontext_to_thread_state(const struct linux_gregset* regs, arm_thread_state64_t* s)
{
	for (int i = 0; i < 29; i++)
		s->__x[i] = regs->regs[i];
	s->__fp = regs->regs[29];
	s->__lr = regs->regs[30];
	s->__sp = regs->sp;
	s->__pc = regs->pc;
	s->__cpsr = (uint32_t)regs->pstate;
	s->__pad = 0;
}

void thread_state_to_mcontext(const arm_thread_state64_t* s, struct linux_gregset* regs)
{
	for (int i = 0; i < 29; i++)
		regs->regs[i] = s->__x[i];
	regs->regs[29] = s->__fp;
	regs->regs[30] = s->__lr;
	regs->sp = s->__sp;
	regs->pc = s->__pc;
	regs->pstate = s->__cpsr;
}

/* Bound for scanning the __reserved area; arbitrarily malformed `size`
 * fields must not cause us to walk off the end. Linux fixed __reserved at
 * 4096 bytes for ARM64. */
#define LINUX_MCONTEXT_RESERVED_SIZE 4096

void mcontext_to_float_state(const unsigned char* reserved, arm_neon_state64_t_linux* s)
{
	const unsigned char* end = reserved + LINUX_MCONTEXT_RESERVED_SIZE;
	const struct linux_aarch64_ctx* ctx = (const struct linux_aarch64_ctx*)reserved;
	while ((const unsigned char*)ctx + sizeof(*ctx) <= end && ctx->magic != 0) {
		if (ctx->magic == FPSIMD_MAGIC) {
			const struct linux_fpsimd_context* fpsimd = (const struct linux_fpsimd_context*)ctx;
			if ((const unsigned char*)fpsimd + sizeof(*fpsimd) > end)
				break;
			s->fpsr = fpsimd->fpsr;
			s->fpcr = fpsimd->fpcr;
			memcpy(s->vregs, fpsimd->vregs, sizeof(s->vregs));
			return;
		}
		if (ctx->size == 0)
			break;
		ctx = (const struct linux_aarch64_ctx*)((const unsigned char*)ctx + ctx->size);
	}
	memset(s, 0, sizeof(*s));
}

void float_state_to_mcontext(const arm_neon_state64_t_linux* s, unsigned char* reserved)
{
	unsigned char* end = reserved + LINUX_MCONTEXT_RESERVED_SIZE;
	struct linux_aarch64_ctx* ctx = (struct linux_aarch64_ctx*)reserved;
	while ((unsigned char*)ctx + sizeof(*ctx) <= end && ctx->magic != 0) {
		if (ctx->magic == FPSIMD_MAGIC) {
			struct linux_fpsimd_context* fpsimd = (struct linux_fpsimd_context*)ctx;
			if ((unsigned char*)fpsimd + sizeof(*fpsimd) > end)
				return;
			fpsimd->fpsr = s->fpsr;
			fpsimd->fpcr = s->fpcr;
			memcpy(fpsimd->vregs, s->vregs, sizeof(s->vregs));
			return;
		}
		if (ctx->size == 0)
			return;
		ctx = (struct linux_aarch64_ctx*)((unsigned char*)ctx + ctx->size);
	}
}

#endif /* __aarch64__ || __arm64__ */

#if SIGALTSTACK_GUARD
#define SIGEXC_THREAD_GUARD vm_page_size
#else
#define SIGEXC_THREAD_GUARD 0
#endif

void sigexc_thread_setup(void)
{
	sigexc_thread_activate();
	// [guard page][sigexc_thread_state][stack]
	size_t guard = SIGEXC_THREAD_GUARD;
	if (default_sigaltstack_size > SIZE_MAX - guard - SIGEXC_STATE_SIZE) {
		altstack_error("size", -LINUX_EINVAL);
		record_state(&sigexc_no_altstack);
		return;
	}
	size_t length = guard + SIGEXC_STATE_SIZE + default_sigaltstack_size;
	char* mapping = (char*)sys_mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	if ((uintptr_t)mapping >= (uintptr_t)-4095) {
		altstack_error("mmap", (intptr_t)mapping);
		record_state(&sigexc_no_altstack);
		return;
	}
	if (!install_altstack(mapping, guard, default_sigaltstack_size)) {
		record_state(&sigexc_no_altstack);
		int status = sys_munmap(mapping, length);
		if (status < 0)
			altstack_error("munmap", status);
	}
}

// Do not hook this up in sys_bsdthread_terminate. A guest may exit from
// an active or parked signal frame. SS_DISABLE can fail with EPERM there,
// and the initial thread uses static storage. After the join wake the TSD
// may already be gone. Reclamation needs an ownership record and a final
// stack switch with signal delivery quiesced in the loader.
void sigexc_thread_exit(void)
{
	struct sigexc_thread_state* state = thread_state();
	if (state == NULL)
		return;

	const struct linux_stack off = { .ss_sp = NULL, .ss_flags = LINUX_SS_DISABLE, .ss_size = 0 };
	struct linux_stack current;
	if (LINUX_SYSCALL(__NR_sigaltstack, NULL, &current) == 0 && current.ss_sp == state->darling.ss_sp)
		LINUX_SYSCALL(__NR_sigaltstack, &off, NULL);

	size_t size = state->darling.ss_size;
	char* mapping = (char*) state->darling.ss_sp - SIGEXC_STATE_SIZE - SIGEXC_THREAD_GUARD;
	record_state(&sigexc_no_altstack);
	sys_munmap(mapping, SIGEXC_THREAD_GUARD + SIGEXC_STATE_SIZE + size);
}
