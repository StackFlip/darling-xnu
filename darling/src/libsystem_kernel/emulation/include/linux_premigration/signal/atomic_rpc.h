#ifndef DARLING_ATOMIC_RPC_H
#define DARLING_ATOMIC_RPC_H

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

// The marker nests across server-to-client calls. Restore it before unmasking.
struct sigexc_rpc_save {
	linux_sigset_t mask;
	int previous;
};

int sigexc_set_atomic_rpc(int active);

static inline void sigexc_rpc_begin(struct sigexc_rpc_save* save)
{
	linux_sigset_t block = linux_async_mask(0x7fffffff);
	if (LINUX_SYSCALL(__NR_rt_sigprocmask, 0, &block, &save->mask, sizeof(block)))
		__builtin_trap();
	save->previous = sigexc_set_atomic_rpc(1);
}

static inline void sigexc_rpc_end(struct sigexc_rpc_save* save)
{
	sigexc_set_atomic_rpc(save->previous);
	if (LINUX_SYSCALL(__NR_rt_sigprocmask, 2, &save->mask, 0, sizeof(save->mask)))
		__builtin_trap();
}

#endif
