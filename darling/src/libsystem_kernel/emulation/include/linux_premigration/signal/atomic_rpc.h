#ifndef DARLING_ATOMIC_RPC_H
#define DARLING_ATOMIC_RPC_H

#include <darling/emulation/conversion/signal/duct_signals.h>

// The marker nests across server-to-client calls. Restore it before unmasking.
struct sigexc_rpc_save {
	linux_sigset_t mask;
	int slot_index;
	unsigned generation;
};

void sigexc_rpc_begin(struct sigexc_rpc_save* save);
void sigexc_rpc_end(struct sigexc_rpc_save* save);
void sigexc_atomic_rpc_postfork_child(void);

#endif
