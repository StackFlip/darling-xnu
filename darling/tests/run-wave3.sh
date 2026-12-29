#!/bin/bash
# Linux x86_64 host. Compile the actual handlers, worker loop and cache
# entry points against native syscalls and controlled RPC replies.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
emu=$here/../src/libsystem_kernel/emulation
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/darling"
ln -s "$emu/include" "$work/darling/emulation"
cd "$emu"
build_test() {
    "${CC:-clang}" -std=gnu11 -O2 -g -Wall -Wextra -Werror -pthread -fsanitize=undefined \
        -fno-sanitize-recover=all -I"$work" -Ixsim -Isrc/linux_premigration/signal \
        "$here/wave3-$1.c" "${@:2}" -o "$work/$1"
    (cd "$work" && ulimit -c 0 && timeout 15 "./$1")
}
build_test ulock xsim/ulock.c
sig=src/linux_premigration/signal/sigexc.c
sed -n '/^struct sigexc_thread_state$/,/^_Static_assert(sizeof(struct sigexc_thread_state)/p;
    /^enum { RPC_SLOT_COUNT =/,/^static struct sigexc_thread_state[*] thread_state(/{ /^static struct sigexc_thread_state[*] thread_state(/!p; }
    /^static void call_app_handler(/,/^}/p;
    /^unsigned long sigexc_handlers_run(/,/^}/p;
    /^static void install_sigexc_handler(/,/^}/p;
    /^static bool is_thread_fault(/,/^}/p; /^static void terminate_fault(/,/^}/p;
    /^static bool log_sigexc_fault(/,/^}/p; /^void sigexc_handler(/,/^}/p;
    /^static void altstack_error(/,/^}/p; /^static bool install_altstack(/,/^}/p;
    /^void sigexc_thread_setup(/,/^}/p' "$sig" > "$work/signal.inc"
sed -n '/^struct lock_token {/,/^static int copy_memory(/{ /^static int copy_memory(/!p; }
    /^struct xsim_arena_spin {/,/^static struct xsim_arena_spin xsim_cons_spin;/p;
    /^int xsim_vm_lock_held(/,/^}/p; /^static uint64_t xsim_arena_lock(/,/^}/p;
    /^static void xsim_arena_unlock(/,/^}/p' xsim/anonymous_vm.c > "$work/arena.inc"
# Compile the BSD entry point and both conversions with guest signal
# numbers, isolated from the host signal.h used by the test process.
mkdir -p "$work/bsd/sys"
{
    echo 'typedef unsigned int sigset_t;'
    sed -n '/^#define SIG[A-Z0-9]*[[:space:]]\+[0-9]\+\b/p; /^#define SIG_BLOCK /p; /^#define sigmask(/p' \
        "$here/../../bsd/sys/signal.h"
} > "$work/bsd/sys/signal.h"
for file in src/conversion/signal/duct_signals.c src/xnu_syscall/bsd/impl/{signal/sigprocmask,bsdthread/disable_threadsignal}.c; do
    "${CC:-clang}" -std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=all \
        -Ulinux -I"$work/bsd" -I"$work" -c "$file" -o "$work/${file##*/}.o"
done
build_test signal "$work"/*.c.o
sed -n '/^enum { MAX_WORKERS=/,/^static struct xsim_workqueue_config configuration;/p;
    /^static int constrained_priority(/,/^}/p; /^static void \*worker(/,/^}/p' xsim/workqueue.c > "$work/worker.inc"
sed -n '/^#define WORKER_SIGNALS /p; /^static uint64_t set_worker_signal_mask(/,/^}/p' \
    xsim/worker_signals.h > "$work/signals.inc"
cat "$work/worker.inc" >> "$work/signals.inc"; mv "$work/signals.inc" "$work/worker.inc"
build_test worker
sed -n '/^uint32_t mach_sq_exec_generation(/,/^}/p' src/xnu_syscall/mach/impl/mach_sq.c |
    sed '1,/^}/d' > "$work/path.inc"
sed -n '/^\/\/ Cache only complete/,/^bool read_string(/{ /^bool read_string(/!p; }' \
    src/xnu_syscall/bsd/helper/misc/sysctl_proc.c >> "$work/path.inc"
sed -n '/^static long _proc_pidinfo_pathinfo(.*)$/,/^}/p' src/xnu_syscall/bsd/impl/misc/proc_info.c >> "$work/path.inc"
build_test path
sed '/^static struct {int read,write,active;}/,$d; /^static long call(/,+1d' xsim/sandbox.c > "$work/sandbox.inc"
build_test policy
