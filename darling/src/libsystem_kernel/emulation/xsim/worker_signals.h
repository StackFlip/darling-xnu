#ifndef XSIM_WORKER_SIGNALS_H
#define XSIM_WORKER_SIGNALS_H
#include "xsim_linux_compat.h"
#include <stdint.h>

/* The kernel's mask for its worker threads, whatever the mask of the thread
 * that asked for them (workq_threadmask in bsd/sys/signal.h, set by
 * bsd/kern/kern_fork.c:1581 and bsd/pthread/pthread_workqueue.c:2506): only
 * ILL, TRAP, FPE, BUS, SEGV, SYS, PIPE and PROF arrive. Threads and programs
 * that a worker starts inherit it. The numbers are Linux's; its realtime
 * signals belong to the C library and to darlingserver and stay as they are. */
#define WORKER_SIGNALS ((1ULL<<3)|(1ULL<<4)|(1ULL<<6)|(1ULL<<7)|(1ULL<<10)|(1ULL<<12)|(1ULL<<26)|(1ULL<<30))
static uint64_t set_worker_signal_mask(void)
{
    uint64_t mask;
    if(xsim_syscall(__NR_rt_sigprocmask,0,0,&mask,sizeof(mask),0,0))__builtin_trap();
    mask=(mask&~0x7fffffffULL)|(0x7fffffffULL&~WORKER_SIGNALS);
    if(xsim_syscall(__NR_rt_sigprocmask,2,&mask,0,sizeof(mask),0,0))__builtin_trap();
    return mask;
}

#endif
