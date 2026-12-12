/* Forward real Darling futex operations while implementing the public
 * ULF_NO_ERRNO contract. Upstream ULOCK_SYSCALL stubs return raw negative
 * Darwin errnos only when ULF_NO_ERRNO (0x01000000U) is set; passing it set
 * lets result() enforce the caller's exact ULF_NO_ERRNO or errno contract. */
#include "xsim_linux_compat.h"
#include <stdint.h>
#include <stdatomic.h>
extern int *__error(void);
extern int xsim_original___ulock_wait(uint32_t, void *, uint64_t, uint32_t);
extern int xsim_original___ulock_wake(uint32_t, void *, uint64_t);
struct waiters { void *address;unsigned int active; };
static struct waiters waiting[256];
static atomic_flag waiting_lock=ATOMIC_FLAG_INIT;
static void lock(void) { while(atomic_flag_test_and_set_explicit(&waiting_lock,memory_order_acquire)) {} }
static void unlock(void) { atomic_flag_clear_explicit(&waiting_lock,memory_order_release); }
static int enter(void *address)
{
    lock();int empty=-1;
    for(int i=0;i<256;i++) {
        if(waiting[i].active && waiting[i].address==address) { ++waiting[i].active;unlock();return i; }
        if(!waiting[i].active && empty<0)empty=i;
    }
    if(empty>=0)waiting[empty]=(struct waiters){address,1};
    unlock();return empty;
}
static unsigned int leave(int index)
{
    lock();unsigned int remaining=--waiting[index].active;unlock();return remaining;
}
static long result(long value,uint32_t operation,int saved)
{
    if(operation&0x01000000U) { *__error()=saved;return value; }
    if(value<0) { *__error()=(int)-value;return -1; }
    return value;
}
int xsim_ulock_wait(uint32_t operation,void *address,uint64_t value,uint32_t timeout)
{
    int saved=*__error();
    int index=enter(address);
    if(index<0)return (int)result(-35,operation,saved);
    long raw=xsim_original___ulock_wait(operation|0x01000000U,address,value,timeout);
    unsigned int remaining=leave(index);
    /* The pinned handler converts both real futex wake and value mismatch to
     * a constant1. Return actual remaining wait calls instead of that invented
     * waiter count. No registry lock is held while the kernel waits. */
    if(raw==1)raw=remaining;
    return (int)result(raw,operation,saved);
}
int xsim_ulock_wake(uint32_t operation,void *address,uint64_t value)
{
    int saved=*__error();
    return (int)result(xsim_original___ulock_wake(operation|0x01000000U,address,value),operation,saved);
}
int __ulock_wait(uint32_t operation,void *address,uint64_t value,uint32_t timeout)
{
    return xsim_ulock_wait(operation,address,value,timeout);
}
int __ulock_wake(uint32_t operation,void *address,uint64_t value)
{
    return xsim_ulock_wake(operation,address,value);
}
