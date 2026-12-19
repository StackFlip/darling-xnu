/* Always ask the original stubs for raw Darwin results (ULF_NO_ERRNO).
 * Even reading __error() via %gs is unsafe: pthread_join can unmap the
 * exiting thread's pthread_t while _pthread_terminate is still running
 * _os_unfair_lock_unlock_slow on _pthread_list_lock. Only an error from
 * a caller requesting errno may touch it. */
#include <stdint.h>
#include <stdatomic.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/ulock_wait.h>
extern int *__error(void);
extern int xsim_original___ulock_wait(uint32_t, void *, uint64_t, uint32_t);
extern int xsim_original___ulock_wait2(uint32_t, void *, uint64_t, uint64_t, uint64_t);
extern int xsim_original___ulock_wake(uint32_t, void *, uint64_t);
struct waiters { void *address;unsigned int active; };
static struct waiters waiting[256];
static unsigned int overflow_waiters;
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
    else ++overflow_waiters;
    unlock();return empty;
}
static unsigned int leave(int index)
{
    lock();
    unsigned int remaining;
    if(index<0) {
        --overflow_waiters;
        remaining=1u;
    } else {
        unsigned int active=--waiting[index].active;
        unsigned int overflow=overflow_waiters;
        remaining=active+(overflow>0?1u:0u);
    }
    unlock();return remaining;
}
static long result(long value, uint32_t operation)
{
    if (operation & XNU_ULF_NO_ERRNO) return value;
    if (value < 0) {
        *__error() = (int)-value;
        return -1;
    }
    return value;
}
static int finish_wait(int index, int raw, uint32_t operation)
{
    unsigned int remaining = leave(index);
    /* Both a wake and a value mismatch return 1 from the futex handler.
     * Count outstanding calls across both wait entry points. */
    return (int)result(raw == 1 ? (int)remaining : raw, operation);
}
int xsim_ulock_wait(uint32_t operation,void *address,uint64_t value,uint32_t timeout)
{
    int index = enter(address);
    int raw = xsim_original___ulock_wait(operation | XNU_ULF_NO_ERRNO, address, value, timeout);
    return finish_wait(index, raw, operation);
}
int __ulock_wait2(uint32_t operation, void *address, uint64_t value, uint64_t timeout, uint64_t value2)
{
    /* A process-local table cannot rule out waiters in another process. */
    if (xnu_ulock_op_is_shared(operation & XNU_UL_OPCODE_MASK))
        return (int)result(xsim_original___ulock_wait2(operation | XNU_ULF_NO_ERRNO,
            address, value, timeout, value2), operation);

    int index = enter(address);
    int raw = xsim_original___ulock_wait2(operation | XNU_ULF_NO_ERRNO, address, value, timeout, value2);
    return finish_wait(index, raw, operation);
}
int xsim_ulock_wake(uint32_t operation,void *address,uint64_t value)
{
    return (int)result(xsim_original___ulock_wake(operation|XNU_ULF_NO_ERRNO,address,value),operation);
}
int __ulock_wait(uint32_t operation,void *address,uint64_t value,uint32_t timeout)
{
    return xsim_ulock_wait(operation,address,value,timeout);
}
int __ulock_wake(uint32_t operation,void *address,uint64_t value)
{
    return xsim_ulock_wake(operation,address,value);
}
