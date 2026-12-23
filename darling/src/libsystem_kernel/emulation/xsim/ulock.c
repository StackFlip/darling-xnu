/* Always ask the original stubs for raw Darwin results (ULF_NO_ERRNO).
 * Even reading __error() via %gs is unsafe: pthread_join can unmap the
 * exiting thread's pthread_t while _pthread_terminate is still running
 * _os_unfair_lock_unlock_slow on _pthread_list_lock. Only an error from
 * a caller requesting errno may touch it. */
#include <stdint.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/ulock_wait.h>
extern int *__error(void);
extern int xsim_original___ulock_wait(uint32_t, void *, uint64_t, uint32_t);
extern int xsim_original___ulock_wait2(uint32_t, void *, uint64_t, uint64_t, uint64_t);
extern int xsim_original___ulock_wake(uint32_t, void *, uint64_t);
static long result(long value, uint32_t operation)
{
    if (operation & XNU_ULF_NO_ERRNO) return value;
    if (value < 0) {
        *__error() = (int)-value;
        return -1;
    }
    return value;
}
/* The original waits return how many other threads still wait. */
int xsim_ulock_wait(uint32_t operation,void *address,uint64_t value,uint32_t timeout)
{
    return (int)result(xsim_original___ulock_wait(operation|XNU_ULF_NO_ERRNO,address,value,timeout),operation);
}
int __ulock_wait2(uint32_t operation, void *address, uint64_t value, uint64_t timeout, uint64_t value2)
{
    return (int)result(xsim_original___ulock_wait2(operation|XNU_ULF_NO_ERRNO,address,value,timeout,value2),operation);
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
