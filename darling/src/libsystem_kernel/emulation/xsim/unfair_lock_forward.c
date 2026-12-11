/* Weak compatibility forwards from libsystem_kernel to libsystem_platform / Mach traps
 * for dyld_sim_shared_cache images that bound these symbols via libsystem_kernel.
 * Weak visibility preserves strong symbol ownership in libsystem_platform and
 * libsystem_pthread while keeping libsystem_kernel portable across x86_64 and arm64.
 */
#if !defined(VARIANT_DYLD)
#include <os/lock.h>

extern void xsim_platform_unfair_lock(os_unfair_lock_t lock);
extern void xsim_platform_unfair_unlock(os_unfair_lock_t lock);
extern int swtch_pri(int priority);

__attribute__((weak, visibility("default")))
void os_unfair_lock_lock(os_unfair_lock_t lock)
{
    xsim_platform_unfair_lock(lock);
}

__attribute__((weak, visibility("default")))
void os_unfair_lock_unlock(os_unfair_lock_t lock)
{
    xsim_platform_unfair_unlock(lock);
}

__attribute__((weak, visibility("default")))
void pthread_yield_np(void)
{
    (void)swtch_pri(0);
}
#endif
