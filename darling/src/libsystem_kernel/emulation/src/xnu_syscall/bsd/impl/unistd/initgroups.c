#ifdef VARIANT_DYLD
#define xsim_original_sys_initgroups sys_initgroups
#endif
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/initgroups.h>

#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setgroups.h>
#include <darling/emulation/common/base.h>

long __attribute__((visibility("default"))) xsim_original_sys_initgroups(unsigned int size, int* gidset, int gmuid)
{
	return sys_setgroups(size, gidset);
}
