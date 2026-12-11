#ifdef VARIANT_DYLD
#define xsim_original_sys_iopolicysys sys_iopolicysys
#endif
#include <darling/emulation/xnu_syscall/bsd/impl/misc/iopolicysys.h>

#include <sys/errno.h>
#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/errno.h>

long __attribute__((visibility("default"))) xsim_original_sys_iopolicysys(int cmd, void* arg)
{
	return 0;
}
