#ifdef VARIANT_DYLD
#define xsim_original_sys_setpriority sys_setpriority
#endif
#include <darling/emulation/xnu_syscall/bsd/impl/process/setpriority.h>

int __attribute__((visibility("default"))) xsim_original_sys_setpriority(int which, int who, int prio) {
	return LINUX_SYSCALL(__NR_setpriority, which, who, prio);

	// TODO: Errors
}
