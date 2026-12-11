#ifdef VARIANT_DYLD
#define xsim_original_sys_gettid sys_gettid
#endif
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/gettid.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

#include <darlingserver/rpc.h>

long __attribute__((visibility("default"))) xsim_original_sys_gettid(int* uid, int* gid)
{
	__getuidgid(uid, gid);
	return 0;
}
