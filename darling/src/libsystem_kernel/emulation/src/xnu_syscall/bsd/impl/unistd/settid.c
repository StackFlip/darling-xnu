#ifdef VARIANT_DYLD
#define xsim_original_sys_settid sys_settid
#endif
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/settid.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>

#include <darlingserver/rpc.h>

long __attribute__((visibility("default"))) xsim_original_sys_settid(int uid, int gid)
{
	return __setuidgid(uid, gid);
}
