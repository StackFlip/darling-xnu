#include <darling/emulation/xnu_syscall/bsd/impl/misc/thread_selfid.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>

VISIBLE // made visible for xtrace
long long sys_thread_selfid(void)
{
	int ret;

	ret = __darling_fast_gettid();
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
