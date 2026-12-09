#include <darling/emulation/linux_premigration/ext/sys/linux_time.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>

extern long cerror(int __err);

VISIBLE
int clock_gettime (int __clockid, struct timespec* __res)
{
	int rv;

	rv = __linux_vdso_clock_gettime(__clockid, __res);
	if (rv < 0)
	{
		cerror(errno_linux_to_bsd(-rv));
		return -1;
	}

	return rv;
}
