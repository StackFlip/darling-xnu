#include <darling/emulation/xnu_syscall/bsd/impl/time/futimes.h>

#include <stddef.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

struct linux_utimens_timespec
{
	long tv_sec;
	long tv_nsec;
};

long sys_futimes(int fd, struct bsd_timeval* tv)
{
	int ret;
	struct linux_utimens_timespec ts[2];

	if (tv != NULL)
	{
		if (tv[0].tv_usec < 0 || tv[0].tv_usec >= 1000000 ||
		    tv[1].tv_usec < 0 || tv[1].tv_usec >= 1000000)
		{
			return -EINVAL;
		}
		ts[0].tv_sec = (long)tv[0].tv_sec;
		ts[0].tv_nsec = (long)tv[0].tv_usec * 1000L;
		ts[1].tv_sec = (long)tv[1].tv_sec;
		ts[1].tv_nsec = (long)tv[1].tv_usec * 1000L;
	}

	ret = LINUX_SYSCALL(__NR_utimensat, fd, NULL, (tv != NULL ? ts : NULL), 0);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
