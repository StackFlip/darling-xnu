#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_open_np.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/socket.h>

long __attribute__((visibility("default"))) sys_write(int fd, const void* mem, int len)
{
	CANCELATION_POINT();
	return sys_write_nocancel(fd, mem, len);
}

__attribute__((visibility("default")))
long __write_for_xtrace(int fd, const void* mem, int len)
{
	return sys_write_nocancel(fd, mem, len);
}


long sys_write_nocancel(int fd, const void* mem, int len)
{
	int ret;
	long pfroute_ret = 0;

	if (xsim_fdguard_has_attr(fd, XSIM_GUARD_WRITE))
		return -EPERM;

	if (xsim_pfroute_try_write(fd, mem, (len > 0) ? (unsigned long)len : 0UL, &pfroute_ret))
		return pfroute_ret;

	ret = LINUX_SYSCALL3(__NR_write, fd, mem, len);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	return ret;
}
