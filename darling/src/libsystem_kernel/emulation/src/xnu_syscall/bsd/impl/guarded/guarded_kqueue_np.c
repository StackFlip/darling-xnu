#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_kqueue_np.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_open_np.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kqueue.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

long sys_guarded_kqueue_np(const uint64_t* guardid, unsigned guardflags)
{
	if (!guardid)
		return -EFAULT;
	if (((guardflags & XSIM_GUARD_REQUIRED) != XSIM_GUARD_REQUIRED) ||
	    ((guardflags & ~XSIM_GUARD_ALL) != 0))
		return -EINVAL;
	uint64_t g = *guardid;
	if (g == 0)
		return -EINVAL;

	long fd = sys_kqueue();
	if (fd < 0)
		return fd;

#ifdef __NR_fcntl64
	LINUX_SYSCALL(__NR_fcntl64, fd, LINUX_F_SETFD, FD_CLOEXEC);
#else
	LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_SETFD, FD_CLOEXEC);
#endif

	long ir = xsim_fdguard_install((int)fd, g, guardflags, 1);
	if (ir < 0) {
		xsim_close_fd_bypass_user_guard((int)fd);
		return ir;
	}
	return fd;
}
