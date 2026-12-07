#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_close_np.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_open_np.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

/* XSIM_FDGUARD_CLOSE_BEGIN */
long sys_guarded_close_np(int fd, const uint64_t* guardid)
{
	if (!guardid)
		return -EFAULT;
	long open_r = xsim_fd_is_open(fd);
	if (open_r < 0)
		return open_r;
	long rr = xsim_fdguard_remove_guarded(fd, *guardid);
	if (rr < 0)
		return rr;
	return xsim_close_fd_bypass_user_guard(fd);
}
/* XSIM_FDGUARD_CLOSE_END */
