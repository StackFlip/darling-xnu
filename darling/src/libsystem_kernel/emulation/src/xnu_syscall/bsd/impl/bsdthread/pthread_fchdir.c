#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_fchdir.h>

#include <stddef.h>
#include <sys/fcntl.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/guarded/table.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

/* XSIM_PTHREAD_FCHDIR_BEGIN */
long sys_pthread_fchdir(int newfd)
{
	int dupfd;

	if (newfd == -1) {
		dupfd = LINUX_AT_FDCWD; // return to per-process wd
	} else {
		if (newfd < 0 || guard_table_check(newfd, guard_flag_prevent_close))
			return -EBADF;
#ifdef __NR_fcntl64
		long r = LINUX_SYSCALL(__NR_fcntl64, newfd, LINUX_F_DUPFD_CLOEXEC, 0);
#else
		long r = LINUX_SYSCALL(__NR_fcntl, newfd, LINUX_F_DUPFD_CLOEXEC, 0);
#endif
		if (r < 0)
			return errno_linux_to_bsd((int)r);
		dupfd = (int)r;
	}

	// the new directory is in place before the old one goes away
	int oldfd = get_perthread_wd();
	set_perthread_wd(dupfd);
	if (oldfd != LINUX_AT_FDCWD && oldfd != dupfd)
		close_internal(oldfd);
	return 0;
}
/* XSIM_PTHREAD_FCHDIR_END */
