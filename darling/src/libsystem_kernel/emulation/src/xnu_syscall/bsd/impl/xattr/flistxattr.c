#include <darling/emulation/xnu_syscall/bsd/impl/xattr/flistxattr.h>

#include <sys/stat.h>

#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/fdpath.h>
#include "xattr_user.h"

#ifdef __NR_fstat64
	#define STAT_CALL __NR_fstat64
#else
	#define STAT_CALL __NR_fstat
#endif

long sys_flistxattr(int fd, char* namebuf, unsigned long size, int options)
{
	int ret;
	struct linux_stat st;

	(void)options;
	ret = LINUX_SYSCALL(STAT_CALL, fd, &st);
	if (ret < 0)
		return xsim_xattr_errno(ret);

	if (S_ISLNK(st.st_mode)) {
		// for links, we need to use `llistxattr`
		// so translate the fd to a Linux path
		char buf[64] = {0};
		char path[4096] = {0};
		__simple_sprintf(buf, "/proc/self/fd/%d", fd);
		#if defined(__NR_readlink)
			ret = LINUX_SYSCALL(__NR_readlink, buf, path, sizeof(path) - 1);
		#else
			ret = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, buf, path, sizeof(path) - 1);
		#endif
		if (ret < 0)
			return xsim_xattr_errno(ret);
		path[ret] = '\0';
		return xsim_xattr_fetch_and_filter(__NR_llistxattr, (long)path, namebuf, size);
	}

	return xsim_xattr_fetch_and_filter(__NR_flistxattr, (long)fd, namebuf, size);
}
