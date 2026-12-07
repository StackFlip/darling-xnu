#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fremovexattr.h>

#include "xattr_user.h"

long sys_fremovexattr(int fd, const char* name, int options)
{
	int ret;
	char prefixed[XSIM_XATTR_NAME_BUF];

	(void)options;
	ret = xsim_xattr_prefix_name(name, prefixed, sizeof(prefixed));
	if (ret < 0)
		return ret;

	ret = LINUX_SYSCALL(__NR_fremovexattr, fd, prefixed);

	if (ret < 0)
		return xsim_xattr_errno(ret);

	return ret;
}
