#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fgetxattr.h>

#include "xattr_user.h"

long sys_fgetxattr(int fd, const char* name, char* value,
		unsigned long size, unsigned int pos, int options)
{
	int ret;
	char prefixed[XSIM_XATTR_NAME_BUF];

	(void)options;
	if (pos != 0)
		return -ERANGE;

	ret = xsim_xattr_prefix_name(name, prefixed, sizeof(prefixed));
	if (ret < 0)
		return ret;

	ret = LINUX_SYSCALL(__NR_fgetxattr, fd, prefixed, value, size);

	if (ret < 0)
		return xsim_xattr_errno(ret);

	return ret;
}
