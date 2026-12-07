#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fsetxattr.h>

#include "xattr_user.h"

long sys_fsetxattr(int fd, const char* name, const void* value,
		unsigned long size, unsigned int pos, int options)
{
	int ret;
	int flags;
	char prefixed[XSIM_XATTR_NAME_BUF];

	if (pos != 0)
		return -ERANGE;

	ret = xsim_xattr_prefix_name(name, prefixed, sizeof(prefixed));
	if (ret < 0)
		return ret;

	flags = xsim_xattr_linux_flags(options);
	ret = LINUX_SYSCALL(__NR_fsetxattr, fd, prefixed, value, size, flags);

	if (ret < 0)
		return xsim_xattr_errno(ret);

	return ret;
}
