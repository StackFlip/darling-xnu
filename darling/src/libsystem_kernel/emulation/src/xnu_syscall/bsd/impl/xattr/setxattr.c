#include <darling/emulation/xnu_syscall/bsd/impl/xattr/setxattr.h>

#define XSIM_XATTR_NEEDS_VCHROOT 1
#include "xattr_user.h"

long sys_setxattr(const char* path, const char* name, const void* value,
		unsigned long size, unsigned int pos, int options)
{
	int ret;
	int flags;
	char prefixed[XSIM_XATTR_NAME_BUF];
	struct vchroot_expand_args vc;

	if (pos != 0)
		return -ERANGE;

	ret = xsim_xattr_prefix_name(name, prefixed, sizeof(prefixed));
	if (ret < 0)
		return ret;

	ret = xsim_xattr_expand_path(path, options, &vc);
	if (ret < 0)
		return ret;

	flags = xsim_xattr_linux_flags(options);
	if (options & XATTR_NOFOLLOW)
		ret = LINUX_SYSCALL(__NR_lsetxattr, vc.path, prefixed, value, size, flags);
	else
		ret = LINUX_SYSCALL(__NR_setxattr, vc.path, prefixed, value, size, flags);

	if (ret < 0)
		return xsim_xattr_errno(ret);

	return ret;
}
