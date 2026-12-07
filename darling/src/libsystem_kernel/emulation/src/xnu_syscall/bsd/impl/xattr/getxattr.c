#include <darling/emulation/xnu_syscall/bsd/impl/xattr/getxattr.h>

#define XSIM_XATTR_NEEDS_VCHROOT 1
#include "xattr_user.h"

long sys_getxattr(const char* path, const char* name, char* value,
		unsigned long size, unsigned int pos, int options)
{
	int ret;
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

	if (options & XATTR_NOFOLLOW)
		ret = LINUX_SYSCALL(__NR_lgetxattr, vc.path, prefixed, value, size);
	else
		ret = LINUX_SYSCALL(__NR_getxattr, vc.path, prefixed, value, size);

	if (ret < 0)
		return xsim_xattr_errno(ret);

	return ret;
}
