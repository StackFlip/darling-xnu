#include <darling/emulation/xnu_syscall/bsd/impl/xattr/removexattr.h>

#define XSIM_XATTR_NEEDS_VCHROOT 1
#include "xattr_user.h"

long sys_removexattr(const char* path, const char* name, int options)
{
	int ret;
	char prefixed[XSIM_XATTR_NAME_BUF];
	struct vchroot_expand_args vc;

	ret = xsim_xattr_prefix_name(name, prefixed, sizeof(prefixed));
	if (ret < 0)
		return ret;

	ret = xsim_xattr_expand_path(path, options, &vc);
	if (ret < 0)
		return ret;

	if (options & XATTR_NOFOLLOW)
		ret = LINUX_SYSCALL(__NR_lremovexattr, vc.path, prefixed);
	else
		ret = LINUX_SYSCALL(__NR_removexattr, vc.path, prefixed);

	if (ret < 0)
		return xsim_xattr_errno(ret);

	return ret;
}
