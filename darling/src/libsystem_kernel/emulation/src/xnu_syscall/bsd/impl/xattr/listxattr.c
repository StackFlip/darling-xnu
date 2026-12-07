#include <darling/emulation/xnu_syscall/bsd/impl/xattr/listxattr.h>

#define XSIM_XATTR_NEEDS_VCHROOT 1
#include "xattr_user.h"

long sys_listxattr(const char* path, char* namebuf, unsigned long size, int options)
{
	int ret;
	int nr;
	struct vchroot_expand_args vc;

	ret = xsim_xattr_expand_path(path, options, &vc);
	if (ret < 0)
		return ret;

	nr = (options & XATTR_NOFOLLOW) ? __NR_llistxattr : __NR_listxattr;
	return xsim_xattr_fetch_and_filter(nr, (long)vc.path, namebuf, size);
}
