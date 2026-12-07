#include <sys/errno.h>
#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

extern char *strcpy(char *dest, const char *src);
extern int do_linux_fchmodat(int fd, const char* path, int mode, int flag);

#define ATTR_BIT_MAP_COUNT 5

#define ATTR_CMN_CRTIME 0x200
#define ATTR_CMN_MODTIME 0x400
#define ATTR_CMN_CHGTIME 0x800
#define ATTR_CMN_ACCTIME 0x1000
#define ATTR_CMN_FNDRINFO 0x4000
#define ATTR_CMN_ACCESSMASK 0x20000

#define COMMON_SUPPORTED (ATTR_CMN_MODTIME|ATTR_CMN_ACCTIME|ATTR_CMN_FNDRINFO|ATTR_CMN_ACCESSMASK)
// Birth time is accepted and ignored, as XNU does when the filesystem cannot
// store it (bsd/vfs/kpi_vfs.c vnode_setattr, vnode_setattr_fallback).
#define COMMON_ACCEPTED (COMMON_SUPPORTED|ATTR_CMN_CRTIME)
// Common attributes Darwin allows setattrlist to set (bsd/sys/attr.h).
#define ATTR_CMN_SETMASK 0x51C7FF00
#define VOLUME_SUPPORTED 0
#define DIR_SUPPORTED 0
#define FILE_SUPPORTED 0
#define FORK_SUPPORTED 0

#define FSOPT_NOFOLLOW 1

#define LINUX_UTIME_OMIT	((1l << 30) - 2l)

struct timespec
{
	long tv_sec;
	long tv_nsec;
};

long
FUNC_NAME(int fd,

#if HAS_PATH
const char* path,
#endif

struct xnu_attrlist* alist, void *attributeBuffer, __SIZE_TYPE__ bufferSize, unsigned long options)
{
	int rv;
	char* next;
	int linux_at_flag = 0;

	if (options & FSOPT_NOFOLLOW)
		linux_at_flag |= LINUX_AT_SYMLINK_NOFOLLOW;

	if (!alist)
		return -EFAULT;

#if HAS_PATH
	if (!path)
		return -EFAULT;

	struct vchroot_expand_args vc;
	vc.flags = (options & FSOPT_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = atfd(fd);

	strcpy(vc.path, path);
	rv = vchroot_expand(&vc);
	
	if (rv < 0)
		return rv;
#endif

	if (alist->bitmapcount < ATTR_BIT_MAP_COUNT)
		return -EINVAL;

	// Attributes that can never be set are invalid (XNU vfs_attrlist.c
	// setattrlist_internal).
	if ((alist->commonattr & ATTR_CMN_SETMASK) != alist->commonattr)
		return -EINVAL;
	if ((alist->volattr & VOLUME_SUPPORTED) != alist->volattr)
		return -EINVAL;
	if ((alist->dirattr & DIR_SUPPORTED) != alist->dirattr)
		return -EINVAL;
	if ((alist->fileattr & FILE_SUPPORTED) != alist->fileattr)
		return -EINVAL;
	if ((alist->forkattr & FORK_SUPPORTED) != alist->forkattr)
		return -EINVAL;

	// Settable common attributes this backend cannot store (extended
	// security, owner, flags, ...) are unsupported, not invalid.
	if ((alist->commonattr & COMMON_ACCEPTED) != alist->commonattr)
		return -ENOTSUP;

	// The buffer must hold every value we unpack below; XNU fails a short
	// buffer with EINVAL (vfs_attrlist.c attrlist_unpack_fixed).
	{
		__SIZE_TYPE__ needed = 0;

		if (alist->commonattr & ATTR_CMN_CRTIME)
			needed += sizeof(struct timespec);
		if (alist->commonattr & ATTR_CMN_MODTIME)
			needed += sizeof(struct timespec);
		if (alist->commonattr & ATTR_CMN_ACCTIME)
			needed += sizeof(struct timespec);
		if (alist->commonattr & ATTR_CMN_FNDRINFO)
			needed += 32;
		if (alist->commonattr & ATTR_CMN_ACCESSMASK)
			needed += sizeof(int);

		if (bufferSize < needed)
			return -EINVAL;
	}

	next = (char*) attributeBuffer;

	if (alist->commonattr & ATTR_CMN_CRTIME)
	{
		struct timespec* ts = (struct timespec*) next;
		next += sizeof(struct timespec);
	}
    if (alist->commonattr & ATTR_CMN_MODTIME)
	{
		struct timespec* ts = (struct timespec*) next;
		struct timespec times[2] = {
			{ LINUX_UTIME_OMIT, LINUX_UTIME_OMIT },
			*ts
		};
#if HAS_PATH
		rv = LINUX_SYSCALL(__NR_utimensat, LINUX_AT_FDCWD, vc.path, times, linux_at_flag);
#else
		rv = LINUX_SYSCALL(__NR_utimensat, fd, 0, times, linux_at_flag);
#endif
		if (rv < 0)
			return errno_linux_to_bsd(rv);
		next += sizeof(struct timespec);
	}
	if (alist->commonattr & ATTR_CMN_CHGTIME)
	{
		struct timespec* ts = (struct timespec*) next;
		next += sizeof(struct timespec);
	}
	if (alist->commonattr & ATTR_CMN_ACCTIME)
	{
		struct timespec* ts = (struct timespec*) next;
		struct timespec times[2] = {
			*ts,
			{ LINUX_UTIME_OMIT, LINUX_UTIME_OMIT }
		};
#if HAS_PATH
		rv = LINUX_SYSCALL(__NR_utimensat, LINUX_AT_FDCWD, vc.path, times, linux_at_flag);
#else
		rv = LINUX_SYSCALL(__NR_utimensat, fd, 0, times, linux_at_flag);
#endif
		if (rv < 0)
			return errno_linux_to_bsd(rv);
		next += sizeof(struct timespec);
	}
	if (alist->commonattr & ATTR_CMN_FNDRINFO)
	{
		const unsigned char* fi = (const unsigned char*) next;
		int all_zero = 1;
		for (int i = 0; i < 32; ++i) {
			if (fi[i] != 0) {
				all_zero = 0;
				break;
			}
		}
		if (all_zero) {
#if HAS_PATH
			rv = LINUX_SYSCALL((options & FSOPT_NOFOLLOW) ? __NR_lremovexattr : __NR_removexattr,
					vc.path, "user.com.apple.FinderInfo");
#else
			rv = LINUX_SYSCALL(__NR_fremovexattr, fd, "user.com.apple.FinderInfo");
#endif
			if (rv == -LINUX_ENODATA)
				rv = 0;
		} else {
#if HAS_PATH
			rv = LINUX_SYSCALL((options & FSOPT_NOFOLLOW) ? __NR_lsetxattr : __NR_setxattr,
					vc.path, "user.com.apple.FinderInfo", fi, 32, 0);
#else
			rv = LINUX_SYSCALL(__NR_fsetxattr, fd, "user.com.apple.FinderInfo", fi, 32, 0);
#endif
		}
		if (rv < 0)
			return errno_linux_to_bsd(rv);
		next += 32;
	}
    if (alist->commonattr & ATTR_CMN_ACCESSMASK)
	{
		int perms = *((int*) next);
#if HAS_PATH
		rv = do_linux_fchmodat(LINUX_AT_FDCWD, vc.path, perms, linux_at_flag);
#else
		rv = LINUX_SYSCALL(__NR_fchmod, fd, perms);
#endif
		if (rv < 0)
			return errno_linux_to_bsd(rv);
		next += 4;
	}

	return 0;
}
