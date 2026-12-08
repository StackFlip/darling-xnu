#include <sys/errno.h>
#include <stddef.h>
#include <stdint.h>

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
#define ATTR_CMN_OWNERID 0x8000
#define ATTR_CMN_GRPID 0x10000
#define ATTR_CMN_ACCESSMASK 0x20000
#define ATTR_CMN_FLAGS 0x40000
#define ATTR_CMN_EXTENDED_SECURITY 0x400000

#define KAUTH_FILESEC_MAGIC 0x012cc16dU
#define KAUTH_FILESEC_NOACL 0xffffffffU
#define KAUTH_ACL_MAX_ENTRIES 128U
#define KAUTH_FILESEC_HEADER_SIZE 44U
#define KAUTH_ACE_SIZE 24U

// Advisory user BSD flags representable in extended attributes without Linux root enforcement.
#define XSIM_BSD_FLAGS_ADVISORY (0x00000001U | 0x00000008U | 0x00008000U)

#define COMMON_SUPPORTED \
	(ATTR_CMN_MODTIME | ATTR_CMN_ACCTIME | ATTR_CMN_FNDRINFO | \
	 ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK | \
	 ATTR_CMN_FLAGS | ATTR_CMN_EXTENDED_SECURITY)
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

struct xnu_attrreference_set
{
	int32_t attr_dataoffset;
	uint32_t attr_length;
};

static uint32_t xsim_read_u32(const void *p)
{
	const unsigned char *b = (const unsigned char *) p;
	return (uint32_t) b[0] | ((uint32_t) b[1] << 8) | ((uint32_t) b[2] << 16) | ((uint32_t) b[3] << 24);
}

static int32_t xsim_read_i32(const void *p)
{
	return (int32_t) xsim_read_u32(p);
}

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
	const unsigned char *sec_blob = NULL;
	uint32_t sec_len = 0;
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
		if (alist->commonattr & ATTR_CMN_OWNERID)
			needed += sizeof(int32_t);
		if (alist->commonattr & ATTR_CMN_GRPID)
			needed += sizeof(int32_t);
		if (alist->commonattr & ATTR_CMN_ACCESSMASK)
			needed += sizeof(int32_t);
		if (alist->commonattr & ATTR_CMN_FLAGS)
			needed += sizeof(uint32_t);
		if (alist->commonattr & ATTR_CMN_EXTENDED_SECURITY)
			needed += sizeof(struct xnu_attrreference_set);

		if (bufferSize < needed)
			return -EINVAL;

		// Pre-validate flags and extended-security payloads before mutating anything on disk.
		const char *scan = (const char*) attributeBuffer;
		if (alist->commonattr & ATTR_CMN_CRTIME)
			scan += sizeof(struct timespec);
		if (alist->commonattr & ATTR_CMN_MODTIME)
			scan += sizeof(struct timespec);
		if (alist->commonattr & ATTR_CMN_ACCTIME)
			scan += sizeof(struct timespec);
		if (alist->commonattr & ATTR_CMN_FNDRINFO)
			scan += 32;
		if (alist->commonattr & ATTR_CMN_OWNERID)
			scan += sizeof(int32_t);
		if (alist->commonattr & ATTR_CMN_GRPID)
			scan += sizeof(int32_t);
		if (alist->commonattr & ATTR_CMN_ACCESSMASK)
			scan += sizeof(int32_t);
		if (alist->commonattr & ATTR_CMN_FLAGS) {
			uint32_t req_flags = xsim_read_u32(scan);
			if (req_flags != 0 && (req_flags & ~XSIM_BSD_FLAGS_ADVISORY) != 0)
				return -ENOTSUP;
			scan += sizeof(uint32_t);
		}
		if (alist->commonattr & ATTR_CMN_EXTENDED_SECURITY) {
			int32_t dataoff = xsim_read_i32(scan);
			uint32_t length = xsim_read_u32(scan + 4);
			__SIZE_TYPE__ ref_off = (__SIZE_TYPE__)(scan - (const char*) attributeBuffer);
			if (dataoff < 0 || (__SIZE_TYPE__) dataoff > bufferSize - ref_off)
				return -EINVAL;
			__SIZE_TYPE__ sec_pos = ref_off + (__SIZE_TYPE__) dataoff;
			if (length < KAUTH_FILESEC_HEADER_SIZE || length > bufferSize - sec_pos)
				return -EINVAL;
			sec_blob = (const unsigned char*) attributeBuffer + sec_pos;
			sec_len = length;
			uint32_t magic = xsim_read_u32(sec_blob);
			uint32_t entrycount = xsim_read_u32(sec_blob + 36);
			if (magic != KAUTH_FILESEC_MAGIC)
				return -EINVAL;
			if (entrycount == KAUTH_FILESEC_NOACL) {
				if (length != KAUTH_FILESEC_HEADER_SIZE)
					return -EINVAL;
			} else if (entrycount <= KAUTH_ACL_MAX_ENTRIES &&
					length == KAUTH_FILESEC_HEADER_SIZE + entrycount * KAUTH_ACE_SIZE) {
				return -ENOTSUP;
			} else {
				return -EINVAL;
			}
			scan += sizeof(struct xnu_attrreference_set);
		}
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
	if (alist->commonattr & (ATTR_CMN_OWNERID | ATTR_CMN_GRPID))
	{
		int owner_uid = -1;
		int owner_gid = -1;
		if (alist->commonattr & ATTR_CMN_OWNERID) {
			owner_uid = (int) xsim_read_i32(next);
			next += sizeof(int32_t);
		}
		if (alist->commonattr & ATTR_CMN_GRPID) {
			owner_gid = (int) xsim_read_i32(next);
			next += sizeof(int32_t);
		}
#if HAS_PATH
		rv = LINUX_SYSCALL(__NR_fchownat, LINUX_AT_FDCWD, vc.path, owner_uid, owner_gid, linux_at_flag);
#else
#ifdef __NR_fchown32
		rv = LINUX_SYSCALL(__NR_fchown32, fd, owner_uid, owner_gid);
#else
		rv = LINUX_SYSCALL(__NR_fchown, fd, owner_uid, owner_gid);
#endif
#endif
		if (rv < 0)
			return errno_linux_to_bsd(rv);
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
	if (alist->commonattr & ATTR_CMN_FLAGS)
	{
		uint32_t flags = xsim_read_u32(next);
		if (flags == 0) {
#if HAS_PATH
			rv = LINUX_SYSCALL((options & FSOPT_NOFOLLOW) ? __NR_lremovexattr : __NR_removexattr,
					vc.path, "user.com.apple.bsd.flags");
#else
			rv = LINUX_SYSCALL(__NR_fremovexattr, fd, "user.com.apple.bsd.flags");
#endif
			if (rv == -LINUX_ENODATA)
				rv = 0;
		} else {
			unsigned char flags_buf[4] = {
				(unsigned char) (flags & 0xffU),
				(unsigned char) ((flags >> 8) & 0xffU),
				(unsigned char) ((flags >> 16) & 0xffU),
				(unsigned char) ((flags >> 24) & 0xffU),
			};
#if HAS_PATH
			rv = LINUX_SYSCALL((options & FSOPT_NOFOLLOW) ? __NR_lsetxattr : __NR_setxattr,
					vc.path, "user.com.apple.bsd.flags", flags_buf, 4, 0);
#else
			rv = LINUX_SYSCALL(__NR_fsetxattr, fd, "user.com.apple.bsd.flags", flags_buf, 4, 0);
#endif
		}
		if (rv < 0)
			return errno_linux_to_bsd(rv);
		next += sizeof(uint32_t);
	}
	if (alist->commonattr & ATTR_CMN_EXTENDED_SECURITY)
	{
		int null_guids = 1;
		for (size_t i = 4; i < 36; ++i) {
			if (sec_blob[i] != 0) {
				null_guids = 0;
				break;
			}
		}
		if (null_guids) {
#if HAS_PATH
			rv = LINUX_SYSCALL((options & FSOPT_NOFOLLOW) ? __NR_lremovexattr : __NR_removexattr,
					vc.path, "user.com.apple.system.Security");
#else
			rv = LINUX_SYSCALL(__NR_fremovexattr, fd, "user.com.apple.system.Security");
#endif
			if (rv == -LINUX_ENODATA)
				rv = 0;
		} else {
#if HAS_PATH
			rv = LINUX_SYSCALL((options & FSOPT_NOFOLLOW) ? __NR_lsetxattr : __NR_setxattr,
					vc.path, "user.com.apple.system.Security", sec_blob, sec_len, 0);
#else
			rv = LINUX_SYSCALL(__NR_fsetxattr, fd, "user.com.apple.system.Security", sec_blob, sec_len, 0);
#endif
		}
		if (rv < 0)
			return errno_linux_to_bsd(rv);
		next += sizeof(struct xnu_attrreference_set);
	}

	return 0;
}
