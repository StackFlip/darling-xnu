#ifndef DARLING_XATTR_USER_H
#define DARLING_XATTR_USER_H

#ifndef XSIM_XATTR_HOST_TEST
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/xattr/getxattr.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#ifdef XSIM_XATTR_NEEDS_VCHROOT
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#endif
#endif

#ifndef XATTR_NOFOLLOW
#define XATTR_NOFOLLOW 0x0001
#endif
#ifndef XATTR_CREATE
#define XATTR_CREATE 0x0002
#endif
#ifndef XATTR_REPLACE
#define XATTR_REPLACE 0x0004
#endif

#define XSIM_LINUX_XATTR_CREATE 1
#define XSIM_LINUX_XATTR_REPLACE 2
#define XSIM_LINUX_PROT_RW 0x3
#define XSIM_LINUX_MAP_PRIV_ANON 0x22
#define XSIM_XATTR_USER_PREFIX "user."
#define XSIM_XATTR_USER_PREFIX_LEN 5
#define XSIM_XATTR_NAME_BUF 264
#define XSIM_XATTR_STACK_LIST_BUF 4096
#define XSIM_XATTR_MAX_LIST_BUF 65536

static inline int xsim_xattr_errno(int err)
{
	if (err == -LINUX_ENODATA)
		return -ENOATTR;
	return errno_linux_to_bsd(err);
}

static inline int xsim_xattr_linux_flags(int options)
{
	int flags = 0;
	if (options & XATTR_CREATE)
		flags |= XSIM_LINUX_XATTR_CREATE;
	if (options & XATTR_REPLACE)
		flags |= XSIM_LINUX_XATTR_REPLACE;
	return flags;
}

static inline int xsim_xattr_prefix_name(const char* name, char* out, unsigned long cap)
{
	unsigned long len = 0;

	if (!name)
		return -EFAULT;
	if (!name[0])
		return -EINVAL;
	if (!out || cap <= (unsigned long)(XSIM_XATTR_USER_PREFIX_LEN + 1))
		return -ENAMETOOLONG;

	for (unsigned long i = 0; i < XSIM_XATTR_USER_PREFIX_LEN; ++i)
		out[i] = XSIM_XATTR_USER_PREFIX[i];

	while (name[len] != '\0') {
		if ((unsigned long)XSIM_XATTR_USER_PREFIX_LEN + len + 1 >= cap)
			return -ENAMETOOLONG;
		out[XSIM_XATTR_USER_PREFIX_LEN + len] = name[len];
		++len;
	}
	out[XSIM_XATTR_USER_PREFIX_LEN + len] = '\0';
	return 0;
}

static inline int xsim_xattr_has_user_prefix(const char* name, unsigned long len)
{
	if (len <= XSIM_XATTR_USER_PREFIX_LEN)
		return 0;
	for (unsigned long i = 0; i < XSIM_XATTR_USER_PREFIX_LEN; ++i) {
		if (name[i] != XSIM_XATTR_USER_PREFIX[i])
			return 0;
	}
	return 1;
}

static inline long xsim_xattr_filter_user_list(
		const char* raw, long raw_len, char* namebuf, unsigned long size)
{
	unsigned long pos = 0;
	unsigned long needed = 0;
	unsigned long out_pos = 0;

	if (raw_len < 0)
		return xsim_xattr_errno((int)raw_len);
	if (raw_len == 0)
		return 0;

	while (pos < (unsigned long)raw_len) {
		unsigned long end = pos;
		while (end < (unsigned long)raw_len && raw[end] != '\0')
			++end;
		if (end >= (unsigned long)raw_len)
			break;
		unsigned long tok_len = end - pos;
		if (xsim_xattr_has_user_prefix(raw + pos, tok_len))
			needed += (tok_len - XSIM_XATTR_USER_PREFIX_LEN) + 1;
		pos = end + 1;
	}

	if (!namebuf || size == 0)
		return (long)needed;
	if (needed > size)
		return -ERANGE;

	pos = 0;
	while (pos < (unsigned long)raw_len) {
		unsigned long end = pos;
		while (end < (unsigned long)raw_len && raw[end] != '\0')
			++end;
		if (end >= (unsigned long)raw_len)
			break;
		unsigned long tok_len = end - pos;
		if (xsim_xattr_has_user_prefix(raw + pos, tok_len)) {
			for (unsigned long k = XSIM_XATTR_USER_PREFIX_LEN; k <= tok_len; ++k)
				namebuf[out_pos++] = raw[pos + k];
		}
		pos = end + 1;
	}
	return (long)out_pos;
}

#if !defined(XSIM_XATTR_HOST_TEST) && defined(XSIM_XATTR_NEEDS_VCHROOT)
static inline int xsim_xattr_expand_path(
		const char* path, int options, struct vchroot_expand_args* vc)
{
	unsigned long i = 0;

	if (!path)
		return -EFAULT;
	while (i < sizeof(vc->path) && path[i] != '\0') {
		vc->path[i] = path[i];
		++i;
	}
	if (i >= sizeof(vc->path))
		return -ENAMETOOLONG;
	vc->path[i] = '\0';

	vc->flags = (options & XATTR_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	vc->dfd = get_perthread_wd();

	int ret = vchroot_expand(vc);
	if (ret < 0)
		return xsim_xattr_errno(ret);
	return 0;
}
#endif

#ifndef XSIM_XATTR_HOST_TEST
static inline long xsim_xattr_fetch_and_filter(
		int nr, long arg0, char* namebuf, unsigned long size)
{
	char stack_buf[XSIM_XATTR_STACK_LIST_BUF];
	long raw_len = LINUX_SYSCALL(nr, arg0, stack_buf, sizeof(stack_buf));
	if (raw_len >= 0)
		return xsim_xattr_filter_user_list(stack_buf, raw_len, namebuf, size);
	if (raw_len != -LINUX_ERANGE)
		return xsim_xattr_errno((int)raw_len);

	for (int attempt = 0; attempt < 4; ++attempt) {
		long need = LINUX_SYSCALL(nr, arg0, (char*)0, 0);
		if (need < 0)
			return xsim_xattr_errno((int)need);
		if (need == 0)
			return 0;
		if ((unsigned long)need > (unsigned long)XSIM_XATTR_MAX_LIST_BUF)
			return -ERANGE;

		unsigned long cap = ((unsigned long)need + 4095UL) & ~4095UL;
		long mapped = LINUX_SYSCALL(__NR_mmap, 0, cap,
				XSIM_LINUX_PROT_RW, XSIM_LINUX_MAP_PRIV_ANON, -1, 0);
		if ((unsigned long)mapped > (unsigned long)-4096UL)
			return xsim_xattr_errno((int)mapped);

		char* heap_buf = (char*)(unsigned long)mapped;
		raw_len = LINUX_SYSCALL(nr, arg0, heap_buf, cap);
		long result = (raw_len >= 0)
			? xsim_xattr_filter_user_list(heap_buf, raw_len, namebuf, size)
			: raw_len;
		LINUX_SYSCALL(__NR_munmap, heap_buf, cap);
		if (raw_len >= 0)
			return result;
		if (raw_len != -LINUX_ERANGE)
			return xsim_xattr_errno((int)raw_len);
	}
	return -ERANGE;
}
#endif

#endif // DARLING_XATTR_USER_H
