#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>

#include <sys/fcntl.h>
#include <stdint.h>

#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>

#include <darlingserver/rpc.h>

#ifndef O_NOFOLLOW
#	define O_NOFOLLOW 0x0100
#endif
#ifndef O_CLOEXEC
#	define O_CLOEXEC 0x1000000
#endif
#ifndef O_DIRECTORY
#	define O_DIRECTORY 0x100000
#endif
#ifndef LINUX_O_PATH
#	define LINUX_O_PATH 0x200000
#endif

extern int strcmp(const char *s1, const char *s2);
extern char* strcpy(char* dst, const char* src);

long sys_openat(int fd, const char* filename, int flags, unsigned int mode)
{
	CANCELATION_POINT();
	return sys_openat_common(fd, filename, flags, mode, true);
}

long sys_openat_nocancel(int fd, const char* filename, int flags, unsigned int mode)
{
	return sys_openat_common(fd, filename, flags, mode, false);
}

static int host_file_stat(int fd, struct linux_stat* status)
{
#ifdef __NR_fstat64
	return LINUX_SYSCALL(__NR_fstat64, fd, status);
#else
	return LINUX_SYSCALL(__NR_fstat, fd, status);
#endif
}

long sys_openat_dprotected_np(int fd, const char* path, int flags, int protection_class,
                              int dpflags, int mode, int authfd)
{
	if (!(dpflags & O_DP_AUTHENTICATE)) {
		return sys_openat_nocancel(fd, path, flags, mode);
	}
	if ((flags & (O_CREAT | O_TRUNC)) || (flags & O_ACCMODE) != O_RDONLY) {
		return -EINVAL;
	}
	struct linux_stat reference;
	if (authfd != AUTH_OPEN_NOAUTHFD && host_file_stat(authfd, &reference) < 0) {
		return -EBADF;
	}

	int file = sys_openat_nocancel(fd, path, flags, 0);
	if (file < 0) {
		return file;
	}
	struct linux_stat opened;
	int result = host_file_stat(file, &opened);
	if (result < 0) {
		result = errno_linux_to_bsd(result);
	} else if (authfd != AUTH_OPEN_NOAUTHFD && opened.st_dev != reference.st_dev) {
		result = -EAUTH;
	}
	if (result < 0) {
		LINUX_SYSCALL(__NR_close, file);
		return result;
	}
	// Keep ordinary read-only opens working without a filesystem integrity backend.
	return file;
}

// O_SHLOCK and O_EXLOCK: open() returns with the file locked as by flock(), and truncates it only then.
// Without O_NONBLOCK it waits for the lock. Returns the descriptor, or an error after closing it.
static int lock_opened(int file, int flags, bool cancelable)
{
	int operation = (flags & BSD_O_EXLOCK) ? 2 /* LOCK_EX */ : 1 /* LOCK_SH */;
	if (flags & BSD_O_NONBLOCK)
		operation |= 4 /* LOCK_NB */;

	int result = LINUX_SYSCALL_C(cancelable, __NR_flock, file, operation);
	// Only regular files have a size to truncate; open() ignores O_TRUNC for the others.
	if (result >= 0 && (flags & BSD_O_TRUNC))
	{
		result = LINUX_SYSCALL(__NR_ftruncate, file, 0);
		if (result == -LINUX_EINVAL)
			result = 0;
	}
	if (result >= 0)
		return file;

	LINUX_SYSCALL(__NR_close, file);
	return result;
}

long sys_openat_common(int fd, const char* filename, int flags, unsigned int mode, bool cancelable)
{
	int ret, linux_flags;
	if (!filename)
		return -EFAULT;

	linux_flags = oflags_bsd_to_linux(flags);
	bool locked = flags & (BSD_O_SHLOCK | BSD_O_EXLOCK);
	if (locked)
		linux_flags &= ~LINUX_O_TRUNC;

	if (sizeof(void*) == 4)
	{
		linux_flags |= LINUX_O_LARGEFILE;
	}

	// XNU /dev/random behaves like Linux /dev/urandom
	if (strcmp(filename, "/dev/random") == 0)
		filename = "/dev/urandom";
	// Expected by launchd and CF
	else if (strcmp(filename, "/dev/autofs_nowait") == 0)
		filename = "/dev/null";
	else if (strcmp(filename, "/dev/console") == 0) {
		// redirect console output to darlingserver
		int err = dserver_rpc_console_open(&ret);
		if (err < 0) {
			__simple_printf("dserver_rpc_console_open failed internally: %d", err);
			__simple_abort();
		}
		if (err > 0) {
			ret = errno_linux_to_bsd(-err);
		}
		return nofile_limit_check_new(ret);
	}

	struct vchroot_expand_args vc;
	// O_EXCL together with O_CREAT never follows a final symbolic link: a dangling or live link
	// makes the call fail with EEXIST (POSIX open(2)) instead of creating or opening its target.
	// Resolving the link here would hide it from the kernel.
	bool exclusive_create = (flags & BSD_O_CREAT) && (flags & BSD_O_EXCL);
	vc.flags = (flags & BSD_O_SYMLINK || flags & BSD_O_NOFOLLOW || exclusive_create) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = atfd(fd);

	strcpy(vc.path, filename);
	ret = vchroot_expand(&vc);
	if (ret < 0) {
		return errno_linux_to_bsd(ret);
	}

	// /dev/bpfN has no Linux counterpart; it is emulated on packet sockets.
	int bpf_minor = bpf_device_minor(vc.path);
	if (bpf_minor >= 0)
		return bpf_device_open(bpf_minor, flags);

	// XNU vfs_vnops.c:444,570 and vfs_subr.c:8358-8367: O_SYMLINK disables
	// following a trailing symlink while opening non-symlinks (directories,
	// regular files) as normal readable/writable descriptors. On Linux,
	// try without O_PATH first (keeping O_NOFOLLOW) so getdents64,
	// getattrlistbulk, lseek, and fgetxattr work; only fall back to
	// O_PATH|O_NOFOLLOW when openat fails with -LINUX_ELOOP on a trailing
	// symlink (and neither O_NOFOLLOW nor O_DIRECTORY was requested).
	if (flags & BSD_O_SYMLINK) {
		ret = LINUX_SYSCALL_C(cancelable, __NR_openat, vc.dfd, vc.path, linux_flags & ~LINUX_O_PATH, mode);
		if (ret == -LINUX_ELOOP && !(flags & BSD_O_NOFOLLOW) && !(flags & BSD_O_DIRECTORY)) {
			ret = LINUX_SYSCALL_C(cancelable, __NR_openat, vc.dfd, vc.path, linux_flags, mode);
		}
	} else {
		ret = LINUX_SYSCALL_C(cancelable, __NR_openat, vc.dfd, vc.path, linux_flags, mode);
	}
	if (ret >= 0 && locked)
		ret = lock_opened(ret, flags, cancelable);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
#ifndef VARIANT_DYLD
	else if (exclusive_create) {
		extern unsigned int mach_task_self_;
		extern long xsim_sys_geteuid(void);
		extern long xsim_sys_getegid(void);
		if (mach_task_self_) {
			/* Narrow to non-sticky, non-world-writable, non-root directories owned by
			 * the caller's Darwin euid (e.g. var/db/lsd 0755 1000:1000), skipping /tmp,
			 * /private/var/tmp (01777 0:0), 0777 dirs, and root-owned service dirs. */
			char *slash = NULL;
			for (char *p = vc.path; *p; ++p) {
				if (*p == '/')
					slash = p;
			}
			while (slash && slash > vc.path && slash[-1] == '/')
				--slash;
			const char *parent = ".";
			if (slash == vc.path) {
				parent = "/";
			} else if (slash) {
				*slash = '\0';
				parent = vc.path;
			}
			struct {
				uint32_t mask, blocksize;
				uint64_t attributes;
				uint32_t links, uid, gid;
				uint16_t mode, spare;
				uint64_t rest[28];
			} pst = {0};
			_Static_assert(sizeof(pst) == 256, "Linux statx ABI");
			int st_rc = LINUX_SYSCALL(__NR_statx, vc.dfd, parent, 0, 0x0a, &pst);
			if (st_rc == 0 && (pst.mask & 0x0a) == 0x0a
			    && !(pst.mode & 01002) && pst.uid != 0) {
				long euid = xsim_sys_geteuid();
				long egid = xsim_sys_getegid();
				if (euid == (long)pst.uid && egid >= 0) {
#ifdef __NR_fchown32
					(void)LINUX_SYSCALL(__NR_fchown32, ret, (unsigned int)euid, (unsigned int)egid);
#else
					(void)LINUX_SYSCALL(__NR_fchown, ret, (unsigned int)euid, (unsigned int)egid);
#endif
				}
			}
		}
	}
#endif

	return nofile_limit_check_new(ret);
}
