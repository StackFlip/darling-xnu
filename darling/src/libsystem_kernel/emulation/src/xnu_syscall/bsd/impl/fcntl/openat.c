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
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>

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
	return sys_openat_nocancel(fd, filename, flags, mode);
}

long sys_openat_nocancel(int fd, const char* filename, int flags, unsigned int mode)
{
	int ret, linux_flags;
	if (!filename)
		return -EFAULT;

	linux_flags = oflags_bsd_to_linux(flags);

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
		return ret;
	}

	struct vchroot_expand_args vc;
	vc.flags = (flags & BSD_O_SYMLINK || flags & BSD_O_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = atfd(fd);

	strcpy(vc.path, filename);
	ret = vchroot_expand(&vc);
	if (ret < 0) {
		return errno_linux_to_bsd(ret);
	}

	// XNU vfs_vnops.c:444,570 and vfs_subr.c:8358-8367: O_SYMLINK disables
	// following a trailing symlink while opening non-symlinks (directories,
	// regular files) as normal readable/writable descriptors. On Linux,
	// try without O_PATH first (keeping O_NOFOLLOW) so getdents64,
	// getattrlistbulk, lseek, and fgetxattr work; only fall back to
	// O_PATH|O_NOFOLLOW when openat fails with -LINUX_ELOOP on a trailing
	// symlink (and neither O_NOFOLLOW nor O_DIRECTORY was requested).
	if (flags & BSD_O_SYMLINK) {
		ret = LINUX_SYSCALL(__NR_openat, vc.dfd, vc.path, linux_flags & ~LINUX_O_PATH, mode);
		if (ret == -LINUX_ELOOP && !(flags & BSD_O_NOFOLLOW) && !(flags & BSD_O_DIRECTORY)) {
			ret = LINUX_SYSCALL(__NR_openat, vc.dfd, vc.path, linux_flags, mode);
		}
	} else {
		ret = LINUX_SYSCALL(__NR_openat, vc.dfd, vc.path, linux_flags, mode);
	}
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
#ifndef VARIANT_DYLD
	else if ((flags & BSD_O_CREAT) && (flags & BSD_O_EXCL)) {
		extern unsigned int mach_task_self_;
		extern long xsim_sys_geteuid(void);
		extern long xsim_sys_getegid(void);
		if (mach_task_self_) {
			long euid = xsim_sys_geteuid();
			long egid = xsim_sys_getegid();
			if (euid >= 0 && egid >= 0 && (euid != 0 || egid != 0)) {
				/* Respect Linux fs.protected_regular=2: never fchown newly created
				 * files inside sticky directories owned by another uid (such as
				 * /tmp or /private/var/tmp 01777 0:0), which would otherwise break
				 * subsequent O_CREAT opens by uid 0 with EACCES. */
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
				    && (!(pst.mode & 01000) || pst.uid == (unsigned int)euid)) {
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

	return ret;
}
