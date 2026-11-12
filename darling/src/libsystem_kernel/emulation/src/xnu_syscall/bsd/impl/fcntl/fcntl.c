#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>

#include <sys/errno.h>
#include <sys/fcntl.h>

#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/fdpath.h>

#ifndef O_NOFOLLOW
#   define O_NOFOLLOW 0x0100
#endif
#ifndef O_DIRECTORY
#   define O_DIRECTORY 0x100000
#endif
#ifndef MAXPATHLEN
#	define MAXPATHLEN 1024
#endif

#ifndef __NR_faccessat2
#	define __NR_faccessat2 439
#endif
#define LINUX_AT_EACCESS 0x200
#define LINUX_W_OK 2
#define LINUX_S_IFMT   0170000
#define LINUX_S_IFSOCK 0140000
#define LINUX_S_IFIFO  0010000

int oflags_bsd_to_linux(int flags);
int oflags_linux_to_bsd(int flags);

extern int sprintf(char *str, const char *format, ...);
long sys_readlink(const char* path, char* buf, unsigned long bsize);

extern void kqueue_dup(int oldfd, int newfd);

static short int flock_type_linux_to_bsd(short int linux) {
	switch (linux) {
		case LINUX_F_RDLCK: return F_RDLCK;
		case LINUX_F_WRLCK: return F_WRLCK;
		case LINUX_F_UNLCK: return F_UNLCK;
		default:            return -1;
	};
};

static short int flock_type_bsd_to_linux(short int bsd) {
	switch (bsd) {
		case F_RDLCK: return LINUX_F_RDLCK;
		case F_WRLCK: return LINUX_F_WRLCK;
		case F_UNLCK: return LINUX_F_UNLCK;
		default:      return -1;
	};
};

static int cmd_bsd_to_linux(int bsd) {
	switch (bsd) {
		case F_DUPFD:  return LINUX_F_DUPFD;
		case F_GETFD:  return LINUX_F_GETFD;
		case F_SETFD:  return LINUX_F_SETFD;
		case F_GETFL:  return LINUX_F_GETFL;
		case F_SETFL:  return LINUX_F_SETFL;
		case F_GETOWN: return LINUX_F_GETOWN;
		case F_SETOWN: return LINUX_F_SETOWN;
		case F_SETLK:  return LINUX_F_SETLK;
		case F_SETLKW: return LINUX_F_SETLKW;
		case F_GETLK:  return LINUX_F_GETLK;
		case F_DUPFD_CLOEXEC: return LINUX_F_DUPFD_CLOEXEC;
		default:       return -1;
	};
};

// F_GETPROTECTIONCLASS / F_SETPROTECTIONCLASS
// (xnu-12377.1.9 bsd/kern/kern_descrip.c:4370-4444).
// Linux filesystems have no data-protection classes, so a valid request is
// answered ENOTSUP, as XNU does when the filesystem does not support
// va_dataprotect_class. The descriptor checks come first, as in XNU.
static long fcntl_protection_class(int fd, int cmd)
{
	struct linux_stat st;
	unsigned int type;
	long ret;

	ret = LINUX_SYSCALL(__NR_fstat, fd, &st);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	// Only vnodes have a protection class (EBADF otherwise). Sockets and
	// typeless anonymous inodes are not vnodes. Named FIFOs are vnodes;
	// anonymous pipes are not, and Linux shows them as "pipe:[inode]".
	type = st.st_mode & LINUX_S_IFMT;
	if (type == LINUX_S_IFSOCK || type == 0)
		return -EBADF;
	if (type == LINUX_S_IFIFO)
	{
		char path[64], target[64];

		__simple_snprintf(path, sizeof(path), "/proc/self/fd/%u", (unsigned int) fd);
		ret = LINUX_SYSCALL(__NR_readlink, path, target, sizeof(target));
		if (ret < 0)
			return -ENOTSUP;
		if (ret >= 6 && target[0] == 'p' && target[1] == 'i' && target[2] == 'p'
				&& target[3] == 'e' && target[4] == ':' && target[5] == '[')
			return -EBADF;
	}

	if (cmd == F_SETPROTECTIONCLASS)
	{
		// XNU requires write access to the vnode, whatever the open mode
		// (EBADF otherwise). Ask Linux with the effective identity.
		ret = LINUX_SYSCALL(__NR_faccessat2, fd, "", LINUX_W_OK,
				LINUX_AT_EMPTY_PATH | LINUX_AT_EACCESS);
		if (ret == -LINUX_ENOSYS)
			return -ENOTSUP;
		if (ret < 0)
			return -EBADF;
	}

	return -ENOTSUP;
}

long sys_fcntl(int fd, int cmd, long arg)
{
	CANCELATION_POINT();
	return sys_fcntl_nocancel(fd, cmd, arg);
}

long sys_fcntl_nocancel(int fd, int cmd, long arg)
{
	int ret, linux_cmd = cmd_bsd_to_linux(cmd);
	long original_arg = arg;

	switch (cmd)
	{
		case F_CHECK_LV:
			return 0;
		case F_SETFD:
			if (arg & ~FD_CLOEXEC)
				return -EINVAL;
			break;
		case F_SETFL:
			arg = oflags_bsd_to_linux(arg);
			break;
		case F_GETPATH:
		{
			ret = fdpath(fd, arg, MAXPATHLEN);
			if (ret < 0)
				return errno_linux_to_bsd(ret);

			return 0;
		}
		case F_SETLK:
		case F_SETLKW:
		case F_GETLK: {
			struct bsd_flock* bsd_struct = arg;
			struct linux_flock* linux_struct = __builtin_alloca(sizeof(struct linux_flock));
			linux_struct->l_type = flock_type_bsd_to_linux(bsd_struct->l_type);
			linux_struct->l_whence = bsd_struct->l_whence;
			linux_struct->l_start = bsd_struct->l_start;
			linux_struct->l_len = bsd_struct->l_len;
			linux_struct->l_pid = bsd_struct->l_pid;
			arg = linux_struct;
		} break;
		case F_FULLFSYNC: {
			ret = LINUX_SYSCALL1(__NR_fsync, fd);
			if (ret < 0)
				ret = errno_linux_to_bsd(ret);
			return 0;
		};
		case F_GETPROTECTIONCLASS:
		case F_SETPROTECTIONCLASS:
			return fcntl_protection_class(fd, cmd);
		// TODO: implement remaining commands
		default:
			if (linux_cmd == -1)
				return -EINVAL;
	}

#ifdef __NR_fcntl64
	ret = LINUX_SYSCALL(__NR_fcntl64, fd, linux_cmd, arg);
#else
	ret = LINUX_SYSCALL(__NR_fcntl, fd, linux_cmd, arg);
#endif
	if (ret < 0)
	{
		ret = errno_linux_to_bsd(ret);
		return ret;
	}

	switch (cmd)
	{
		case F_GETFL:
			ret = oflags_linux_to_bsd(ret);
			break;
		case F_SETLK:
		case F_SETLKW:
		case F_GETLK: {
			struct bsd_flock* bsd_struct = original_arg;
			struct linux_flock* linux_struct = arg;
			bsd_struct->l_type = flock_type_linux_to_bsd(linux_struct->l_type);
			bsd_struct->l_whence = linux_struct->l_whence;
			bsd_struct->l_start = linux_struct->l_start;
			bsd_struct->l_len = linux_struct->l_len;
			bsd_struct->l_pid = linux_struct->l_pid;
		} break;
		case F_DUPFD:
		case F_DUPFD_CLOEXEC:
			kqueue_dup(fd, ret);
			break;
	}

	return ret;
}
