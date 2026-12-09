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
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/fdpath.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_open_np.h>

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

// Darwin open-file-description lock commands (sys/fcntl.h, PRIVATE).
#ifndef F_OFD_SETLK
#	define F_OFD_SETLK 90
#	define F_OFD_SETLKW 91
#	define F_OFD_GETLK 92
#	define F_OFD_SETLKWTIMEOUT 93
#endif
#ifndef SEEK_SET
#	define SEEK_SET 0
#	define SEEK_END 2
#endif
#define LINUX_F_OFD_GETLK 36
#define LINUX_F_OFD_SETLK 37
#define LINUX_F_OFD_SETLKW 38
#define LINUX_CLOCK_MONOTONIC 1
#define LINUX_TIMER_ABSTIME 1
#define NSEC_PER_SEC 1000000000L
#define OFD_RETRY_NSEC 1000000L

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

struct bsd_flocktimeout {
	struct bsd_flock fl;
	long tv_sec;
	long tv_nsec;
};

struct ofd_timespec {
	long tv_sec;
	long tv_nsec;
};

struct ofd_iovec {
	void* base;
	unsigned long length;
};

// Copy a lock structure from or to the caller through Linux's checked
// process memory calls, so that a bad pointer is EFAULT, as copyin/copyout
// make it on Darwin, instead of a crash in this library.
static long ofd_copy(void* local, long remote, unsigned long size, int to_caller)
{
	struct ofd_iovec ours = { local, size };
	struct ofd_iovec theirs = { (void*) remote, size };
	long pid = __darling_fast_getpid();
	long ret = LINUX_SYSCALL(to_caller ? __NR_process_vm_writev : __NR_process_vm_readv,
			pid, &ours, 1, &theirs, 1, 0);

	if (ret == (long) size)
		return 0;
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	return -EFAULT;
}

// F_OFD_SETLKWTIMEOUT. Linux has no timed lock, so try the real
// non-blocking OFD lock until a CLOCK_MONOTONIC deadline, sleeping at most
// 1 ms between conflicts. A zero timeout waits without limit, as XNU does
// for a zero relative timeout (bsd/kern/kern_lockf.c:763-820,
// bsd/kern/kern_synch.c:353-365). Returns a Linux error; the caller
// converts it (ETIMEDOUT becomes Darwin ETIMEDOUT).
static long ofd_timed_lock(int fd, struct linux_flock* lock, long sec, long nsec)
{
	struct ofd_timespec now, deadline, wake;
	long ret;

	if (sec < 0 || nsec < 0 || nsec >= NSEC_PER_SEC)
		return -LINUX_EINVAL;
	if (sec == 0 && nsec == 0)
		return LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_OFD_SETLKW, lock);

	ret = __linux_vdso_clock_gettime(LINUX_CLOCK_MONOTONIC, &now);
	if (ret < 0)
		return ret;
	if (sec > __LONG_MAX__ - now.tv_sec - 1)
		return -LINUX_EINVAL;

	deadline.tv_sec = now.tv_sec + sec;
	deadline.tv_nsec = now.tv_nsec + nsec;
	if (deadline.tv_nsec >= NSEC_PER_SEC)
	{
		deadline.tv_sec++;
		deadline.tv_nsec -= NSEC_PER_SEC;
	}

	for (;;)
	{
		ret = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_OFD_SETLK, lock);
		if (ret != -LINUX_EAGAIN && ret != -LINUX_EACCES)
			return ret;

		ret = __linux_vdso_clock_gettime(LINUX_CLOCK_MONOTONIC, &now);
		if (ret < 0)
			return ret;
		if (now.tv_sec > deadline.tv_sec
				|| (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec))
			return -LINUX_ETIMEDOUT;

		wake.tv_sec = now.tv_sec;
		wake.tv_nsec = now.tv_nsec + OFD_RETRY_NSEC;
		if (wake.tv_nsec >= NSEC_PER_SEC)
		{
			wake.tv_sec++;
			wake.tv_nsec -= NSEC_PER_SEC;
		}
		if (wake.tv_sec > deadline.tv_sec
				|| (wake.tv_sec == deadline.tv_sec && wake.tv_nsec > deadline.tv_nsec))
			wake = deadline;

		// A real signal interrupts the wait with EINTR.
		ret = LINUX_SYSCALL(__NR_clock_nanosleep, LINUX_CLOCK_MONOTONIC,
				LINUX_TIMER_ABSTIME, &wake, 0);
		if (ret < 0)
			return ret;
	}
}

// F_OFD_SETLK, F_OFD_SETLKW, F_OFD_GETLK, F_OFD_SETLKWTIMEOUT
// (xnu-12377.1.9 bsd/kern/kern_descrip.c:3020-3125, 3178-3260,
// bsd/kern/kern_lockf.c:1162) backed by Linux OFD locks, which have the
// same owner: the open file description.
static long fcntl_ofd_lock(int fd, int cmd, long arg)
{
	struct bsd_flocktimeout timed;
	struct bsd_flock input;
	struct linux_flock lock;
	int linux_cmd;
	long ret;

	// The descriptor is checked first (EBADF).
	ret = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_GETFD, 0);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	ret = ofd_copy(&timed, arg,
			cmd == F_OFD_SETLKWTIMEOUT ? sizeof(timed) : sizeof(timed.fl), 0);
	if (ret != 0)
		return ret;

	input = timed.fl;
	if (input.l_type < F_RDLCK || input.l_type > F_WRLCK
			|| input.l_whence < SEEK_SET || input.l_whence > SEEK_END)
		return -EINVAL;

	lock.l_type = flock_type_bsd_to_linux(input.l_type);
	lock.l_whence = input.l_whence;
	lock.l_start = input.l_start;
	lock.l_len = input.l_len;
	// Darwin ignores the caller's l_pid; Linux OFD locks require 0.
	lock.l_pid = 0;

	if (cmd == F_OFD_SETLKWTIMEOUT)
		ret = ofd_timed_lock(fd, &lock, timed.tv_sec, timed.tv_nsec);
	else
	{
		if (cmd == F_OFD_SETLK)
			linux_cmd = LINUX_F_OFD_SETLK;
		else if (cmd == F_OFD_SETLKW)
			linux_cmd = LINUX_F_OFD_SETLKW;
		else
			linux_cmd = LINUX_F_OFD_GETLK;
		ret = LINUX_SYSCALL(__NR_fcntl, fd, linux_cmd, &lock);
	}
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	if (cmd == F_OFD_GETLK)
	{
		input.l_type = flock_type_linux_to_bsd(lock.l_type);
		input.l_whence = lock.l_whence;
		input.l_start = lock.l_start;
		input.l_len = lock.l_len;
		input.l_pid = lock.l_pid;
		ret = ofd_copy(&input, arg, sizeof(input), 1);
	}

	return ret;
}

long __attribute__((visibility("default"))) sys_fcntl(int fd, int cmd, long arg)
{
	CANCELATION_POINT();
	return sys_fcntl_nocancel(fd, cmd, arg);
}

#ifdef VARIANT_DYLD
long xsim_dyld_fcntl_original(int fd, int cmd, long arg)
#else
long sys_fcntl_nocancel(int fd, int cmd, long arg)
#endif
{
	int ret, linux_cmd = cmd_bsd_to_linux(cmd);
	long original_arg = arg;

	switch (cmd)
	{
		case F_CHECK_LV:
			return 0;
		case F_DUPFD:
		case F_DUPFD_CLOEXEC:
			if (xsim_fdguard_has_attr(fd, XSIM_GUARD_DUP))
				return -EPERM;
			break;
		case F_SETFD:
			if (arg & ~FD_CLOEXEC)
				return -EINVAL;
			if ((arg & FD_CLOEXEC) == 0 && xsim_fdguard_is_guarded(fd))
				return -EPERM;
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
		case F_OFD_SETLK:
		case F_OFD_SETLKW:
		case F_OFD_GETLK:
		case F_OFD_SETLKWTIMEOUT:
			return fcntl_ofd_lock(fd, cmd, arg);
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

#ifdef VARIANT_DYLD
#undef sys_fcntl_nocancel
extern long xsim_fcntl(int, int, long);
long sys_fcntl_nocancel(int fd, int cmd, long argument) { return xsim_fcntl(fd, cmd, argument); }
#endif
