#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/common/dc_image_snapshot.h>

#include <sys/errno.h>
#include <sys/fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>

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
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/fstore_passthrough.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/protection_class.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/csops.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pread.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>

#include <xsim_rpc_features.h>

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
		ret = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, path, target, sizeof(target));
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

#ifdef XSIM_RPC_HAS_CS_VERIFY_IMAGE
// F_ADDFILESIGS, F_ADDFILESIGS_RETURN: darlingserver reads the signature of
// the Mach-O image at `fs_file_start` itself. Only a policy that enforces
// code signing refuses an image whose signature is not valid; otherwise
// nothing is refused, and an image without a valid signature covers nothing.
static long add_file_signatures(int fd, int cmd, fsignatures_t* signatures)
{
	uint32_t status = 0, flags = 0, page_size_log2 = 0;
	uint64_t code_limit = 0;
	bool library_validation_ok = false;
	off_t end = 0;
	int ret;

	if (signatures == NULL)
		return -EFAULT;

	ret = dserver_rpc_cs_verify_image(fd, (uint64_t)signatures->fs_file_start,
		&status, &flags, &code_limit, &page_size_log2, &library_validation_ok);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	if (status == dserver_cs_status_valid) {
		// the signed range ends at the code limit, rounded up to a hash page
		uint64_t page_mask = (page_size_log2 > 0 && page_size_log2 < 32) ? (1ull << page_size_log2) - 1 : 0;
		end = (off_t)((code_limit + page_mask) & ~page_mask);
	} else if (cs_own_policy() == dserver_code_signing_policy_enforce) {
		return -EBADEXEC;
	}

	if (cmd == F_ADDFILESIGS_RETURN)
		signatures->fs_file_start = end;

	return 0;
}

// F_CHECK_LV: whether the calling process's library validation accepts the
// image. Library validation refuses nothing unless the policy enforces code
// signing, so only then is darlingserver asked.
static long check_library_validation(int fd, fchecklv_t* check)
{
	static const char message[] = "library validation refused the image: it is neither a platform binary nor signed by the same team";
	uint32_t status = 0, flags = 0, page_size_log2 = 0;
	uint64_t code_limit = 0;
	bool library_validation_ok = false;
	int ret;

	if (check == NULL)
		return -EFAULT;
	if (cs_own_policy() != dserver_code_signing_policy_enforce)
		return 0;

	ret = dserver_rpc_cs_verify_image(fd, (uint64_t)check->lv_file_start,
		&status, &flags, &code_limit, &page_size_log2, &library_validation_ok);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (library_validation_ok)
		return 0;

	if (check->lv_error_message != NULL && check->lv_error_message_size > 0) {
		size_t length = sizeof(message) - 1;
		if (length >= check->lv_error_message_size)
			length = check->lv_error_message_size - 1;
		memcpy(check->lv_error_message, message, length);
		((char*)check->lv_error_message)[length] = '\0';
	}
	return -EPERM;
}
#endif

// DC_F_SNAPSHOT_IMAGE (see dc_image_snapshot.h)
static long snapshot_image(int fd)
{
	static const char name[] = "darling-image-snapshot";
	char buffer[16384];
	// sys_fstat fills the legacy (32-bit inode) layout of the fstat system call,
	// which is not the struct stat this file is compiled with; stat64 is unambiguous
	darling_stat64_t st;
	long snapshot, ret;
	unsigned long long offset = 0;

	ret = sys_fstat64(fd, &st);
	if (ret < 0)
		return ret;
	if ((st.st_mode & S_IFMT) != S_IFREG || st.st_size <= 0)
		return -EINVAL;
	if ((unsigned long long)st.st_size > DC_SNAPSHOT_IMAGE_MAX)
		return -EFBIG;

	snapshot = LINUX_SYSCALL(__NR_memfd_create, name, LINUX_MFD_CLOEXEC | LINUX_MFD_ALLOW_SEALING);
	if (snapshot < 0)
		return errno_linux_to_bsd(snapshot);
	snapshot = nofile_limit_check_new(snapshot);
	if (snapshot < 0)
		return snapshot;

	while (offset < (unsigned long long)st.st_size) {
		unsigned long long left = (unsigned long long)st.st_size - offset;
		long got, written = 0;

		got = sys_pread_nocancel(fd, buffer, left < sizeof(buffer) ? (int)left : (int)sizeof(buffer), (long long)offset);
		if (got == -EINTR)
			continue;
		if (got <= 0) {
			// the file became shorter while it was copied
			ret = (got < 0) ? got : -EIO;
			goto fail;
		}

		while (written < got) {
			long put = sys_write_nocancel(snapshot, buffer + written, (int)(got - written));
			if (put == -EINTR)
				continue;
			if (put <= 0) {
				ret = (put < 0) ? put : -EIO;
				goto fail;
			}
			written += put;
		}

		offset += (unsigned long long)got;
	}

#ifdef __NR_fcntl64
	ret = LINUX_SYSCALL(__NR_fcntl64, snapshot, LINUX_F_ADD_SEALS,
#else
	ret = LINUX_SYSCALL(__NR_fcntl, snapshot, LINUX_F_ADD_SEALS,
#endif
		LINUX_F_SEAL_SEAL | LINUX_F_SEAL_SHRINK | LINUX_F_SEAL_GROW | LINUX_F_SEAL_WRITE);
	if (ret < 0) {
		ret = errno_linux_to_bsd(ret);
		goto fail;
	}

	return snapshot;

fail:
	sys_close_nocancel(snapshot);
	return ret;
}

static long sys_fcntl_common(int fd, int cmd, long arg, bool cancelable);

long __attribute__((visibility("default"))) sys_fcntl(int fd, int cmd, long arg)
{
	CANCELATION_POINT();
#ifdef VARIANT_DYLD
	extern long xsim_fcntl(int, int, long);
	return xsim_fcntl(fd, cmd, arg);
#else
	return sys_fcntl_common(fd, cmd, arg, true);
#endif
}

#ifdef VARIANT_DYLD
long xsim_dyld_fcntl_original(int fd, int cmd, long arg)
#else
long sys_fcntl_nocancel(int fd, int cmd, long arg)
#endif
{
	return sys_fcntl_common(fd, cmd, arg, false);
}

static long sys_fcntl_common(int fd, int cmd, long arg, bool cancelable)
{
	int ret, linux_cmd = cmd_bsd_to_linux(cmd);
	long original_arg = arg;

	switch (cmd)
	{
#ifdef XSIM_RPC_HAS_CS_VERIFY_IMAGE
		case F_ADDFILESIGS:
		case F_ADDFILESIGS_RETURN:
			return add_file_signatures(fd, cmd, (fsignatures_t*)arg);
		case F_CHECK_LV:
			return check_library_validation(fd, (fchecklv_t*)arg);
#else
		case F_CHECK_LV:
			return 0;
#endif
		case DC_F_SNAPSHOT_IMAGE:
			return snapshot_image(fd);
		case F_SETFD:
			if (arg & ~FD_CLOEXEC)
				return -EINVAL;
			if ((arg & FD_CLOEXEC) == 0 && xsim_fdguard_is_guarded(fd))
				return -EPERM;
			break;
		case F_SETFL:
			arg = oflags_bsd_to_linux(arg);
			break;
		case F_DUPFD:
		case F_DUPFD_CLOEXEC:
			if (xsim_fdguard_has_attr(fd, XSIM_GUARD_DUP))
				return -EPERM;
			// fcntl(2): EINVAL for a minimum beyond the descriptor limit
			if (arg >= 0 && arg <= INT_MAX && nofile_limit_exceeded((int)arg))
				return -EINVAL;
			break;
		case F_GETPATH:
		case F_GETPATH_NOFIRMLINK: // there are no firmlinks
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
		case F_PREALLOCATE:
		case F_PUNCHHOLE:
		case F_RDADVISE:
		case F_RDAHEAD:
		case F_FULLFSYNC:
		case F_BARRIERFSYNC:
		case F_LOG2PHYS:
		case F_LOG2PHYS_EXT:
			// Storage-control commands whose contract has a Linux host
			// analogue. The helper returns the Darwin errno directly.
			return darling_fstore_passthrough(fd, (unsigned long) cmd, (void*) arg);
		case F_NOCACHE:
		{
			// Only a caching hint; Linux has no per-descriptor equivalent
			// (O_DIRECT has alignment requirements that F_NOCACHE does
			// not), so accept it on any valid descriptor.
#ifdef __NR_fcntl64
			ret = LINUX_SYSCALL(__NR_fcntl64, fd, LINUX_F_GETFD, 0);
#else
			ret = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_GETFD, 0);
#endif
			if (ret < 0)
				return errno_linux_to_bsd(ret);
			return 0;
		}
		case F_GETPROTECTIONCLASS:
		case F_SETPROTECTIONCLASS:
			return fcntl_protection_class(fd, cmd);
		case F_OFD_SETLK:
		case F_OFD_SETLKW:
		case F_OFD_GETLK:
		case F_OFD_SETLKWTIMEOUT:
			return fcntl_ofd_lock(fd, cmd, arg);
		// F_SINGLE_WRITER: a hint that one process writes the file; there is nothing to do for it here.
		case F_SINGLE_WRITER:
			return 0;
		case F_SETNOSIGPIPE:
		case F_GETNOSIGPIPE:
			// The descriptor has to exist, as on Darwin.
			ret = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_GETFD, 0);
			if (ret < 0)
				return errno_linux_to_bsd(ret);
			if (cmd == F_GETNOSIGPIPE)
				return nosigpipe_get(fd);
			return nosigpipe_set(fd, arg != 0);
		// TODO: implement remaining commands
		default:
			if (linux_cmd == -1)
				return -EINVAL;
	}

#ifdef __NR_fcntl64
	ret = LINUX_SYSCALL_C(cancelable && cmd == F_SETLKW, __NR_fcntl64, fd, linux_cmd, arg);
#else
	ret = LINUX_SYSCALL_C(cancelable && cmd == F_SETLKW, __NR_fcntl, fd, linux_cmd, arg);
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
			ret = nofile_limit_check_new(ret);
			if (ret >= 0) {
				kqueue_dup(fd, ret);
				bpf_device_dup(fd, ret);
				nosigpipe_dup(fd, ret);
			}
			break;
	}

	return ret;
}

#ifdef VARIANT_DYLD
#undef sys_fcntl_nocancel
extern long xsim_fcntl(int, int, long);
long sys_fcntl_nocancel(int fd, int cmd, long argument) { return xsim_fcntl(fd, cmd, argument); }
#endif
