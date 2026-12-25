#include <darling/emulation/xnu_syscall/bsd/impl/misc/clonefile.h>

#include <sys/errno.h>
#include <sys/stat.h>
#include <sys/syslimits.h>
#include <sys/time.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <time.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>
#include <darling/emulation/conversion/stat/types.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/futimes.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchflags.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmod.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchown.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlinkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/symlinkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/unlinkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fgetxattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/flistxattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fsetxattr.h>
#include <sys/mman.h>

// Linux's FICLONE ioctl is _IOW(0x94, 9, int) in <linux/fs.h>. Use the encoded
// request directly: the emulation is built with the target's headers, not the
// host kernel's, and this value is the same on all Linux architectures.
#define LINUX_FICLONE_REQUEST 0x40049409UL
#define LINUX_O_NOATIME 01000000
#define COPY_BUFFER_SIZE (1024 * 1024)

// The stat layout the 64-bit syscalls write: struct stat64 (struct stat on arm64) on every target, so
// the same fields mean the same on i386 and x86_64.
typedef darling_stat64_t clone_stat_t;
#define clone_fstat sys_fstat64
#define clone_fstatat sys_fstatat64

// The flags clonefile(2) defines; any other bit is EINVAL.
#define CLONE_KNOWN_FLAGS (XNU_CLONE_NOFOLLOW | XNU_CLONE_NOOWNERCOPY | XNU_CLONE_ACL | \
	XNU_CLONE_NOFOLLOW_ANY | XNU_CLONE_RESOLVE_BENEATH)

static void* mapBuffer(unsigned long size)
{
	void* buffer = sys_mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);

	return (unsigned long)buffer > -4096ul ? NULL : buffer;
}

// Copies the data of a file for a file system of Linux that cannot share it (ext4, tmpfs, or two different ones). On
// a Mac every volume of an app can clone, so programs do not expect that it fails. The copy takes the space and the
// time that a clone would save. The offset of src_fd belongs to the caller and does not move.
static long copyDataBetween(int src_fd, int dest_fd)
{
	long long from = 0, to = 0;
	char* buffer;
	long ret;

	do
		ret = LINUX_SYSCALL(__NR_copy_file_range, src_fd, &from, dest_fd, &to, 1L << 30, 0);
	while (ret > 0 || ret == -LINUX_EINTR);
	if (ret == 0)
		return 0;

	// Linux cannot copy between these two files itself.
	buffer = mapBuffer(COPY_BUFFER_SIZE);
	if (buffer == NULL)
		return -ENOMEM;
	for (;;)
	{
		long length = LINUX_SYSCALL(__NR_pread64, src_fd, buffer, COPY_BUFFER_SIZE, from), done = 0;

		if (length == -LINUX_EINTR)
			continue;
		ret = length;
		while (length > done)
		{
			ret = LINUX_SYSCALL(__NR_pwrite64, dest_fd, buffer + done, length - done, from + done);
			if (ret == -LINUX_EINTR)
				continue;
			if (ret <= 0)
				break;
			done += ret;
		}
		if (ret <= 0)
			break;
		from += length;
	}
	sys_munmap(buffer, COPY_BUFFER_SIZE);
	return ret < 0 ? errno_linux_to_bsd(ret) : 0;
}

static long copyData(int src_fd, int dest_fd)
{
	char path[32];
	long quiet_fd, ret;

	// A clone does not count as a read of the source: its access time stays. Linux allows this to the owner only.
	__simple_sprintf(path, "/proc/self/fd/%d", src_fd);
	quiet_fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path, LINUX_O_RDONLY | LINUX_O_NOATIME | LINUX_O_CLOEXEC, 0);
	if (quiet_fd < 0)
		return copyDataBetween(src_fd, dest_fd);
	ret = copyDataBetween(quiet_fd, dest_fd);
	LINUX_SYSCALL(__NR_close, quiet_fd);
	return ret;
}

static long copyExtendedAttributes(int src_fd, int dest_fd)
{
	long names_size = sys_flistxattr(src_fd, NULL, 0, 0), buffer_size = COPY_BUFFER_SIZE, ret = 0;
	char* buffer;

	if (names_size <= 0)
		return names_size == -ENOTSUP ? 0 : names_size;
	if (names_size > COPY_BUFFER_SIZE / 2)
		return -E2BIG;
	buffer = mapBuffer(buffer_size);
	if (buffer == NULL)
		return -ENOMEM;
	names_size = sys_flistxattr(src_fd, buffer, COPY_BUFFER_SIZE / 2, 0);
	if (names_size < 0)
		ret = names_size;
	for (long at = 0; ret == 0 && at < names_size; at += strlen(buffer + at) + 1)
	{
		char* value = buffer + COPY_BUFFER_SIZE / 2;
		long capacity = COPY_BUFFER_SIZE / 2, size = sys_fgetxattr(src_fd, buffer + at, NULL, 0, 0, 0);

		if (size > capacity)
		{
			// a big resource fork
			capacity = size;
			value = mapBuffer(capacity);
			if (value == NULL)
			{
				ret = -ENOMEM;
				break;
			}
		}
		if (size >= 0)
			size = sys_fgetxattr(src_fd, buffer + at, value, capacity, 0, 0);
		if (size >= 0)
			ret = sys_fsetxattr(dest_fd, buffer + at, value, size, 0, 0);
		else if (size != -ENOATTR) // removed in the meantime
			ret = size;
		if (value != buffer + COPY_BUFFER_SIZE / 2)
			sys_munmap(value, capacity);
	}
	sys_munmap(buffer, buffer_size);
	return ret;
}

// CLONE_NOOWNERCOPY is the only other public clonefile flag. The private flags
// in the emulation header are accepted but do not change Linux reflink behavior.
static long cloneFdToPath(int src_fd, int dest_fd, const char* dest_path, uint32_t flags)
{
	clone_stat_t st;
	long ret = clone_fstat(src_fd, &st);
	int real_dest_fd;
	long ioctl_ret;

	if (ret < 0)
		return ret;
	// macOS clones a directory too. Here it is reported as not supported, and copyfile() then copies it entry by
	// entry. Other kinds of file (FIFOs, devices, sockets) cannot be cloned at all and are EINVAL, as on macOS.
	if (S_ISDIR(st.st_mode))
		return -ENOTSUP;
	if (!S_ISREG(st.st_mode))
		return -EINVAL;
	if (dest_path == NULL || dest_path[0] == '\0')
		return -ENOENT;

	// O_EXCL makes a failed clone leave no partial destination behind.
	real_dest_fd = sys_openat_nocancel(dest_fd, dest_path,
		BSD_O_CREAT | BSD_O_WRONLY | BSD_O_EXCL | BSD_O_CLOEXEC, 0644);
	if (real_dest_fd < 0)
		return real_dest_fd;

	// FICLONE takes the source descriptor itself as its argument (not a pointer to it).
	ioctl_ret = LINUX_SYSCALL(__NR_ioctl, real_dest_fd, LINUX_FICLONE_REQUEST, src_fd);
	if (ioctl_ret < 0)
	{
		ret = copyData(src_fd, real_dest_fd);
		if (ret < 0)
			goto fail;
	}

	ret = copyExtendedAttributes(src_fd, real_dest_fd);
	if (ret < 0)
		goto fail;

	// Only root can give the clone the owner of the source. For others it is a new file of their own.
	if (!(flags & XNU_CLONE_NOOWNERCOPY) && sys_geteuid() == 0)
	{
		ret = sys_fchown(real_dest_fd, st.st_uid, st.st_gid);
		if (ret < 0)
			goto fail;
	}

	// The set-user-ID and set-group-ID bits are not cloned.
	ret = sys_fchmod(real_dest_fd, st.st_mode & 01777);
	if (ret < 0)
		goto fail;

	if (st.st_flags != 0)
	{
		ret = sys_fchflags(real_dest_fd, (int)st.st_flags);
		if (ret < 0)
			goto fail;
	}

	// The times come last: all the above changes them.
	{
		struct bsd_timeval tv[2] = {
			{ .tv_sec = st.st_atimespec.tv_sec, .tv_usec = st.st_atimespec.tv_nsec / 1000 },
			{ .tv_sec = st.st_mtimespec.tv_sec, .tv_usec = st.st_mtimespec.tv_nsec / 1000 },
		};

		ret = sys_futimes(real_dest_fd, tv);
		if (ret < 0)
			goto fail;
	}

	ret = sys_close_nocancel(real_dest_fd);
	if (ret < 0)
	{
		sys_unlinkat(dest_fd, dest_path, 0);
		return ret;
	}
	return 0;

fail:
	sys_close_nocancel(real_dest_fd);
	sys_unlinkat(dest_fd, dest_path, 0);
	return ret;
}

// With CLONE_NOFOLLOW a symbolic link source is cloned as a link: the new link has the same target.
static long cloneSymlink(int src_fd, const char* src_path, int dest_fd, const char* dest_path)
{
	char target[4096];
	long length = sys_readlinkat(src_fd, src_path, target, sizeof(target) - 1);

	if (length < 0)
		return length;
	target[length] = '\0';
	return sys_symlinkat(target, dest_fd, dest_path);
}

long sys_clonefileat(int src_fd, const char* src_path, int dest_fd, const char* dest_path, uint32_t flags)
{
	int real_src_fd, open_flags = BSD_O_RDONLY | BSD_O_CLOEXEC | BSD_O_NONBLOCK;
	clone_stat_t st;
	long ret;

	if (flags & ~CLONE_KNOWN_FLAGS)
		return -EINVAL;
	if (src_path == NULL || src_path[0] == '\0' || dest_path == NULL || dest_path[0] == '\0')
		return -ENOENT;

	// Look at the source before opening it: opening a FIFO would block.
	ret = clone_fstatat(src_fd, src_path, &st, (flags & XNU_CLONE_NOFOLLOW) ? BSD_AT_SYMLINK_NOFOLLOW : 0);
	if (ret < 0)
		return ret;
	if (S_ISLNK(st.st_mode))
		return cloneSymlink(src_fd, src_path, dest_fd, dest_path);
	if (S_ISDIR(st.st_mode))
		return -ENOTSUP;
	if (!S_ISREG(st.st_mode))
		return -EINVAL;

	if (flags & XNU_CLONE_NOFOLLOW)
		open_flags |= BSD_O_NOFOLLOW;
	real_src_fd = sys_openat_nocancel(src_fd, src_path, open_flags, 0);
	if (real_src_fd < 0)
		return real_src_fd;

	ret = cloneFdToPath(real_src_fd, dest_fd, dest_path, flags);
	sys_close_nocancel(real_src_fd);
	return ret;
}

long sys_fclonefileat(int src_fd, int dest_fd, const char* dest_path, uint32_t flags)
{
	return cloneFdToPath(src_fd, dest_fd, dest_path, flags);
}
