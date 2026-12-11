// This is needed so stat is not stat64
// On ARM64, only 64-bit inodes are available, so this is not needed/allowed
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif

// NOTE: in this case, platform-include/sys/stat.h is used
#include <sys/stat.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgid.h>

void stat_linux_to_bsd(const struct linux_stat* lstat, struct stat* stat)
{
	stat->st_dev = lstat->st_dev;
	stat->st_mode = lstat->st_mode;
	stat->st_nlink = lstat->st_nlink;
	stat->st_ino = lstat->st_ino;
	stat->st_uid = /*lstat->st_uid*/ sys_getuid();
	stat->st_gid = /*lstat->st_gid*/ sys_getgid();
	stat->st_rdev = lstat->st_rdev;
	stat->st_size = lstat->st_size;
	stat->st_blksize = lstat->st_blksize;
	stat->st_blocks = lstat->st_blocks;
	stat->st_atimespec.tv_sec = lstat->st_atime;
	stat->st_atimespec.tv_nsec = lstat->st_atime_nsec;
	stat->st_mtimespec.tv_sec = lstat->st_mtime;
	stat->st_mtimespec.tv_nsec = lstat->st_mtime_nsec;
	stat->st_ctimespec.tv_sec = lstat->st_ctime;
	stat->st_ctimespec.tv_nsec = lstat->st_ctime_nsec;
	stat->st_flags = 0;
}

// On ARM64, stat64 is the same as stat (only 64-bit inodes exist)
#if defined(__aarch64__) || defined(__arm64__)
void stat_linux_to_bsd64(const struct linux_stat* lstat, struct stat* stat)
#else
void stat_linux_to_bsd64(const struct linux_stat* lstat, struct stat64* stat)
#endif
{
	stat->st_dev = lstat->st_dev;
	stat->st_mode = lstat->st_mode;
	stat->st_nlink = lstat->st_nlink;
	stat->st_ino = lstat->st_ino;
	stat->st_uid = /*lstat->st_uid*/ sys_getuid();
	stat->st_gid = /*lstat->st_gid*/ sys_getgid();
	stat->st_rdev = lstat->st_rdev;
	stat->st_size = lstat->st_size;
	stat->st_blksize = lstat->st_blksize;
	stat->st_blocks = lstat->st_blocks;
	stat->st_atimespec.tv_sec = lstat->st_atime;
	stat->st_atimespec.tv_nsec = lstat->st_atime_nsec;
	stat->st_mtimespec.tv_sec = lstat->st_mtime;
	stat->st_mtimespec.tv_nsec = lstat->st_mtime_nsec;
	stat->st_ctimespec.tv_sec = lstat->st_ctime;
	stat->st_ctimespec.tv_nsec = lstat->st_ctime_nsec;
	stat->st_flags = 0;
}

/* XNU bsd/sys/mount.h:296-339 exported mount flags. */
#define DARWIN_MNT_RDONLY      0x00000001U
#define DARWIN_MNT_SYNCHRONOUS 0x00000002U
#define DARWIN_MNT_NOEXEC      0x00000004U
#define DARWIN_MNT_NOSUID      0x00000008U
#define DARWIN_MNT_NODEV       0x00000010U
#define DARWIN_MNT_LOCAL       0x00001000U
#define DARWIN_MNT_NOATIME     0x10000000U

static int statfs_is_local_magic(unsigned long long f_type)
{
	switch (f_type)
	{
		case 0xef53ULL:     /* EXT2/EXT3/EXT4_SUPER_MAGIC */
		case 0x9123683eULL: /* BTRFS_SUPER_MAGIC */
		case 0x58465342ULL: /* XFS_SUPER_MAGIC */
		case 0x01021994ULL: /* TMPFS_MAGIC */
		case 0x858458f6ULL: /* RAMFS_MAGIC */
		case 0x794c7630ULL: /* OVERLAYFS_SUPER_MAGIC */
		case 0xf2f52010ULL: /* F2FS_SUPER_MAGIC */
		case 0x73717368ULL: /* SQUASHFS_MAGIC */
		case 0xe0f5e1e2ULL: /* EROFS_SUPER_MAGIC_V1 */
		case 0x2fc12fc1ULL: /* ZFS_SUPER_MAGIC */
		case 0xca451a4eULL: /* BCACHEFS_SUPER_MAGIC */
		case 0x4d44ULL:     /* MSDOS_SUPER_MAGIC */
		case 0x2011bab0ULL: /* EXFAT_SUPER_MAGIC */
		case 0x482bULL:     /* HFSPLUS_SUPER_MAGIC */
		case 0x1cd1ULL:     /* DEVPTS_SUPER_MAGIC */
			return 1;
		default:
			return 0;
	}
}

static unsigned int statfs_flags_linux_to_bsd(const struct linux_statfs64* lstat)
{
	unsigned long lf = (unsigned long) lstat->f_flags;
	unsigned int flags = 0;

	if (lf & 0x0001UL) flags |= DARWIN_MNT_RDONLY;      /* ST_RDONLY */
	if (lf & 0x0002UL) flags |= DARWIN_MNT_NOSUID;      /* ST_NOSUID */
	if (lf & 0x0004UL) flags |= DARWIN_MNT_NODEV;       /* ST_NODEV */
	if (lf & 0x0008UL) flags |= DARWIN_MNT_NOEXEC;      /* ST_NOEXEC */
	if (lf & 0x0010UL) flags |= DARWIN_MNT_SYNCHRONOUS; /* ST_SYNCHRONOUS */
	if (lf & 0x0400UL) flags |= DARWIN_MNT_NOATIME;     /* ST_NOATIME */
	if (statfs_is_local_magic((unsigned long long)(unsigned long) lstat->f_type))
		flags |= DARWIN_MNT_LOCAL;
	return flags;
}

void statfs_linux_to_bsd(const struct linux_statfs64* lstat, struct bsd_statfs* stat)
{
	stat->f_type = lstat->f_type;
	stat->f_bsize = lstat->f_bsize;
	stat->f_blocks = lstat->f_blocks;
	stat->f_bfree = lstat->f_bfree;
	stat->f_bavail = lstat->f_bavail;
	stat->f_files = lstat->f_files;
	stat->f_ffree = lstat->f_ffree;
	stat->f_fsid = lstat->f_fsid;
	stat->f_flags = statfs_flags_linux_to_bsd(lstat);
}

void statfs_linux_to_bsd64(const struct linux_statfs64* lstat, struct bsd_statfs64* stat)
{
	stat->f_type = lstat->f_type;
	stat->f_bsize = lstat->f_bsize;
	stat->f_iosize = lstat->f_bsize;
	stat->f_blocks = lstat->f_blocks;
	stat->f_bfree = lstat->f_bfree;
	stat->f_bavail = lstat->f_bavail;
	stat->f_files = lstat->f_files;
	stat->f_ffree = lstat->f_ffree;
	stat->f_fsid = lstat->f_fsid;
	stat->f_flags = statfs_flags_linux_to_bsd(lstat);
}
