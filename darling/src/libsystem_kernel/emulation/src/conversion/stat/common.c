// This is needed so stat is not stat64
// On ARM64, only 64-bit inodes are available, so this is not needed/allowed
#if !defined(__aarch64__) && !defined(__arm64__)
#define _DARWIN_NO_64_BIT_INODE
#endif

// NOTE: in this case, platform-include/sys/stat.h is used
#include <sys/stat.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/conversion/stat/dev.h>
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
	if (S_ISCHR(lstat->st_mode) || S_ISBLK(lstat->st_mode))
		stat->st_rdev = dev_linux_to_bsd(lstat->st_rdev);
	else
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

void stat_linux_to_bsd64(const struct linux_stat* lstat, darling_stat64_t* stat)
{
	stat->st_dev = lstat->st_dev;
	stat->st_mode = lstat->st_mode;
	stat->st_nlink = lstat->st_nlink;
	stat->st_ino = lstat->st_ino;
	stat->st_uid = /*lstat->st_uid*/ sys_getuid();
	stat->st_gid = /*lstat->st_gid*/ sys_getgid();
	if (S_ISCHR(lstat->st_mode) || S_ISBLK(lstat->st_mode))
		stat->st_rdev = dev_linux_to_bsd(lstat->st_rdev);
	else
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

void statfs_linux_to_bsd64(const struct linux_statfs64* lstat, struct bsd_statfs64* stat)
{
	__builtin_memset(stat, 0, sizeof(*stat));
	stat->f_type = lstat->f_type;
	// The block counts are in units of f_frsize (the fragment size; 0 on kernels that predate the field, where the
	// unit is f_bsize), and macOS counts in f_bsize, the fundamental block size. Linux's f_bsize is the preferred
	// transfer size, which is macOS's f_iosize. Taking f_bsize for both made block counts times f_bsize wrong on
	// filesystems where the two differ.
	// Evidence: statfs(2) of Linux and macOS (public documentation).
	// Test: tests/statfs-fragment-size.c
	stat->f_bsize = lstat->f_frsize != 0 ? lstat->f_frsize : lstat->f_bsize;
	stat->f_iosize = lstat->f_bsize;
	stat->f_blocks = lstat->f_blocks;
	stat->f_bfree = lstat->f_bfree;
	stat->f_bavail = lstat->f_bavail;
	stat->f_files = lstat->f_files;
	stat->f_ffree = lstat->f_ffree;
	stat->f_fsid = lstat->f_fsid;
	stat->f_flags = statfs_flags_linux_to_bsd(lstat);
}

// A count that doesn't fit the legacy structure's 32-bit long fields.
//
// QUIRK: macOS reports f_files of 0x7fffffffffffffff (APFS) as -1 (all bits set) in the 32-bit statfs without
// 64-bit inodes. It is not documented how other values above 32 bits are reduced; they are clamped to the same
// all-ones value rather than truncated, so a large volume is never reported as a small one (conservative choice,
// inference only for the range between 2^32 and 2^63).
// Evidence: black-box observation on macOS 10.14.4 i386 (tier 2).
// Test: tests/statfs-legacy-abi.c (check_count_clamp)
static long statfs_legacy_count(unsigned long long value)
{
	if (sizeof(long) == 4 && value > 0xffffffffULL)
		return (long) 0xffffffffUL;
	return (long) value;
}

void statfs_bsd64_to_bsd(const struct bsd_statfs64* wide, struct bsd_statfs* stat)
{
	// f_otype, f_oflags, f_reserved1 and the other fields without a value are 0, as on macOS
	__builtin_memset(stat, 0, sizeof(*stat));
	stat->f_bsize = statfs_legacy_count(wide->f_bsize);
	stat->f_iosize = statfs_legacy_count((unsigned int) wide->f_iosize);
	stat->f_blocks = statfs_legacy_count(wide->f_blocks);
	stat->f_bfree = statfs_legacy_count(wide->f_bfree);
	stat->f_bavail = statfs_legacy_count(wide->f_bavail);
	stat->f_files = statfs_legacy_count(wide->f_files);
	stat->f_ffree = statfs_legacy_count(wide->f_ffree);
	stat->f_fsid = wide->f_fsid;
	stat->f_owner = wide->f_owner;
	stat->f_type = (short) wide->f_type;
	stat->f_flags = (long) wide->f_flags;
	// the names are cut to the legacy field sizes (MFSNAMELEN, MNAMELEN)
	__builtin_memcpy(stat->f_fstypename, wide->f_fstypename, sizeof(stat->f_fstypename) - 1);
	__builtin_memcpy(stat->f_mntonname, wide->f_mntonname, sizeof(stat->f_mntonname) - 1);
	__builtin_memcpy(stat->f_mntfromname, wide->f_mntfromname, sizeof(stat->f_mntfromname) - 1);
}

// See common.h.
void stat_set_flags64(darling_stat64_t* stat, unsigned int flags)
{
	stat->st_flags = flags;
}

void stat_set_flags(struct stat* stat, unsigned int flags)
{
	stat->st_flags = flags;
}
