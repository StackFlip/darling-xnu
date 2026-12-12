#include <stddef.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_open_np.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/guarded/table.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

/* XSIM_FDGUARD_BEGIN */
#define XSIM_FDGUARD_CAP     2048
#define XSIM_FDGUARD_EMPTY   (-1)
#define XSIM_FDGUARD_DELETED (-2)

struct xsim_fdguard_entry {
	int fd;
	unsigned int attrs;
	int clofork;
	uint64_t guard;
};

static struct xsim_fdguard_entry xsim_fdguard_slots[XSIM_FDGUARD_CAP];
static int xsim_fdguard_inited = 0;
static volatile int xsim_fdguard_lock_word = 0;
static volatile int xsim_fdguard_active_count = 0;

static void xsim_fdguard_lock(void)
{
	while (__atomic_exchange_n(&xsim_fdguard_lock_word, 1, __ATOMIC_ACQUIRE) != 0) {
#if defined(__i386__) || defined(__x86_64__)
		__builtin_ia32_pause();
#endif
	}
	if (!xsim_fdguard_inited) {
		for (size_t i = 0; i < XSIM_FDGUARD_CAP; ++i) {
			xsim_fdguard_slots[i].fd = XSIM_FDGUARD_EMPTY;
			xsim_fdguard_slots[i].attrs = 0;
			xsim_fdguard_slots[i].clofork = 0;
			xsim_fdguard_slots[i].guard = 0;
		}
		xsim_fdguard_inited = 1;
	}
}

static void xsim_fdguard_unlock(void)
{
	__atomic_store_n(&xsim_fdguard_lock_word, 0, __ATOMIC_RELEASE);
}

static int xsim_fdguard_find_slot_locked(int fd, int* out_avail_idx)
{
	int first_avail = -1;
	if (fd < 0) {
		if (out_avail_idx)
			*out_avail_idx = -1;
		return -1;
	}
	size_t start = (size_t)((unsigned int)fd % XSIM_FDGUARD_CAP);
	for (size_t step = 0; step < XSIM_FDGUARD_CAP; ++step) {
		size_t idx = start + step;
		if (idx >= XSIM_FDGUARD_CAP)
			idx -= XSIM_FDGUARD_CAP;
		int sfd = xsim_fdguard_slots[idx].fd;
		if (sfd == fd)
			return (int)idx;
		if (sfd == XSIM_FDGUARD_DELETED) {
			if (first_avail < 0)
				first_avail = (int)idx;
			continue;
		}
		if (sfd == XSIM_FDGUARD_EMPTY) {
			if (first_avail < 0)
				first_avail = (int)idx;
			break;
		}
	}
	if (out_avail_idx)
		*out_avail_idx = first_avail;
	return -1;
}

static void xsim_fdguard_clear_slot_locked(int idx)
{
	xsim_fdguard_slots[idx].fd = XSIM_FDGUARD_DELETED;
	xsim_fdguard_slots[idx].attrs = 0;
	xsim_fdguard_slots[idx].clofork = 0;
	xsim_fdguard_slots[idx].guard = 0;
	int cur = __atomic_load_n(&xsim_fdguard_active_count, __ATOMIC_RELAXED);
	if (cur > 0)
		__atomic_store_n(&xsim_fdguard_active_count, cur - 1, __ATOMIC_RELEASE);
}

static long xsim_linux_fcntl(int fd, int cmd, long arg)
{
#ifdef __NR_fcntl64
	return LINUX_SYSCALL(__NR_fcntl64, fd, cmd, arg);
#else
	return LINUX_SYSCALL(__NR_fcntl, fd, cmd, arg);
#endif
}

long xsim_fd_is_open(int fd)
{
	if (fd < 0 || guard_table_check(fd, guard_flag_prevent_close))
		return -EBADF;
	long r = xsim_linux_fcntl(fd, LINUX_F_GETFD, 0);
	if (r < 0)
		return errno_linux_to_bsd((int)r);
	return r;
}

int xsim_fdguard_has_attr(int fd, unsigned int attr)
{
	if (fd < 0 || __atomic_load_n(&xsim_fdguard_active_count, __ATOMIC_ACQUIRE) == 0)
		return 0;
	xsim_fdguard_lock();
	int idx = xsim_fdguard_find_slot_locked(fd, NULL);
	int hit = (idx >= 0) && ((xsim_fdguard_slots[idx].attrs & attr) != 0);
	xsim_fdguard_unlock();
	return hit;
}

int xsim_fdguard_is_guarded(int fd)
{
	if (fd < 0 || __atomic_load_n(&xsim_fdguard_active_count, __ATOMIC_ACQUIRE) == 0)
		return 0;
	xsim_fdguard_lock();
	int idx = xsim_fdguard_find_slot_locked(fd, NULL);
	int hit = (idx >= 0) && (xsim_fdguard_slots[idx].attrs != 0);
	xsim_fdguard_unlock();
	return hit;
}

static long xsim_fdguard_install_locked(int fd, uint64_t guard, unsigned int attrs, int clofork)
{
	if (fd < 0)
		return -EBADF;
	int avail = -1;
	int idx = xsim_fdguard_find_slot_locked(fd, &avail);
	int slot = (idx >= 0) ? idx : avail;
	if (slot < 0)
		return -ENOMEM;
	xsim_fdguard_slots[slot].fd = fd;
	xsim_fdguard_slots[slot].guard = guard;
	xsim_fdguard_slots[slot].attrs = attrs;
	xsim_fdguard_slots[slot].clofork = clofork ? 1 : 0;
	if (idx < 0) {
		int cur = __atomic_load_n(&xsim_fdguard_active_count, __ATOMIC_RELAXED);
		__atomic_store_n(&xsim_fdguard_active_count, cur + 1, __ATOMIC_RELEASE);
	}
	return 0;
}

long xsim_fdguard_install(int fd, uint64_t guard, unsigned int attrs, int clofork)
{
	if (fd < 0)
		return -EBADF;
	xsim_fdguard_lock();
	long r = xsim_fdguard_install_locked(fd, guard, attrs, clofork);
	xsim_fdguard_unlock();
	return r;
}

long xsim_fdguard_remove_guarded(int fd, uint64_t guard)
{
	if (fd < 0)
		return -EBADF;
	xsim_fdguard_lock();
	int idx = xsim_fdguard_find_slot_locked(fd, NULL);
	long r = 0;
	if (idx < 0)
		r = -EINVAL;
	else if (xsim_fdguard_slots[idx].guard != guard)
		r = -EPERM;
	else
		xsim_fdguard_clear_slot_locked(idx);
	xsim_fdguard_unlock();
	return r;
}

void xsim_fdguard_remove_on_close(int fd)
{
	if (fd < 0 || __atomic_load_n(&xsim_fdguard_active_count, __ATOMIC_ACQUIRE) == 0)
		return;
	xsim_fdguard_lock();
	int idx = xsim_fdguard_find_slot_locked(fd, NULL);
	if (idx >= 0)
		xsim_fdguard_clear_slot_locked(idx);
	xsim_fdguard_unlock();
}

void xsim_fdguard_postfork_child(void)
{
	__atomic_store_n(&xsim_fdguard_lock_word, 0, __ATOMIC_RELEASE);
	if (!xsim_fdguard_inited) {
		__atomic_store_n(&xsim_fdguard_active_count, 0, __ATOMIC_RELEASE);
		return;
	}
	int remaining = 0;
	for (size_t i = 0; i < XSIM_FDGUARD_CAP; ++i) {
		struct xsim_fdguard_entry* e = &xsim_fdguard_slots[i];
		if (e->fd < 0)
			continue;
		if (e->clofork != 0) {
			close_internal(e->fd);
			e->fd = XSIM_FDGUARD_DELETED;
			e->attrs = 0;
			e->clofork = 0;
			e->guard = 0;
		} else {
			remaining++;
		}
	}
	__atomic_store_n(&xsim_fdguard_active_count, remaining, __ATOMIC_RELEASE);
}

static int xsim_guardflags_valid(unsigned int guardflags)
{
	return ((guardflags & XSIM_GUARD_REQUIRED) == XSIM_GUARD_REQUIRED) &&
	       ((guardflags & ~XSIM_GUARD_ALL) == 0);
}

static long xsim_guarded_open_common(
	const char* filename,
	const uint64_t* guardid,
	unsigned int guardflags,
	int flags,
	int dpflags,
	unsigned int mode)
{
	if (!guardid)
		return -EFAULT;
	if ((flags & BSD_O_CLOEXEC) == 0)
		return -EINVAL;
	if (!xsim_guardflags_valid(guardflags))
		return -EINVAL;
	uint64_t g = *guardid;
	if (g == 0)
		return -EINVAL;

	if (dpflags & (XSIM_O_DP_GETRAWENCRYPTED | XSIM_O_DP_GETRAWUNENCRYPTED)) {
		if (flags & (BSD_O_WRONLY | BSD_O_RDWR))
			return -EINVAL;
		return -ENOTSUP;
	}

	long fd = sys_open(filename, flags, mode);
	if (fd < 0)
		return fd;

	long ir = xsim_fdguard_install((int)fd, g, guardflags, 1);
	if (ir < 0) {
		xsim_close_fd_bypass_user_guard((int)fd);
		return ir;
	}
	return fd;
}

long sys_guarded_open_np(
	const char* filename,
	const uint64_t* guardid,
	unsigned int guardflags,
	int flags,
	unsigned int mode)
{
	return xsim_guarded_open_common(filename, guardid, guardflags, flags, 0, mode);
}

long sys_guarded_open_dprotected_np(
	const char* filename,
	const uint64_t* guardid,
	unsigned int guardflags,
	int flags,
	int dpclass,
	int dpflags,
	unsigned int mode)
{
	(void)dpclass;
	return xsim_guarded_open_common(filename, guardid, guardflags, flags, dpflags, mode);
}

long xsim_change_fdguard_np(
	int fd,
	const uint64_t* guard,
	unsigned int guardflags,
	const uint64_t* nguard,
	unsigned int nguardflags,
	int* fdflagsp)
{
	uint64_t oldg = 0;
	uint64_t newg = 0;
	int nfdflags = 0;

	if (guard != NULL)
		oldg = *guard;
	if (nguard != NULL)
		newg = *nguard;
	if (fdflagsp != NULL)
		nfdflags = *fdflagsp;

	long cur_linux_fdflags = xsim_fd_is_open(fd);
	if (cur_linux_fdflags < 0)
		return cur_linux_fdflags;

	xsim_fdguard_lock();
	int idx = xsim_fdguard_find_slot_locked(fd, NULL);
	struct xsim_fdguard_entry* cur = (idx >= 0) ? &xsim_fdguard_slots[idx] : NULL;

	if (fdflagsp != NULL) {
		int ofl = 0;
		if (cur_linux_fdflags & FD_CLOEXEC)
			ofl |= FD_CLOEXEC;
		if (cur != NULL && cur->clofork != 0)
			ofl |= XSIM_FD_CLOFORK;
		*fdflagsp = ofl;
	}

	if (cur != NULL && cur->attrs != 0) {
		if (guard == NULL || guardflags == 0) {
			xsim_fdguard_unlock();
			return -EINVAL;
		}
		if (oldg == 0) {
			xsim_fdguard_unlock();
			return -EPERM;
		}
	} else {
		if (guard != NULL || guardflags != 0) {
			xsim_fdguard_unlock();
			return -EINVAL;
		}
	}

	long err = 0;
	int need_set_cloexec = 0;
	long set_cloexec_val = 0;

	if (nguard != NULL) {
		if (newg == 0 || !xsim_guardflags_valid(nguardflags)) {
			err = -EINVAL;
		} else if (cur != NULL && cur->attrs != 0) {
			if (oldg == cur->guard && guardflags == cur->attrs) {
				if (cur->attrs & XSIM_GUARD_CLOSE)
					cur->clofork = 0;
				cur->guard = newg;
				cur->attrs = nguardflags;
				if ((nguardflags & XSIM_GUARD_CLOSE) || (nfdflags & XSIM_FD_CLOFORK))
					cur->clofork = 1;
				need_set_cloexec = 1;
				set_cloexec_val = FD_CLOEXEC;
			} else {
				err = -EPERM;
			}
		} else {
			int clofork = (nguardflags & XSIM_GUARD_CLOSE) ? 1 : 0;
			err = xsim_fdguard_install_locked(fd, newg, nguardflags, clofork);
			if (err == 0) {
				need_set_cloexec = 1;
				set_cloexec_val = FD_CLOEXEC;
			}
		}
	} else {
		if (cur != NULL && cur->attrs != 0) {
			if (nguardflags != 0) {
				err = -EINVAL;
			} else if (oldg != cur->guard || guardflags != cur->attrs) {
				err = -EPERM;
			} else {
				xsim_fdguard_clear_slot_locked(idx);
				need_set_cloexec = 1;
				set_cloexec_val = (nfdflags & FD_CLOEXEC) ? FD_CLOEXEC : 0;
			}
		} else {
			err = -EINVAL;
		}
	}

	xsim_fdguard_unlock();

	if (err == 0 && need_set_cloexec)
		(void)xsim_linux_fcntl(fd, LINUX_F_SETFD, set_cloexec_val);

	return err;
}

static long xsim_fdguard_verify(int fd, const uint64_t* guard)
{
	if (!guard)
		return -EFAULT;
	long open_r = xsim_fd_is_open(fd);
	if (open_r < 0)
		return open_r;
	uint64_t uguard = *guard;
	xsim_fdguard_lock();
	int idx = xsim_fdguard_find_slot_locked(fd, NULL);
	long r = 0;
	if (idx < 0)
		r = -EINVAL;
	else if (xsim_fdguard_slots[idx].guard != uguard)
		r = -EPERM;
	xsim_fdguard_unlock();
	return r;
}

long sys_guarded_write_np(int fd, const uint64_t* guard, const void* cbuf, unsigned long nbyte)
{
	long vr = xsim_fdguard_verify(fd, guard);
	if (vr < 0)
		return vr;
	long ret = LINUX_SYSCALL3(__NR_write, fd, cbuf, nbyte);
	if (ret < 0)
		return errno_linux_to_bsd((int)ret);
	return ret;
}

long sys_guarded_pwrite_np(int fd, const uint64_t* guard, const void* buf, unsigned long nbyte, long long offset)
{
	long vr = xsim_fdguard_verify(fd, guard);
	if (vr < 0)
		return vr;
	long ret = LINUX_SYSCALL(__NR_pwrite64, fd, buf, nbyte, LL_ARG(offset));
	if (ret < 0)
		return errno_linux_to_bsd((int)ret);
	return ret;
}

long sys_guarded_writev_np(int fd, const uint64_t* guard, struct iovec* iovp, int iovcnt)
{
	long vr = xsim_fdguard_verify(fd, guard);
	if (vr < 0)
		return vr;
	long ret = LINUX_SYSCALL3(__NR_writev, fd, iovp, iovcnt);
	if (ret < 0)
		return errno_linux_to_bsd((int)ret);
	return ret;
}
/* XSIM_FDGUARD_END */
