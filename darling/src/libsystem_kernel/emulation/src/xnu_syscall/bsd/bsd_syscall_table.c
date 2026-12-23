extern void xsim_sys_setuid(void);
extern void xsim_sys_getuid(void);
extern void xsim_sys_geteuid(void);
extern void xsim_sys_recvmsg(void);
extern void xsim_sys_sendmsg(void);
extern void xsim_sys_recvfrom(void);
extern void xsim_sys_accept(void);
extern void xsim_sys_getpeername(void);
extern void xsim_sys_getsockname(void);
extern void xsim_process_kill(void);
extern void xsim_sys_getegid(void);
extern void xsim_sys_getgid(void);
extern void xsim_sys_getgroups(void);
extern void xsim_sys_setgroups(void);
extern void xsim_sys_setpriority(void);
extern void xsim_sys_connect(void);
extern void xsim_sys_bind(void);
extern void xsim_sys_setreuid(void);
extern void xsim_sys_setregid(void);
extern void xsim_sys_sendto(void);
extern void xsim_sys_csops(void);
extern void xsim_sys_csops_audittoken(void);
extern void xsim_sys_setgid(void);
extern void xsim_sys_setegid(void);
extern void xsim_sys_seteuid(void);
extern void xsim_sysctl_bootargs(void);
extern void xsim_sys_fgetattrlist(void);
extern void xsim_sys_getattrlist(void);
extern void xsim_sys_getattrlistbulk(void);
extern void xsim_sys_initgroups(void);
extern void xsim_sys_posix_spawn(void);
extern void xsim_sysctlbyname_bootargs(void);
extern void xsim_sys_access_extended(void);
extern void xsim_sys_ffsctl(void);
extern void xsim_sys_settid(void);
extern void xsim_sys_gettid(void);
extern void xsim_sys_iopolicysys(void);
extern void xsim_sys_proc_info(void);
extern void xsim_sys_bsdthread_create(void);
extern void xsim_sys_kevent_qos(void);
extern void xsim_sys_kevent_id(void);
extern void xsim_sys_sandbox_ms(void);
extern void xsim_sys_recvmsg_nocancel(void);
extern void xsim_sys_sendmsg_nocancel(void);
extern void xsim_sys_recvfrom_nocancel(void);
extern void xsim_sys_accept_nocancel(void);
extern void xsim_sys_connect_nocancel(void);
extern void xsim_sys_sendto_nocancel(void);
extern void xsim_sys_fileport_makeport(void);
extern void xsim_sys_fileport_makefd(void);
extern void xsim_sys_getattrlistat(void);
extern void xsim_sys_renameatx_np(void);
extern void xsim_sys_kqueue_workloop_ctl(void);
#include <darling/emulation/xnu_syscall/bsd/bsd_syscall_table.h>
#include <stdint.h>
#include <darling/emulation/conversion/duct_errno.h>

/* No Darwin persona subsystem exists in Darling; return -ENOSYS directly
 * without logging Unimplemented syscall (494) via __unknown_syscall. */
static long sys_persona(uint32_t operation, uint32_t flags, void* info, void* id, void* idlen, char* path)
{
	(void)operation;
	(void)flags;
	(void)info;
	(void)id;
	(void)idlen;
	(void)path;
	return -ENOSYS;
}

/* No filesystem here has quotas, which XNU reports like this. */
static long sys_quotactl(const char* path, int command, int id, void* address)
{
	(void)path;
	(void)command;
	(void)id;
	(void)address;
	return -ENOTSUP;
}

/* XNU requires root or an entitlement for all commands, except those about freezing a process on iOS devices. */
static long sys_memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void* buffer, unsigned long size)
{
	(void)command;
	(void)pid;
	(void)flags;
	(void)buffer;
	(void)size;
	return -EPERM;
}

/* os_proc_available_memory(): 0, as on macOS and in its simulators, where processes have no memory limit. */
static long sys_memorystatus_available_memory(void)
{
	return 0;
}

#include <stddef.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

/* XSIM_WORK_INTERVAL_CTL_BEGIN */
enum {
	XSIM_WI_OP_CREATE = 1u,
	XSIM_WI_OP_DESTROY = 2u,
	XSIM_WI_OP_NOTIFY = 3u,
	XSIM_WI_OP_CREATE2 = 4u,
	XSIM_WI_FLAG_GROUP = 0x2u,
	XSIM_WI_FLAG_UNRESTRICTED = 0x4u,
	XSIM_WI_FLAG_IGNORED = 0x20u,
	XSIM_WI_FLAG_FINISH_AT_DEADLINE = 0x40u,
	XSIM_WI_TYPE_MASK = 0xF0000000u,
	XSIM_WI_TYPE_CA_CLIENT = (0x3u << 28),
	XSIM_WI_SUPPORTED_FLAGS_MASK = (XSIM_WI_TYPE_MASK | XSIM_WI_FLAG_UNRESTRICTED | XSIM_WI_FLAG_IGNORED | XSIM_WI_FLAG_FINISH_AT_DEADLINE),
	XSIM_WI_SLOTS = 256
};

struct xsim_wi_create_params {
	uint64_t wicp_id;
	uint32_t wicp_port;
	uint32_t wicp_create_flags;
};

struct xsim_wi_notification {
	uint64_t start;
	uint64_t finish;
	uint64_t deadline;
	uint64_t next_start;
	uint32_t notify_flags;
	uint32_t create_flags;
};

struct xsim_wi_slot {
	uint32_t pid;
	uint32_t tid;
	uint64_t id;
	uint32_t create_flags;
	uint32_t last_notify_flags;
	uint64_t last_start;
	uint64_t last_finish;
	uint64_t last_deadline;
	uint64_t last_next_start;
	uint8_t active;
};

static uint64_t xsim_wi_lock_owner = 0;
static struct xsim_wi_slot xsim_wi_slots[XSIM_WI_SLOTS];
static uint32_t xsim_wi_table_pid = 0;
static uint64_t xsim_wi_next_id = 1;

static void xsim_wi_acquire(uint32_t pid, uint32_t tid)
{
	uint64_t me = ((uint64_t)pid << 32) | (uint64_t)tid;
	for (;;) {
		uint64_t expected = 0;
		if (__atomic_compare_exchange_n(&xsim_wi_lock_owner, &expected, me, 0,
		                                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
			return;
		if ((uint32_t)(expected >> 32) != pid) {
			/* Reclaim stale lock word copied across fork() into a new PID. */
			if (__atomic_compare_exchange_n(&xsim_wi_lock_owner, &expected, me, 0,
			                                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
				return;
		}
#if defined(__i386__) || defined(__x86_64__)
		__builtin_ia32_pause();
#endif
	}
}

static void xsim_wi_release(void)
{
	__atomic_store_n(&xsim_wi_lock_owner, 0ULL, __ATOMIC_RELEASE);
}

static void xsim_wi_sync_pid_locked(uint32_t pid)
{
	if (xsim_wi_table_pid != pid) {
		for (size_t i = 0; i < XSIM_WI_SLOTS; ++i)
			xsim_wi_slots[i] = (struct xsim_wi_slot){ 0 };
		xsim_wi_table_pid = pid;
		if (xsim_wi_next_id == 0)
			xsim_wi_next_id = 1;
	}
}

static void xsim_wi_reclaim_dead_locked(uint32_t pid, uint32_t current_tid)
{
	for (size_t i = 0; i < XSIM_WI_SLOTS; ++i) {
		if (!xsim_wi_slots[i].active)
			continue;
		if (xsim_wi_slots[i].tid == current_tid)
			continue;
		long alive = LINUX_SYSCALL(__NR_tgkill, (long)pid, (long)xsim_wi_slots[i].tid, 0L);
		if (alive == -LINUX_ESRCH)
			xsim_wi_slots[i] = (struct xsim_wi_slot){ 0 };
	}
}

/* Truthful XNU work_interval_ctl (syscall 499) for non-joinable intervals.
 * Mirrors XNU xnu-12377.1.9 bsd/kern/sys_work_interval.c and osfmk/kern/work_interval.c
 * (plus x86_64 pmCPU.c machine_work_interval_notify). Joinable/group/workload operations
 * have no host scheduler backend and continue to return -ENOTSUP. */
static long sys_work_interval_ctl(uint32_t operation, uint64_t work_interval_id, void* arg, size_t len)
{
	if (operation == XSIM_WI_OP_CREATE)
		return -ENOTSUP;

	if (operation != XSIM_WI_OP_CREATE2 &&
	    operation != XSIM_WI_OP_DESTROY &&
	    operation != XSIM_WI_OP_NOTIFY)
		return -ENOTSUP;

	uint32_t pid = (uint32_t)LINUX_SYSCALL(__NR_getpid);
	uint32_t tid = (uint32_t)LINUX_SYSCALL(__NR_gettid);

	if (operation == XSIM_WI_OP_CREATE2) {
		if (arg == NULL || work_interval_id != 0 || len < sizeof(struct xsim_wi_create_params))
			return -EINVAL;

		struct xsim_wi_create_params params = *(const struct xsim_wi_create_params*)arg;
		uint32_t flags = params.wicp_create_flags;

		if ((flags & XSIM_WI_TYPE_MASK) == XSIM_WI_TYPE_CA_CLIENT && (flags & XSIM_WI_FLAG_GROUP))
			return -EINVAL;
		if ((flags & ~XSIM_WI_SUPPORTED_FLAGS_MASK) != 0)
			return -ENOTSUP;

		xsim_wi_acquire(pid, tid);
		xsim_wi_sync_pid_locked(pid);
		xsim_wi_reclaim_dead_locked(pid, tid);

		int free_idx = -1;
		for (int i = 0; i < XSIM_WI_SLOTS; ++i) {
			if (!xsim_wi_slots[i].active) {
				if (free_idx < 0)
					free_idx = i;
				continue;
			}
			if (xsim_wi_slots[i].tid == tid) {
				xsim_wi_release();
				return -EALREADY;
			}
			if ((flags & XSIM_WI_TYPE_MASK) == XSIM_WI_TYPE_CA_CLIENT &&
			    (xsim_wi_slots[i].create_flags & XSIM_WI_TYPE_MASK) == XSIM_WI_TYPE_CA_CLIENT) {
				xsim_wi_release();
				return -EALREADY;
			}
		}

		if (free_idx < 0) {
			xsim_wi_release();
			return -ENOMEM;
		}

		uint64_t assigned_id = xsim_wi_next_id++;
		if (xsim_wi_next_id == 0)
			xsim_wi_next_id = 1;

		xsim_wi_slots[free_idx] = (struct xsim_wi_slot){
			.pid = pid,
			.tid = tid,
			.id = assigned_id,
			.create_flags = flags,
			.active = 1
		};
		xsim_wi_release();

		params.wicp_id = assigned_id;
		params.wicp_port = 0;
		params.wicp_create_flags = flags;
		*(struct xsim_wi_create_params*)arg = params;
		return 0;
	}

	if (operation == XSIM_WI_OP_DESTROY) {
		if (arg != NULL || work_interval_id == 0)
			return -EINVAL;

		xsim_wi_acquire(pid, tid);
		xsim_wi_sync_pid_locked(pid);
		long rc = -EINVAL;
		for (int i = 0; i < XSIM_WI_SLOTS; ++i) {
			if (xsim_wi_slots[i].active &&
			    xsim_wi_slots[i].tid == tid &&
			    xsim_wi_slots[i].id == work_interval_id) {
				xsim_wi_slots[i] = (struct xsim_wi_slot){ 0 };
				rc = 0;
				break;
			}
		}
		xsim_wi_release();
		return rc;
	}

	/* XSIM_WI_OP_NOTIFY */
	if (arg == NULL || work_interval_id == 0 || len < sizeof(struct xsim_wi_notification))
		return -EINVAL;

	struct xsim_wi_notification note = *(const struct xsim_wi_notification*)arg;
	xsim_wi_acquire(pid, tid);
	xsim_wi_sync_pid_locked(pid);
	long rc = -EINVAL;
	for (int i = 0; i < XSIM_WI_SLOTS; ++i) {
		if (xsim_wi_slots[i].active &&
		    xsim_wi_slots[i].tid == tid &&
		    xsim_wi_slots[i].id == work_interval_id) {
			xsim_wi_slots[i].last_start = note.start;
			xsim_wi_slots[i].last_finish = note.finish;
			xsim_wi_slots[i].last_deadline = note.deadline;
			xsim_wi_slots[i].last_next_start = note.next_start;
			xsim_wi_slots[i].last_notify_flags = note.notify_flags;
			rc = 0;
			break;
		}
	}
	xsim_wi_release();
	return rc;
}
/* XSIM_WORK_INTERVAL_CTL_END */

#include <darling/emulation/xnu_syscall/bsd/impl/aio/aio.h>
#include <darling/emulation/xnu_syscall/bsd/impl/audit/audit_addr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/audit/auditon.h>
#include <darling/emulation/xnu_syscall/bsd/impl/audit/audit.h>
#include <darling/emulation/xnu_syscall/bsd/impl/audit/audit_session_join.h>
#include <darling/emulation/xnu_syscall/bsd/impl/audit/audit_session_port.h>
#include <darling/emulation/xnu_syscall/bsd/impl/audit/audit_session_self.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_create.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_ctl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_register.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/bsdthread_terminate.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/disable_threadsignal.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_canceled.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_chdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_fchdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_kill.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_markcancel.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/workq_kernreturn.h>
#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/workq_open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/conf/fpathconf.h>
#include <darling/emulation/xnu_syscall/bsd/impl/conf/pathconf.h>
#include <darling/emulation/xnu_syscall/bsd/impl/dirent/getdirentries.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/change_fdguard_np.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_close_np.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_kqueue_np.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_open_np.h>
#include <darling/emulation/xnu_syscall/bsd/impl/hfs/stub.h>
#include <darling/emulation/xnu_syscall/bsd/impl/ioctl/ioctl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kevent.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kevent64.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kevent_qos.h>
#include <darling/emulation/xnu_syscall/bsd/impl/kqueue/kqueue.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/abort_with_payload.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/mremap_encrypted.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mach/mach_eventlink.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/clonefile.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/csops.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/csrctl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/fileport_makefd.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/fileport_makeport.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/fsctl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/fsgetpath.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/getentropy.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/gethostuuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/getlogin.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/getrlimit.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/getrusage.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/iopolicysys.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/kdebug_trace.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/mac_syscall.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/os_fault_with_payload.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/proc_info.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/ptrace.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/reboot.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/setlogin.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/setrlimit.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/shared_region_check_np.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/syscall.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/sysctl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/thread_selfcounts.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/thread_selfid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/thread_selfusage.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/madvise.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/msync.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mount/unmount.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/accept.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/bind.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/connect.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/getpeername.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockname.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockopt.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/listen.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/recvfrom.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/recvmsg.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendmsg.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendfile.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/msg_x.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/necp.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendto.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/setsockopt.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/shutdown.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/socket.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/socketpair.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/execve.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/fork.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/getpriority.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/posix_spawn.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/setpriority.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/task_inspect_for_pid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/task_read_for_pid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/vfork.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/wait4.h>
#include <darling/emulation/xnu_syscall/bsd/impl/process/waitid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_cvbroad.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_cvclrprepost.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_cvsignal.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_cvwait.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_mutexdrop.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_mutexwait.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_rw_rdlock.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_rw_unlock.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/psynch_rw_wrlock.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/ulock_wait.h>
#include <darling/emulation/xnu_syscall/bsd/impl/psynch/ulock_wake.h>
#include <darling/emulation/xnu_syscall/bsd/impl/select/poll.h>
#include <darling/emulation/xnu_syscall/bsd/impl/select/pselect.h>
#include <darling/emulation/xnu_syscall/bsd/impl/select/select.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/kill.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigaction.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigaltstack.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigpending.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigprocmask.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigreturn.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigsuspend.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigwait.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat64_extended.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstatfs.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/getfsstat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/lstat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/lstat64_extended.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/mkdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/mkdirat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/mkfifo.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/mkfifoat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/rmdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/stat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/stat64_extended.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/statfs.h>
#include <darling/emulation/xnu_syscall/bsd/impl/synch/semwait_signal.h>
#include <darling/emulation/xnu_syscall/bsd/impl/sysv_sem/semctl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/sysv_sem/semget.h>
#include <darling/emulation/xnu_syscall/bsd/impl/sysv_sem/semop.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/futimes.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/getitimer.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/gettimeofday.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/ntp_adjtime.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/ntp_gettime.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/setitimer.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/utimes.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/access.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chflags.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chmod.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chmod_extended.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chown.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chroot.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup2.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/exit.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/faccessat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchdir.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchflags.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmod.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmodat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmod_extended.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchown.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchownat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fdatasync.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/flock.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fsync.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/ftruncate.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getdtablesize.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getegid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getgroups.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpgid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpgrp.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getppid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getsid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/gettid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/initgroups.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/issetugid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/lchown.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/link.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/linkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/lseek.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/mknod.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/mknodat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pipe.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pread.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/preadv.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pwrite.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pwritev.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlink.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readlinkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/readv.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/rename.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/renameat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/renameatx_np.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setegid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/seteuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setgid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setgroups.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setpgid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setsid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/settid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/setuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/symlink.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/symlinkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/sync.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/truncate.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/umask.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/unlink.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/unlinkat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/write.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/writev.h>
#include <darling/emulation/xnu_syscall/bsd/impl/wrapped/sem_close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/wrapped/sem_open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/wrapped/sem_post.h>
#include <darling/emulation/xnu_syscall/bsd/impl/wrapped/sem_trywait.h>
#include <darling/emulation/xnu_syscall/bsd/impl/wrapped/sem_unlink.h>
#include <darling/emulation/xnu_syscall/bsd/impl/wrapped/sem_wait.h>
#include <darling/emulation/xnu_syscall/bsd/impl/wrapped/shm_open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/wrapped/shm_unlink.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fgetattrlist.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fgetxattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/flistxattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fremovexattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fsetattrlist.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fsetxattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/getattrlist.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/getattrlistat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/getattrlistbulk.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/getxattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/listxattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/removexattr.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/setattrlist.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/setattrlistat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/xattr/setxattr.h>

long sys_process_policy(int scope, int action, int policy, int subtype, void* attrp, int pid, unsigned long long tid);

void* __bsd_syscall_table[BSD_SYSCALL_TABLE_SIZE] = {
	[0] = sys_syscall,
	[1] = sys_exit,
	[2] = sys_fork,
	[3] = sys_read,
	[4] = sys_write,
	[5] = sys_open,
	[6] = sys_close,
	[7] = sys_wait4,
	[9] = sys_link,
	[10] = sys_unlink,
	[12] = sys_chdir,
	[13] = sys_fchdir,
	[14] = sys_mknod,
	[15] = sys_chmod,
	[16] = sys_chown,
	[18] = sys_getfsstat,
	[20] = sys_getpid,
#ifndef VARIANT_DYLD
	[23] = xsim_sys_setuid,
#else
	[23] = sys_setuid,
#endif
#ifndef VARIANT_DYLD
	[24] = xsim_sys_getuid,
#else
	[24] = sys_getuid,
#endif
#ifndef VARIANT_DYLD
	[25] = xsim_sys_geteuid,
#else
	[25] = sys_geteuid,
#endif
	[26] = sys_ptrace,
#ifndef VARIANT_DYLD
	[27] = xsim_sys_recvmsg,
#else
	[27] = sys_recvmsg,
#endif
#ifndef VARIANT_DYLD
	[28] = xsim_sys_sendmsg,
#else
	[28] = sys_sendmsg,
#endif
#ifndef VARIANT_DYLD
	[29] = xsim_sys_recvfrom,
#else
	[29] = sys_recvfrom,
#endif
#ifndef VARIANT_DYLD
	[30] = xsim_sys_accept,
#else
	[30] = sys_accept,
#endif
#ifndef VARIANT_DYLD
	[31] = xsim_sys_getpeername,
#else
	[31] = sys_getpeername,
#endif
#ifndef VARIANT_DYLD
	[32] = xsim_sys_getsockname,
#else
	[32] = sys_getsockname,
#endif
	[33] = sys_access,
	[34] = sys_chflags,
	[35] = sys_fchflags,
	[36] = sys_sync,
#ifndef VARIANT_DYLD
	[37] = xsim_process_kill,
#else
	[37] = sys_kill,
#endif
	[39] = sys_getppid,
	[41] = sys_dup,
	[42] = sys_pipe,
#ifndef VARIANT_DYLD
	[43] = xsim_sys_getegid,
#else
	[43] = sys_getegid,
#endif
	[46] = sys_sigaction,
#ifndef VARIANT_DYLD
	[47] = xsim_sys_getgid,
#else
	[47] = sys_getgid,
#endif
	[48] = sys_sigprocmask,
	[49] = sys_getlogin,
	[50] = sys_setlogin,
	[52] = sys_sigpending,
	[53] = sys_sigaltstack,
	[54] = sys_ioctl,
	[55] = sys_reboot,
	[57] = sys_symlink,
	[58] = sys_readlink,
	[59] = sys_execve,
	[60] = sys_umask,
	[61] = sys_chroot,
	[65] = sys_msync,
	[66] = sys_vfork,
	[73] = sys_munmap,
	[74] = sys_mprotect,
	[75] = sys_madvise,
	[78] = sys_mincore,
#ifndef VARIANT_DYLD
	[79] = xsim_sys_getgroups,
#else
	[79] = sys_getgroups,
#endif
#ifndef VARIANT_DYLD
	[80] = xsim_sys_setgroups,
#else
	[80] = sys_setgroups,
#endif
	[81] = sys_getpgrp,
	[82] = sys_setpgid,
	[83] = sys_setitimer,
	[86] = sys_getitimer,
	[89] = sys_getdtablesize,
	[90] = sys_dup2,
	[92] = sys_fcntl,
	[93] = sys_select,
	[95] = sys_fsync,
#ifndef VARIANT_DYLD
	[96] = xsim_sys_setpriority,
#else
	[96] = sys_setpriority,
#endif
	[97] = sys_socket,
#ifndef VARIANT_DYLD
	[98] = xsim_sys_connect,
#else
	[98] = sys_connect,
#endif
	[100] = sys_getpriority,
#ifndef VARIANT_DYLD
	[104] = xsim_sys_bind,
#else
	[104] = sys_bind,
#endif
	[105] = sys_setsockopt,
	[106] = sys_listen,
	[111] = sys_sigsuspend,
	[116] = sys_gettimeofday,
	[117] = sys_getrusage,
	[118] = sys_getsockopt,
	[120] = sys_readv,
	[121] = sys_writev,
	[123] = sys_fchown,
	[124] = sys_fchmod,
	[128] = sys_rename,
	[131] = sys_flock,
	[132] = sys_mkfifo,
#ifndef VARIANT_DYLD
	[133] = xsim_sys_sendto,
#else
	[133] = sys_sendto,
#endif
	[134] = sys_shutdown,
	[135] = sys_socketpair,
	[136] = sys_mkdir,
	[137] = sys_rmdir,
	[138] = sys_utimes,
	[139] = sys_futimes,
	[142] = sys_gethostuuid,
	[147] = sys_setsid,
	[151] = sys_getpgid,
	[153] = sys_pread,
	[154] = sys_pwrite,
	[157] = sys_statfs,
	[158] = sys_fstatfs,
	[159] = sys_unmount,
	[165] = sys_quotactl,
#ifndef VARIANT_DYLD
	[169] = xsim_sys_csops,
#else
	[169] = sys_csops,
#endif
#ifndef VARIANT_DYLD
	[170] = xsim_sys_csops_audittoken,
#else
	[170] = sys_csops_audittoken,
#endif
	[173] = sys_waitid,
	[179] = sys_kdebug_trace64,
	[180] = sys_kdebug_trace,
#ifndef VARIANT_DYLD
	[181] = xsim_sys_setgid,
#else
	[181] = sys_setgid,
#endif
#ifndef VARIANT_DYLD
	[182] = xsim_sys_setegid,
#else
	[182] = sys_setegid,
#endif
#ifndef VARIANT_DYLD
	[183] = xsim_sys_seteuid,
#else
	[183] = sys_seteuid,
#endif
	[184] = sys_sigreturn,
	[186] = sys_thread_selfcounts,
	[187] = sys_fdatasync,
	[188] = sys_stat,
	[189] = sys_fstat,
	[190] = sys_lstat,
	[191] = sys_pathconf,
	[192] = sys_fpathconf,
	[194] = sys_getrlimit,
	[195] = sys_setrlimit,
	[196] = sys_getdirentries,
	[197] = sys_mmap,
	[199] = sys_lseek,
	[200] = sys_truncate,
	[201] = sys_ftruncate,
#ifndef VARIANT_DYLD
	[202] = xsim_sysctl_bootargs,
#else
	[202] = sys_sysctl,
#endif
	[203] = sys_mlock,
	[204] = sys_munlock,
	[216] = sys_open_dprotected_np,
	[218] = sys_openat_dprotected_np,
	[217] = sys_statv,
	[219] = sys_fstatv,
#ifndef VARIANT_DYLD
	[220] = xsim_sys_getattrlist,
#else
	[220] = sys_getattrlist,
#endif
	[221] = sys_setattrlist,
	[222] = sys_getdirentriesattr,
	[223] = sys_exchangedata,
	[225] = sys_searchfs,
	[226] = sys_delete,
	[227] = sys_copyfile,
#ifndef VARIANT_DYLD
	[228] = xsim_sys_fgetattrlist,
#else
	[228] = sys_fgetattrlist,
#endif
	[229] = sys_fsetattrlist,
	[230] = sys_poll,
	[234] = sys_getxattr,
	[235] = sys_fgetxattr,
	[236] = sys_setxattr,
	[237] = sys_fsetxattr,
	[238] = sys_removexattr,
	[239] = sys_fremovexattr,
	[240] = sys_listxattr,
	[241] = sys_flistxattr,
	[242] = sys_fsctl,
#ifndef VARIANT_DYLD
	[243] = xsim_sys_initgroups,
#else
	[243] = sys_initgroups,
#endif
#ifndef VARIANT_DYLD
	[244] = xsim_sys_posix_spawn,
#else
	[244] = sys_posix_spawn,
#endif
	[250] = sys_minherit,
	[254] = sys_semctl,
	[255] = sys_semget,
	[256] = sys_semop,
	[266] = sys_shm_open,
	[267] = sys_shm_unlink,
	[268] = sys_sem_open,
	[269] = sys_sem_close,
	[270] = sys_sem_unlink,
	[271] = sys_sem_wait,
	[272] = sys_sem_trywait,
	[273] = sys_sem_post,
#ifndef VARIANT_DYLD
	[274] = xsim_sysctlbyname_bootargs,
#else
	[274] = sys_sysctlbyname,
#endif
	[282] = sys_chmod_extended,
	[283] = sys_fchmod_extended,
#ifndef VARIANT_DYLD
	[285] = xsim_sys_settid,
#else
	[285] = sys_settid,
#endif
#ifndef VARIANT_DYLD
	[286] = xsim_sys_gettid,
#else
	[286] = sys_gettid,
#endif
	[294] = sys_shared_region_check_np,
	[301] = sys_psynch_mutexwait,
	[302] = sys_psynch_mutexdrop,
	[303] = sys_psynch_cvbroad,
	[304] = sys_psynch_cvsignal,
	[305] = sys_psynch_cvwait,
	[306] = sys_psynch_rw_rdlock,
	[307] = sys_psynch_rw_wrlock,
	[308] = sys_psynch_rw_unlock,
	[310] = sys_getsid,
	[312] = sys_psynch_cvclrprepost,
	[313] = sys_aio_fsync,
	[314] = sys_aio_return,
	[315] = sys_aio_suspend,
	[316] = sys_aio_cancel,
	[317] = sys_aio_error,
	[318] = sys_aio_read,
	[319] = sys_aio_write,
	[320] = sys_lio_listio,
#ifndef VARIANT_DYLD
	[322] = xsim_sys_iopolicysys,
#else
	[322] = sys_iopolicysys,
#endif
	[323] = sys_process_policy,
	[327] = sys_issetugid,
	[328] = sys_pthread_kill,
	[329] = sys_sigprocmask, // __pthread_sigmask
	[330] = sys_sigwait,
	[331] = sys_disable_threadsignal,
	[332] = sys_pthread_markcancel,
	[333] = sys_pthread_canceled,
	[334] = sys_semwait_signal,
#ifndef VARIANT_DYLD
	[336] = xsim_sys_proc_info,
#else
	[336] = sys_proc_info,
#endif
	[337] = sys_sendfile,
	[338] = sys_stat64,
	[339] = sys_fstat64,
	[340] = sys_lstat64,
	[341] = sys_stat64_extended,
	[342] = sys_lstat64_extended,
	[343] = sys_fstat64_extended,
	[344] = sys_getdirentries64,
	[345] = sys_statfs64,
	[346] = sys_fstatfs64,
	[347] = sys_getfsstat64,
	[348] = sys_pthread_chdir,
	[349] = sys_pthread_fchdir,
	[350] = sys_audit,
	[351] = sys_auditon,
	[357] = sys_getaudit_addr,
	[358] = sys_setaudit_addr,
#ifndef VARIANT_DYLD
	[360] = xsim_sys_bsdthread_create,
#else
	[360] = sys_bsdthread_create,
#endif
	[361] = sys_bsdthread_terminate,
	[362] = sys_kqueue,
	[363] = sys_kevent,
	[364] = sys_lchown,
	[366] = sys_bsdthread_register,
	[367] = sys_workq_open,
	[368] = sys_workq_kernreturn,
	[369] = sys_kevent64,
	[372] = sys_thread_selfid,
#ifndef VARIANT_DYLD
	[374] = xsim_sys_kevent_qos,
#else
	[374] = sys_kevent_qos,
#endif
	[480] = sys_recvmsg_x,
	[481] = sys_sendmsg_x,
	[496] = sys_mach_eventlink_signal,
	[497] = sys_mach_eventlink_wait_until,
	[498] = sys_mach_eventlink_signal_wait_until,
	[394] = sys_pselect,
	[395] = sys_pselect_nocancel,
	[396] = sys_read_nocancel,
	[397] = sys_write_nocancel,
	[398] = sys_open_nocancel,
	[399] = sys_close_nocancel,
	[400] = sys_wait4_nocancel,
#ifndef VARIANT_DYLD
	[401] = xsim_sys_recvmsg_nocancel,
#else
	[401] = sys_recvmsg_nocancel,
#endif
#ifndef VARIANT_DYLD
	[402] = xsim_sys_sendmsg_nocancel,
#else
	[402] = sys_sendmsg_nocancel,
#endif
#ifndef VARIANT_DYLD
	[403] = xsim_sys_recvfrom_nocancel,
#else
	[403] = sys_recvfrom_nocancel,
#endif
#ifndef VARIANT_DYLD
	[404] = xsim_sys_accept_nocancel,
#else
	[404] = sys_accept_nocancel,
#endif
	[405] = sys_msync_nocancel,
	[406] = sys_fcntl_nocancel,
	[407] = sys_select_nocancel,
	[408] = sys_fsync_nocancel,
#ifndef VARIANT_DYLD
	[409] = xsim_sys_connect_nocancel,
#else
	[409] = sys_connect_nocancel,
#endif
	[410] = sys_sigsuspend_nocancel,
	[411] = sys_readv_nocancel,
	[412] = sys_writev_nocancel,
#ifndef VARIANT_DYLD
	[413] = xsim_sys_sendto_nocancel,
#else
	[413] = sys_sendto_nocancel,
#endif
	[414] = sys_pread_nocancel,
	[415] = sys_pwrite_nocancel,
	[416] = sys_waitid_nocancel,
	[417] = sys_poll_nocancel,
	[420] = sys_sem_wait_nocancel,
	[421] = sys_aio_suspend_nocancel,
	[422] = sys_sigwait_nocancel,
	[423] = sys_semwait_signal_nocancel,
	[427] = sys_fsgetpath,
	[428] = sys_audit_session_self,
	[429] = sys_audit_session_join,
#ifndef VARIANT_DYLD
	[430] = xsim_sys_fileport_makeport,
#else
	[430] = sys_fileport_makeport,
#endif
#ifndef VARIANT_DYLD
	[431] = xsim_sys_fileport_makefd,
#else
	[431] = sys_fileport_makefd,
#endif
	[432] = sys_audit_session_port,
	[440] = sys_memorystatus_control,
	[441] = sys_guarded_open_np,
	[442] = sys_guarded_close_np,
	[443] = sys_guarded_kqueue_np,
	[444] = sys_change_fdguard_np,
	[447] = sys_connectx,
	[448] = sys_disconnectx,
#ifndef VARIANT_DYLD
	[461] = xsim_sys_getattrlistbulk,
#else
	[461] = sys_getattrlistbulk,
#endif
	[462] = sys_clonefileat,
	[463] = sys_openat,
	[464] = sys_openat_nocancel,
	[465] = sys_renameat,
	[466] = sys_faccessat,
	[467] = sys_fchmodat,
	[468] = sys_fchownat,
	[469] = sys_fstatat,
	[470] = sys_fstatat64,
	[471] = sys_linkat,
	[472] = sys_unlinkat,
	[473] = sys_readlinkat,
	[474] = sys_symlinkat,
	[475] = sys_mkdirat,
#ifndef VARIANT_DYLD
	[476] = xsim_sys_getattrlistat,
#else
	[476] = sys_getattrlistat,
#endif
	[478] = sys_bsdthread_ctl,
	[482] = sys_thread_selfusage,
	[483] = sys_csrctl,
	[484] = sys_guarded_open_dprotected_np,
	[485] = sys_guarded_write_np,
	[486] = sys_guarded_pwrite_np,
	[487] = sys_guarded_writev_np,
	[494] = sys_persona,
	[499] = sys_work_interval_ctl,
	[500] = sys_getentropy,
	[501] = sys_necp_open,
	[502] = sys_necp_client_action,
	[515] = sys_ulock_wait,
	[516] = sys_ulock_wake,
	[517] = sys_fclonefileat,
	[489] = sys_mremap_encrypted,
	[520] = sys_terminate_with_payload,
	[521] = sys_abort_with_payload,
	[524] = sys_setattrlistat,
	[527] = sys_ntp_adjtime,
	[528] = sys_ntp_gettime,
	[529] = sys_os_fault_with_payload,
	[534] = sys_memorystatus_available_memory,
	[538] = sys_task_inspect_for_pid,
	[539] = sys_task_read_for_pid,
	[540] = sys_preadv,
	[541] = sys_pwritev,
	[542] = sys_preadv_nocancel,
	[543] = sys_pwritev_nocancel,
	[544] = sys_ulock_wait2,
#ifndef VARIANT_DYLD
	[126] = xsim_sys_setreuid,
	[127] = xsim_sys_setregid,
	[245] = xsim_sys_ffsctl,
	[284] = xsim_sys_access_extended,
	[375] = xsim_sys_kevent_id,
	[381] = xsim_sys_sandbox_ms,
	[488] = xsim_sys_renameatx_np,
	[530] = xsim_sys_kqueue_workloop_ctl,
	[545] = sys_proc_info_extended_id,
#else
	[245] = sys_ffsctl,
	[381] = sys___mac_syscall,
	[488] = sys_renameatx_np,
#endif
	[553] = sys_mkfifoat,
	[554] = sys_mknodat,
};
