#ifndef _XSIM_LINUX_COMPAT_H_
#define _XSIM_LINUX_COMPAT_H_

#include <stddef.h>
#include <stdint.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darlingserver/rpc.h>

#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif

#ifndef LINUX_AT_FDCWD
#define LINUX_AT_FDCWD -100
#endif

#ifndef LINUX_SIGCHLD
#define LINUX_SIGCHLD 17
#endif

#if defined(__aarch64__) || defined(__arm64__)
#define XSIM_DSERVER_ARCH 4u
#define XSIM_LINUX_O_DIRECTORY 040000
#define XSIM_LINUX_O_NOFOLLOW 0100000
#else
#if defined(__x86_64__)
#define XSIM_DSERVER_ARCH 2u
#elif defined(__i386__)
#define XSIM_DSERVER_ARCH 1u
#else
#define XSIM_DSERVER_ARCH 3u
#endif
#define XSIM_LINUX_O_DIRECTORY 0200000
#define XSIM_LINUX_O_NOFOLLOW 0400000
#endif

#define XSIM_LINUX_O_RDONLY 0
#define XSIM_LINUX_O_RDWR 2
#define XSIM_LINUX_O_NONBLOCK 04000
#define XSIM_LINUX_O_CLOEXEC 02000000
#define XSIM_LINUX_O_PATH 010000000
#define XSIM_LINUX_O_TMPFILE (020000000 | XSIM_LINUX_O_DIRECTORY)

/* Direct darlingserver RPC names replacing M1 wrapper renames. */
#define xsim_watchports_rpc dserver_rpc_watchports
#define xsim_kqchan_io_rpc dserver_rpc_kqchan_mach_port_io
#define xsim_fileport_rpc dserver_rpc_fileport
#define xsim_workloop_sync_ipc_rpc dserver_rpc_workloop_sync_ipc
#define xsim_workloop_sync_ipc_backend_rpc dserver_rpc_workloop_sync_ipc_backend
#define xsim_sandbox_rpc dserver_rpc_sandbox
#define xsim_csops_status_rpc dserver_rpc_csops_status
#define xsim_filesystem_identity_rpc dserver_rpc_filesystem_identity

#define xsim_syscall(nr, a1, a2, a3, a4, a5, a6) \
    linux_syscall((long)(a1), (long)(a2), (long)(a3), (long)(a4), (long)(a5), (long)(a6), (int)(nr))

struct xsim_linux_timespec {
    long tv_sec;
    long tv_nsec;
};

static inline long xsim_sys_linux_fork(void)
{
#ifdef __NR_fork
    return xsim_syscall(__NR_fork, 0, 0, 0, 0, 0, 0);
#else
    return xsim_syscall(__NR_clone, LINUX_SIGCHLD, 0, 0, 0, 0, 0);
#endif
}

static inline long xsim_sys_linux_poll(void *fds, unsigned long nfds, int timeout_ms)
{
#ifdef __NR_poll
    return xsim_syscall(__NR_poll, fds, nfds, timeout_ms, 0, 0, 0);
#else
    struct xsim_linux_timespec ts;
    struct xsim_linux_timespec *tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (timeout_ms % 1000) * 1000000L;
        tsp = &ts;
    }
    return xsim_syscall(__NR_ppoll, fds, nfds, tsp, 0, 8, 0);
#endif
}

static inline long xsim_sys_linux_nanosleep(const void *req, void *rem)
{
#ifdef __NR_nanosleep
    return xsim_syscall(__NR_nanosleep, req, rem, 0, 0, 0, 0);
#else
    return xsim_syscall(__NR_clock_nanosleep, 0 /* CLOCK_REALTIME */, 0, req, rem, 0, 0);
#endif
}

static inline long xsim_sys_linux_epoll_wait(int epfd, void *events, int maxevents, int timeout_ms)
{
#ifdef __NR_epoll_wait
    return xsim_syscall(__NR_epoll_wait, epfd, events, maxevents, timeout_ms, 0, 0);
#else
    return xsim_syscall(__NR_epoll_pwait, epfd, events, maxevents, timeout_ms, 0, 8);
#endif
}

static inline long xsim_sys_linux_stat_path(const char *path, void *buf)
{
#ifdef __NR_stat
    return xsim_syscall(__NR_stat, path, buf, 0, 0, 0, 0);
#else
    return xsim_syscall(__NR_newfstatat, LINUX_AT_FDCWD, path, buf, 0, 0, 0);
#endif
}

static inline long xsim_sys_linux_fstat(int fd, void *buf)
{
#if defined(__x86_64__) && defined(__NR_fstat)
    return xsim_syscall(__NR_fstat, fd, buf, 0, 0, 0, 0);
#else
    return xsim_syscall(__NR_newfstatat, fd, "", buf, 0x1000, 0, 0);
#endif
}

static inline long xsim_sys_linux_readlink(const char *path, char *buf, size_t len)
{
#ifdef __NR_readlink
    return xsim_syscall(__NR_readlink, path, buf, len, 0, 0, 0);
#else
    return xsim_syscall(__NR_readlinkat, LINUX_AT_FDCWD, path, buf, len, 0, 0);
#endif
}

static inline uint32_t xsim_linux_stat_mode(const void *buf)
{
    const unsigned char *raw = (const unsigned char *)buf;
#if defined(__aarch64__) || defined(__arm64__)
    return *(const uint32_t *)(raw + 16);
#else
    return *(const uint32_t *)(raw + 24);
#endif
}

static inline uint64_t xsim_linux_stat_nlink(const void *buf)
{
    const unsigned char *raw = (const unsigned char *)buf;
#if defined(__aarch64__) || defined(__arm64__)
    return (uint64_t)*(const uint32_t *)(raw + 20);
#else
    return *(const uint64_t *)(raw + 16);
#endif
}

#endif /* _XSIM_LINUX_COMPAT_H_ */
