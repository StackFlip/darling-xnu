#ifdef VARIANT_DYLD
#define xsim_original_sys_connect sys_connect
#define xsim_original_sys_connect_nocancel sys_connect_nocancel
#endif
#include <darling/emulation/xnu_syscall/bsd/impl/network/connect.h>

#include <sys/socket.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/kernel_control.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_net_linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/bind.h>

extern void *memcpy(void *dest, const void *src, __SIZE_TYPE__ n);
extern __SIZE_TYPE__ strlen(const char* src);
extern char* strcpy(char* dest, const char* src);
extern char *strncpy(char *dest, const char *src, __SIZE_TYPE__ n);

// Must be included after strncpy
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

static long sys_connect_common(int fd, const void* name, int socklen, bool cancelable);

#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockopt.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/getpeername.h>

// QUIRK: on a non-blocking stream socket whose connection attempt has
// completed, a further connect() fails with EISCONN. Linux instead reports
// success once, because it treats the call as confirming the pending attempt.
// Evidence: black-box observation on macOS 26.7.3 (tier 2): the repeated call
// returns EALREADY while the attempt is pending and EISCONN afterwards, never 0;
// connect(2) documents EISCONN for an already connected socket.
// Test: tests/src/socket_nonblocking_connect.c (check_repeat_done and the
// repeated connect right after the connect started).
static int stream_already_connected(int fd)
{
	int type = 0, typelen = sizeof(type);
	long flags = LINUX_SYSCALL(__NR_fcntl, fd, 3 /*F_GETFL*/, 0);
	char peer[128];
	int peerlen = sizeof(peer);

	if (flags < 0 || !(flags & 0x800 /*O_NONBLOCK*/))
		return 0;
	if (sys_getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typelen) < 0 || type != SOCK_STREAM)
		return 0;
	return sys_getpeername(fd, peer, &peerlen) == 0;
}

long __attribute__((visibility("default"))) xsim_original_sys_connect(int fd, const void* name, int socklen)
{
	CANCELATION_POINT();
	return sys_connect_common(fd, name, socklen, true);
}

long __attribute__((visibility("default"))) xsim_original_sys_connect_nocancel(int fd, const void* name, int socklen)
{
	return sys_connect_common(fd, name, socklen, false);
}

static long sys_connect_common(int fd, const void* name, int socklen, bool cancelable)
{
	int ret;
	struct sockaddr_fixup* fixed;

	if (socklen <= 0 || socklen > 512)
		return -EINVAL;

	if (name && socklen >= 2 && ((const struct sockaddr *)name)->sa_family == AF_SYSTEM)
		return kernel_control_connect(fd, name, socklen);

	fixed = __builtin_alloca(sockaddr_fixup_size_from_bsd(name, socklen));
	int dir_fd;
	ret = socklen = sockaddr_fixup_from_bsd_for_call(fixed, name, socklen, &dir_fd);
	if (ret < 0)
		return ret;

	if (((const struct sockaddr*) name)->sa_family != AF_UNSPEC && stream_already_connected(fd)) {
		sockaddr_fixup_release(dir_fd);
		return -EISCONN;
	}

#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL_C(cancelable, LINUX_SYS_CONNECT, fd, fixed, socklen);
#else
	ret = LINUX_SYSCALL_C(cancelable, __NR_connect, fd, fixed, socklen);
#endif
	sockaddr_fixup_release(dir_fd);

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long sys_connectx(int s, const struct xsim_sa_endpoints *endpoints,
		  uint32_t associd, unsigned int flags,
		  const void *iov, unsigned int iovcnt,
		  size_t *len, uint32_t *connid)
{
	(void)associd;
	(void)flags;
	CANCELATION_POINT();

	if (!endpoints || !endpoints->sae_dstaddr || endpoints->sae_dstaddrlen == 0 ||
	    endpoints->sae_dstaddrlen > 512u)
		return -EINVAL;
	if (iovcnt > 0u && (!iov || !len))
		return -EINVAL;
	if (len != NULL)
		*len = 0;

	if (endpoints->sae_srcif != 0u) {
		int err = xsim_net_bind_fd_to_ifindex(s, endpoints->sae_srcif);
		if (err < 0)
			return err;
	}

	if (endpoints->sae_srcaddr != NULL && endpoints->sae_srcaddrlen > 0u) {
		long bret = sys_bind(s, endpoints->sae_srcaddr, (int)endpoints->sae_srcaddrlen);
		if (bret < 0)
			return bret;
	}

	long ret = sys_connect_nocancel(s, endpoints->sae_dstaddr, (int)endpoints->sae_dstaddrlen);
	if (ret == -EINPROGRESS) {
		if (connid != NULL)
			*connid = 1u;
		return -EINPROGRESS;
	}
	if (ret < 0)
		return ret;

	if (connid != NULL)
		*connid = 1u;

	if (iov != NULL && iovcnt > 0u) {
		long wret = LINUX_SYSCALL(__NR_writev, s, iov, iovcnt);
		if (wret < 0)
			return errno_linux_to_bsd((int)wret);
		if (len != NULL)
			*len = (size_t)wret;
	}
	return 0;
}

long sys_disconnectx(int s, uint32_t associd, uint32_t connid)
{
	CANCELATION_POINT();

	if (associd != 0u && associd != 0xffffffffu)
		return -EINVAL;
	if (connid != 0u && connid != 1u && connid != 0xffffffffu)
		return -EINVAL;

#ifdef __NR_socketcall
	long ret = LINUX_SYSCALL(__NR_socketcall, 13 /* LINUX_SYS_SHUTDOWN */, ((long[6]) { s, 2 }));
#else
	long ret = LINUX_SYSCALL(__NR_shutdown, s, 2 /* SHUT_RDWR */);
#endif
	if (ret < 0)
		return errno_linux_to_bsd((int)ret);
	return 0;
}
