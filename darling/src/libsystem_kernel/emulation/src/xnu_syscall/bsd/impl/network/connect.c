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

#ifndef VARIANT_DYLD
long xsim_original_sys_connect_nocancel(int fd, const void* name, int socklen);
#endif

long __attribute__((visibility("default"))) xsim_original_sys_connect(int fd, const void* name, int socklen)
{
	CANCELATION_POINT();
	return xsim_original_sys_connect_nocancel(fd, name, socklen);
}

long __attribute__((visibility("default"))) xsim_original_sys_connect_nocancel(int fd, const void* name, int socklen)
{
	int ret;
	struct sockaddr_fixup* fixed;

	if (socklen <= 0 || socklen > 512)
		return -EINVAL;

	fixed = __builtin_alloca(sockaddr_fixup_size_from_bsd(name, socklen));
	ret = socklen = sockaddr_fixup_from_bsd(fixed, name, socklen);
	if (ret < 0)
		return ret;

#ifdef __NR_socketcall
	ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_CONNECT, ((long[6]) { fd, (long)fixed, socklen }));
#else
	ret = LINUX_SYSCALL(__NR_connect, fd, fixed, socklen);
#endif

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
