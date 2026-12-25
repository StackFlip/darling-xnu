#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockopt.h>

#include <sys/socket.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <sys/sys_domain.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/kernel_control.h>
#include <stddef.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/ioctl/termios.h>
#include <darling/emulation/conversion/network/getsockopt.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockopt_extra.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/gettimeofday.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/getpid.h>

extern void* memcpy(void*, const void*, __SIZE_TYPE__);

#ifndef VARIANT_DYLD
extern long xsim_sys_geteuid(void);
extern long xsim_sys_getegid(void);
extern void darling_process_uidgid(int pid, int* uid, int* gid);
#else
#define xsim_sys_geteuid() 0
#define xsim_sys_getegid() 0
#define darling_process_uidgid(pid, uid, gid) ((void)(pid), *(uid) = *(gid) = 0)
#endif

static int host_getsockopt(int fd, int optname, void* optval, int size)
{
#ifdef __NR_socketcall
	return LINUX_SOCKETCALL(LINUX_SYS_GETSOCKOPT, fd, LINUX_SOL_SOCKET, optname, optval, &size, 0);
#else
	return LINUX_SYSCALL(__NR_getsockopt, fd, LINUX_SOL_SOCKET, optname, optval, &size);
#endif
}

// Who is at the other end of a UNIX socket. SOL_LOCAL is also the number of IPPROTO_IP, whose options have the same
// numbers: -ENOTSUP leaves those to the caller. The kernel here does not know the Darwin user of another process, so
// darlingserver answers with the one it has now. XNU remembers who it was when the socket was connected.
static int local_peer(int fd, int optname, void* optval, int* optlen)
{
	struct { int pid; unsigned int uid, gid; } peer = {0};
	union { int pid; struct xucred cred; } answer = {0};
	int domain = 0, size, ret;

	if (host_getsockopt(fd, LINUX_SO_DOMAIN, &domain, sizeof(domain)) < 0 || domain != 1 /* AF_UNIX */)
		return -ENOTSUP;
	if (!optval || !optlen)
		return -EFAULT;
	if (*optlen < 0)
		return -EINVAL;
	ret = host_getsockopt(fd, LINUX_SO_PEERCRED, &peer, sizeof(peer));
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (peer.pid <= 0)
		return optname == LOCAL_PEERCRED ? -ENOTSUP : -ENOTCONN;

	if (optname == LOCAL_PEERCRED)
	{
		int uid, gid;

		if (peer.pid == sys_getpid())
		{
			uid = xsim_sys_geteuid();
			gid = xsim_sys_getegid();
		}
		else
			darling_process_uidgid(peer.pid, &uid, &gid);
		answer.cred.cr_version = XUCRED_VERSION;
		answer.cred.cr_uid = uid;
		answer.cred.cr_ngroups = 1;
		answer.cred.cr_groups[0] = gid;
		size = sizeof(answer.cred);
	}
	else
	{
		answer.pid = peer.pid;
		size = sizeof(answer.pid);
	}
	if (*optlen > size)
		*optlen = size;
	memcpy(optval, &answer, *optlen);
	return 0;
}

// The bytes that wait to be read (all of a stream, or the first datagram) or to be sent. Linux answers both through
// ioctl(), which also takes other kinds of files and refuses a listening TCP socket.
static int bytes_waiting(int fd, int optname, void* optval, int* optlen)
{
	int count = 0, type = 0, ret;

	ret = host_getsockopt(fd, LINUX_SO_TYPE, &type, sizeof(type));
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (!optval || !optlen)
		return -EFAULT;
	if (*optlen < 0)
		return -EINVAL;
	ret = LINUX_SYSCALL(__NR_ioctl, fd, optname == BSD_SO_NREAD ? LINUX_FIONREAD : LINUX_TIOCOUTQ, &count);
	if (ret == -LINUX_EINVAL)
		count = 0;
	else if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (*optlen > (int)sizeof(count))
		*optlen = sizeof(count);
	memcpy(optval, &count, *optlen);
	return 0;
}

long sys_getsockopt(int fd, int level, int optname, void* optval, int* optlen)
{
	int ret, linux_level, linux_optname;

	if (level == SYSPROTO_CONTROL) {
		ret = kernel_control_getsockopt(fd, optname, optval, optlen);
		if (ret != -ENOTTY)
			return ret;
	}

	if (level == BSD_SOL_SOCKET && optname == BSD_SO_NOSIGPIPE)
	{
		int type, value, len = sizeof(type);

		ret = sys_getsockopt(fd, BSD_SOL_SOCKET, BSD_SO_TYPE, &type, &len);
		if (ret < 0)
			return ret;
		if (!optval || !optlen)
			return -EFAULT;

		// A shorter buffer gets the leading bytes, as for any int option.
		value = nosigpipe_get(fd);
		if (*optlen > (int)sizeof(value))
			*optlen = sizeof(value);
		else if (*optlen < 0)
			return -EINVAL;
		memcpy(optval, &value, *optlen);
		return 0;
	}

	if (level == BSD_SOL_SOCKET && (optname == BSD_SO_NREAD || optname == BSD_SO_NWRITE))
		return bytes_waiting(fd, optname, optval, optlen);

	// bind() made this IPv6 socket IPv6-only underneath, after an IPv4 bind took the port
	// (see bind.c). Darwin still answers IPV6_V6ONLY = 0, so do we.
	if (level == XNU_IPPROTO_IPV6 && optname == BSD_IPV6_V6ONLY && sockopt_extra_v6only_hidden(fd))
	{
		int zero = 0;
		if (!optval || !optlen || *optlen < 0)
			return -EINVAL;
		if (*optlen > (int)sizeof(zero))
			*optlen = sizeof(zero);
		memcpy(optval, &zero, *optlen);
		return 0;
	}

	if ((level == XNU_IPPROTO_IP && optname == BSD_IP_DONTFRAG) ||
		(level == XNU_IPPROTO_IPV6 && optname == BSD_IPV6_DONTFRAG))
		return sockopt_extra_get_dontfrag(fd, level, optval, optlen);

	// XNU keeps these options itself; Linux has no equivalent with the same numbering or scale.
	if (level == BSD_SOL_SOCKET && (optname == BSD_SO_TRAFFIC_CLASS ||
		optname == BSD_SO_RECV_TRAFFIC_CLASS || optname == BSD_SO_NET_SERVICE_TYPE))
		return sockopt_extra_get_tc(fd, optname, optval, optlen);
	if ((level == BSD_SOL_SOCKET && optname == BSD_SO_RECV_ANYIF) ||
		(level == 0 && (optname == BSD_IP_RECVIF || optname == BSD_IP_RECVDSTADDR_OPT)))
		return sockopt_extra_get_flag(fd, level, optname, optval, optlen);
	if (level == SOL_LOCAL && (optname == LOCAL_PEERPID || optname == LOCAL_PEEREPID || optname == LOCAL_PEERCRED))
	{
		ret = local_peer(fd, optname, optval, optlen);
		if (ret != -ENOTSUP)
			return ret;
	}
	long meta_ret = 0;

	if (xsim_sockopt_get_meta(fd, level, optname, optval, optlen, &meta_ret))
		return meta_ret;

	linux_level = level;
	linux_optname = optname;

	ret = sockopt_bsd_to_linux(&linux_level, &linux_optname, NULL, optval);

	if (ret != 0 || !linux_optname)
		return ret;

#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL(LINUX_SYS_GETSOCKOPT, fd, linux_level, linux_optname, optval, optlen, 0);
#else
	ret = LINUX_SYSCALL(__NR_getsockopt, fd, linux_level, linux_optname,
			optval, optlen);
#endif

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else
	{
		if (level == BSD_SOL_SOCKET)
		{
			if (optname == BSD_SO_TYPE && optval && optlen && *optlen == sizeof(int) &&
				*(int *)optval == SOCK_SEQPACKET) {
				uint32_t unit;
				if (kernel_control_query(fd, &unit) == 0)
					*(int *)optval = SOCK_DGRAM;
			}
			else if (optname == BSD_SO_LINGER_TICKS)
			{
				struct xnu_linger* l = (struct xnu_linger*) optval;
				l->l_linger *= LINGER_TICKS_PER_SEC;
			}
			else if (optname == BSD_SO_ERROR)
			{
				int* err = (int*) optval;
				if (err && *err)
					*err = errno_linux_to_bsd(*err);
			}
			else if ((optname == BSD_SO_RCVTIMEO || optname == BSD_SO_SNDTIMEO)
					&& optval && optlen && *optlen >= (int)sizeof(struct linux_timeval))
			{
				// Linux returns a timeval with a long tv_usec; Darwin's is
				// 32 bits followed by padding. The layouts only differ on
				// big-endian (PPC), but convert both timeouts the same way.
				struct linux_timeval ltv = *((struct linux_timeval*) optval);
				struct bsd_timeval* btv = (struct bsd_timeval*) optval;
				btv->tv_sec = ltv.tv_sec;
				btv->tv_usec = (int32_t)ltv.tv_usec;
			}
		}
		else if (level == XNU_IPPROTO_TCP && optname == BSD_TCP_CONNECTIONTIMEOUT &&
			 optval && optlen && *optlen >= (int)sizeof(int))
		{
			int* v = (int*) optval;
			*v = (*v > 0) ? ((*v + 999) / 1000) : 0;
		}
	}

	return ret;
}
