#include <darling/emulation/xnu_syscall/bsd/impl/network/socket.h>

#include <sys/socket.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/network/duct.h>
#include <darling/emulation/conversion/network/socket.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_necp_impl.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_pfroute_impl.h>

long sys_socket(int domain, int type, int protocol)
{
	int ret;
	int linux_domain;

	switch (domain)
	{
		case PF_LOCAL:
			linux_domain = LINUX_PF_LOCAL; break;
		case PF_INET:
			linux_domain = LINUX_PF_INET; break;
		case PF_IPX:
			linux_domain = LINUX_PF_IPX; break;
		case PF_INET6:
			linux_domain = LINUX_PF_INET6; break;
		case PF_ROUTE:
			if (type != SOCK_RAW)
				return -EPROTONOSUPPORT;
			return xsim_pfroute_open_impl(protocol);
		default:
			return -EINVAL;
	}

#ifdef __NR_socketcall
	ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_SOCKET,
			((long[6]) { linux_domain, type, protocol }));
#else
	ret = LINUX_SYSCALL(__NR_socket, linux_domain, type, protocol);
#endif

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long sys_necp_open(int flags)
{
	return xsim_necp_open_impl(flags);
}

long sys_necp_client_action(int necp_fd, uint32_t action,
			    uint8_t *client_id, size_t client_id_len,
			    uint8_t *buffer, size_t buffer_size)
{
	return xsim_necp_client_action_with_routes(
		necp_fd, action, client_id, client_id_len, buffer, buffer_size, NULL);
}

void xsim_necp_on_close(int fd)
{
	xsim_necp_on_close_impl(fd);
}

int xsim_pfroute_try_write(int fd, const void *buf, unsigned long len, long *retval_out)
{
	return xsim_pfroute_try_write_with_routes(fd, buf, (size_t)len, retval_out, NULL, NULL);
}

void xsim_pfroute_on_close(int fd)
{
	xsim_pfroute_on_close_impl(fd);
}
