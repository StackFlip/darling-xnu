#include <darling/emulation/xnu_syscall/bsd/impl/network/necp.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/socket.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_necp_impl.h>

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
