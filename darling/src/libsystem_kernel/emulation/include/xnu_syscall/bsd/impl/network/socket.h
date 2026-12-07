#ifndef LINUX_SOCKET_H
#define LINUX_SOCKET_H

#include <stddef.h>
#include <stdint.h>

long sys_socket(int domain, int type, int protocol);
int xsim_pfroute_try_write(int fd, const void *buf, unsigned long len, long *retval_out);
void xsim_pfroute_on_close(int fd);
long sys_necp_open(int flags);
long sys_necp_client_action(int necp_fd, uint32_t action,
			    uint8_t *client_id, size_t client_id_len,
			    uint8_t *buffer, size_t buffer_size);
void xsim_necp_on_close(int fd);

#endif // LINUX_SOCKET_H
