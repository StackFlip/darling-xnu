#ifndef LINUX_CONNECT_H
#define LINUX_CONNECT_H

#include <stddef.h>
#include <stdint.h>

struct xsim_sa_endpoints {
	unsigned int sae_srcif;
	const void *sae_srcaddr;
	unsigned int sae_srcaddrlen;
	const void *sae_dstaddr;
	unsigned int sae_dstaddrlen;
};

long sys_connect(int fd, const void* name, int socklen);
long sys_connect_nocancel(int fd, const void* name, int socklen);
long sys_connectx(int s, const struct xsim_sa_endpoints *endpoints,
		  uint32_t associd, unsigned int flags,
		  const void *iov, unsigned int iovcnt,
		  size_t *len, uint32_t *connid);
long sys_disconnectx(int s, uint32_t associd, uint32_t connid);

#define LINUX_SYS_CONNECT	3

#endif // LINUX_CONNECT_H
