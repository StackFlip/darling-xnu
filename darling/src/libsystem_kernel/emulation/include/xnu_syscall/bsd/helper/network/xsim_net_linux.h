#ifndef XSIM_NET_LINUX_H
#define XSIM_NET_LINUX_H

#ifndef XSIM_HOST_TEST
#include <stddef.h>
#include <stdint.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#endif

/* XSIM_NET_LINUX_BEGIN */

#define XSIM_NET_MAX_IFACES 32
#define XSIM_NET_MAX_ROUTES 64

#define XSIM_LINUX_AT_FDCWD       (-100)
#define XSIM_LINUX_O_RDONLY       00
#define XSIM_LINUX_O_CLOEXEC      02000000

#define XSIM_LINUX_AF_INET        2
#define XSIM_LINUX_SOCK_DGRAM     2
#define XSIM_LINUX_SOL_SOCKET     1
#define XSIM_LINUX_SO_BINDTODEVICE 25

#define XSIM_LINUX_SIOCGIFNAME    0x8910
#define XSIM_LINUX_SIOCGIFCONF    0x8912
#define XSIM_LINUX_SIOCGIFFLAGS   0x8913
#define XSIM_LINUX_SIOCGIFADDR    0x8915
#define XSIM_LINUX_SIOCGIFDSTADDR 0x8917
#define XSIM_LINUX_SIOCGIFBRDADDR 0x8919
#define XSIM_LINUX_SIOCGIFNETMASK 0x891b
#define XSIM_LINUX_SIOCGIFMETRIC  0x891d
#define XSIM_LINUX_SIOCGIFMTU     0x8921
#define XSIM_LINUX_SIOCGIFHWADDR  0x8927
#define XSIM_LINUX_SIOCGIFINDEX   0x8933

#define XSIM_LINUX_IFF_UP          0x0001
#define XSIM_LINUX_IFF_BROADCAST   0x0002
#define XSIM_LINUX_IFF_DEBUG       0x0004
#define XSIM_LINUX_IFF_LOOPBACK    0x0008
#define XSIM_LINUX_IFF_POINTOPOINT 0x0010
#define XSIM_LINUX_IFF_RUNNING     0x0040
#define XSIM_LINUX_IFF_NOARP       0x0080
#define XSIM_LINUX_IFF_PROMISC     0x0100
#define XSIM_LINUX_IFF_ALLMULTI    0x0200
#define XSIM_LINUX_IFF_MULTICAST   0x1000

#define XSIM_BSD_IFF_UP            0x0001
#define XSIM_BSD_IFF_BROADCAST     0x0002
#define XSIM_BSD_IFF_DEBUG         0x0004
#define XSIM_BSD_IFF_LOOPBACK      0x0008
#define XSIM_BSD_IFF_POINTOPOINT   0x0010
#define XSIM_BSD_IFF_RUNNING       0x0040
#define XSIM_BSD_IFF_NOARP         0x0080
#define XSIM_BSD_IFF_PROMISC       0x0100
#define XSIM_BSD_IFF_ALLMULTI      0x0200
#define XSIM_BSD_IFF_SIMPLEX       0x0800
#define XSIM_BSD_IFF_MULTICAST     0x8000

#define XSIM_LINUX_ARPHRD_ETHER    1
#define XSIM_LINUX_ARPHRD_PPP      512
#define XSIM_LINUX_ARPHRD_LOOPBACK 772

#define XSIM_BSD_IFT_OTHER         0x01
#define XSIM_BSD_IFT_ETHER         0x06
#define XSIM_BSD_IFT_PPP           0x17
#define XSIM_BSD_IFT_LOOP          0x18

#define XSIM_BSD_AF_INET           2
#define XSIM_BSD_AF_INET6          30

#define XSIM_RTF_UP                0x0001
#define XSIM_RTF_GATEWAY           0x0002
#define XSIM_RTF_HOST              0x0004
#define XSIM_RTF_STATIC            0x0800
#define XSIM_LINUX_RTF_REJECT      0x00000200u
#define XSIM_LINUX_RTF_V6_REJECT   0x00200000u
#define XSIM_NET_MAX_V6_ROUTES 64

struct xsim_linux_sockaddr {
	unsigned short sa_family;
	char sa_data[14];
};

struct xsim_linux_ifmap {
	unsigned long mem_start;
	unsigned long mem_end;
	unsigned short base_addr;
	unsigned char irq;
	unsigned char dma;
	unsigned char port;
};

struct xsim_linux_ifreq {
	char lifr_name[16];
	union {
		struct xsim_linux_sockaddr lifr_addr;
		struct xsim_linux_sockaddr lifr_dstaddr;
		struct xsim_linux_sockaddr lifr_broadaddr;
		struct xsim_linux_sockaddr lifr_netmask;
		struct xsim_linux_sockaddr lifr_hwaddr;
		short lifr_flags;
		int lifr_ifindex;
		int lifr_metric;
		int lifr_mtu;
		struct xsim_linux_ifmap lifr_map;
		char lifr_slave[16];
		char lifr_newname[16];
		char *lifr_data;
		unsigned char lifr_pad[24];
	};
};

struct xsim_linux_ifconf {
	int lifc_len;
	union {
		char *lifc_buf;
		struct xsim_linux_ifreq *lifc_req;
	};
};

struct xsim_net_iface {
	char name[16];       /* what Linux calls it */
	char guest_name[16]; /* what programs here see; see xsim_net_name_ifaces() */
	uint32_t if_index;
	uint16_t linux_flags;
	uint16_t bsd_flags;
	uint32_t mtu;
	uint32_t ipv4_addr_be32;
	uint32_t ipv4_netmask_be32;
	uint32_t ipv4_broadaddr_be32;
	uint8_t has_ipv4;
	uint8_t has_netmask;
	uint8_t has_broadaddr;
	uint8_t has_mac;
	uint8_t sdl_type;
	uint8_t mac[6];
};

struct xsim_net_v4_route {
	char iface[16];
	uint32_t if_index;
	uint32_t dest_be32;
	uint32_t gateway_be32;
	uint32_t mask_be32;
	uint32_t flags;
	uint32_t metric;
};

static inline void xsim_net_memset(void *dst, int val, size_t n)
{
	unsigned char *p = (unsigned char *)dst;
	for (size_t i = 0; i < n; ++i)
		p[i] = (unsigned char)val;
}

static inline void xsim_net_memcpy(void *dst, const void *src, size_t n)
{
	unsigned char *d = (unsigned char *)dst;
	const unsigned char *s = (const unsigned char *)src;
	for (size_t i = 0; i < n; ++i)
		d[i] = s[i];
}

static inline int xsim_net_memcmp(const void *a, const void *b, size_t n)
{
	const unsigned char *pa = (const unsigned char *)a;
	const unsigned char *pb = (const unsigned char *)b;
	for (size_t i = 0; i < n; ++i) {
		if (pa[i] != pb[i])
			return (int)pa[i] - (int)pb[i];
	}
	return 0;
}

static inline size_t xsim_net_strnlen(const char *s, size_t maxlen)
{
	size_t n = 0;
	while (n < maxlen && s[n] != '\0')
		++n;
	return n;
}

static inline size_t xsim_net_strlcpy(char *dst, const char *src, size_t size)
{
	size_t srclen = 0;
	while (src[srclen] != '\0')
		++srclen;
	if (size > 0) {
		size_t copy = srclen < (size - 1) ? srclen : (size - 1);
		for (size_t i = 0; i < copy; ++i)
			dst[i] = src[i];
		dst[copy] = '\0';
	}
	return srclen;
}

static inline int xsim_net_streq(const char *a, const char *b)
{
	size_t i = 0;
	while (a[i] != '\0' && b[i] != '\0') {
		if (a[i] != b[i])
			return 0;
		++i;
	}
	return a[i] == b[i];
}

static inline long xsim_net_linux_dgram_socket(void)
{
#if defined(__NR_socketcall) && !defined(__x86_64__)
	long args[6] = { XSIM_LINUX_AF_INET, XSIM_LINUX_SOCK_DGRAM, 0, 0, 0, 0 };
	return LINUX_SYSCALL(__NR_socketcall, 1, args);
#else
	return LINUX_SYSCALL(__NR_socket, XSIM_LINUX_AF_INET, XSIM_LINUX_SOCK_DGRAM, 0);
#endif
}

static inline long xsim_net_linux_setsockopt(int fd, int level, int optname, const void *optval, int optlen)
{
#if defined(__NR_socketcall) && !defined(__x86_64__)
	long args[6] = { fd, level, optname, (long)optval, optlen, 0 };
	return LINUX_SYSCALL(__NR_socketcall, 14, args);
#else
	return LINUX_SYSCALL(__NR_setsockopt, fd, level, optname, optval, optlen);
#endif
}

static inline uint16_t xsim_iff_flags_linux_to_bsd(unsigned short lflags)
{
	uint16_t b = 0;
	b |= (uint16_t)(lflags & (
		XSIM_LINUX_IFF_UP |
		XSIM_LINUX_IFF_BROADCAST |
		XSIM_LINUX_IFF_DEBUG |
		XSIM_LINUX_IFF_LOOPBACK |
		XSIM_LINUX_IFF_POINTOPOINT |
		XSIM_LINUX_IFF_RUNNING |
		XSIM_LINUX_IFF_NOARP |
		XSIM_LINUX_IFF_PROMISC |
		XSIM_LINUX_IFF_ALLMULTI
	));
	if (lflags & XSIM_LINUX_IFF_MULTICAST)
		b |= XSIM_BSD_IFF_MULTICAST;
	if (!(lflags & (XSIM_LINUX_IFF_LOOPBACK | XSIM_LINUX_IFF_POINTOPOINT)))
		b |= XSIM_BSD_IFF_SIMPLEX;
	return b;
}

static inline int xsim_net_ifindex_to_name(uint32_t ifindex, char name_out[16])
{
	if (ifindex == 0)
		return -22; /* -EINVAL */
	long sock = xsim_net_linux_dgram_socket();
	if (sock < 0)
		return errno_linux_to_bsd((int)sock);
	struct xsim_linux_ifreq ifr;
	xsim_net_memset(&ifr, 0, sizeof(ifr));
	ifr.lifr_ifindex = (int)ifindex;
	long r = LINUX_SYSCALL(__NR_ioctl, sock, XSIM_LINUX_SIOCGIFNAME, &ifr);
	close_internal((int)sock);
	if (r < 0)
		return errno_linux_to_bsd((int)r);
	xsim_net_strlcpy(name_out, ifr.lifr_name, 16);
	return 0;
}

static inline int xsim_net_ifname_to_index(const char *ifname, uint32_t *index_out)
{
	if (!ifname || !ifname[0])
		return -22; /* -EINVAL */
	long sock = xsim_net_linux_dgram_socket();
	if (sock < 0)
		return errno_linux_to_bsd((int)sock);
	struct xsim_linux_ifreq ifr;
	xsim_net_memset(&ifr, 0, sizeof(ifr));
	xsim_net_strlcpy(ifr.lifr_name, ifname, sizeof(ifr.lifr_name));
	long r = LINUX_SYSCALL(__NR_ioctl, sock, XSIM_LINUX_SIOCGIFINDEX, &ifr);
	close_internal((int)sock);
	if (r < 0)
		return errno_linux_to_bsd((int)r);
	*index_out = (uint32_t)ifr.lifr_ifindex;
	return 0;
}

static inline int xsim_net_bind_fd_to_ifindex(int fd, uint32_t ifindex)
{
	if (ifindex == 0) {
		char empty[1] = { '\0' };
		long r = xsim_net_linux_setsockopt(fd, XSIM_LINUX_SOL_SOCKET, XSIM_LINUX_SO_BINDTODEVICE, empty, 0);
		return (r < 0) ? errno_linux_to_bsd((int)r) : 0;
	}
	char name[16];
	int err = xsim_net_ifindex_to_name(ifindex, name);
	if (err < 0)
		return err;
	size_t len = xsim_net_strnlen(name, sizeof(name) - 1) + 1;
	long r = xsim_net_linux_setsockopt(fd, XSIM_LINUX_SOL_SOCKET, XSIM_LINUX_SO_BINDTODEVICE, name, (int)len);
	return (r < 0) ? errno_linux_to_bsd((int)r) : 0;
}

static inline void xsim_net_name_ifaces(struct xsim_net_iface *ifaces, int count);

static inline int xsim_net_enumerate_ifaces(struct xsim_net_iface *out, int max_count)
{
	if (!out || max_count <= 0)
		return -22;
	int cap = max_count > XSIM_NET_MAX_IFACES ? XSIM_NET_MAX_IFACES : max_count;
	struct xsim_linux_ifreq reqs[XSIM_NET_MAX_IFACES];
	xsim_net_memset(reqs, 0, sizeof(reqs));
	struct xsim_linux_ifconf lifc;
	lifc.lifc_len = cap * (int)sizeof(struct xsim_linux_ifreq);
	lifc.lifc_req = reqs;

	long sock = xsim_net_linux_dgram_socket();
	if (sock < 0)
		return errno_linux_to_bsd((int)sock);

	long r = LINUX_SYSCALL(__NR_ioctl, sock, XSIM_LINUX_SIOCGIFCONF, &lifc);
	if (r < 0) {
		close_internal((int)sock);
		return errno_linux_to_bsd((int)r);
	}

	int count = lifc.lifc_len / (int)sizeof(struct xsim_linux_ifreq);
	if (count > cap)
		count = cap;

	for (int i = 0; i < count; ++i) {
		struct xsim_net_iface *dst = &out[i];
		struct xsim_linux_ifreq *curr = &reqs[i];
		struct xsim_linux_ifreq tmp;

		xsim_net_memset(dst, 0, sizeof(*dst));
		xsim_net_strlcpy(dst->name, curr->lifr_name, sizeof(dst->name));
		if (curr->lifr_addr.sa_family == XSIM_LINUX_AF_INET) {
			xsim_net_memcpy(&dst->ipv4_addr_be32, curr->lifr_addr.sa_data + 2, 4);
			dst->has_ipv4 = 1;
		}

		xsim_net_memset(&tmp, 0, sizeof(tmp));
		xsim_net_strlcpy(tmp.lifr_name, curr->lifr_name, sizeof(tmp.lifr_name));
		if (LINUX_SYSCALL(__NR_ioctl, sock, XSIM_LINUX_SIOCGIFINDEX, &tmp) == 0 && tmp.lifr_ifindex > 0)
			dst->if_index = (uint32_t)tmp.lifr_ifindex;
		else
			dst->if_index = (uint32_t)(i + 1);

		xsim_net_memset(&tmp, 0, sizeof(tmp));
		xsim_net_strlcpy(tmp.lifr_name, curr->lifr_name, sizeof(tmp.lifr_name));
		if (LINUX_SYSCALL(__NR_ioctl, sock, XSIM_LINUX_SIOCGIFFLAGS, &tmp) == 0) {
			dst->linux_flags = (uint16_t)tmp.lifr_flags;
			dst->bsd_flags = xsim_iff_flags_linux_to_bsd((unsigned short)tmp.lifr_flags);
		}
		dst->sdl_type = (dst->bsd_flags & XSIM_BSD_IFF_LOOPBACK) ? XSIM_BSD_IFT_LOOP : XSIM_BSD_IFT_ETHER;

		xsim_net_memset(&tmp, 0, sizeof(tmp));
		xsim_net_strlcpy(tmp.lifr_name, curr->lifr_name, sizeof(tmp.lifr_name));
		if (LINUX_SYSCALL(__NR_ioctl, sock, XSIM_LINUX_SIOCGIFMTU, &tmp) == 0 && tmp.lifr_mtu > 0)
			dst->mtu = (uint32_t)tmp.lifr_mtu;

		xsim_net_memset(&tmp, 0, sizeof(tmp));
		xsim_net_strlcpy(tmp.lifr_name, curr->lifr_name, sizeof(tmp.lifr_name));
		if (LINUX_SYSCALL(__NR_ioctl, sock, XSIM_LINUX_SIOCGIFHWADDR, &tmp) == 0) {
			switch (tmp.lifr_hwaddr.sa_family) {
				case XSIM_LINUX_ARPHRD_ETHER:
					xsim_net_memcpy(dst->mac, tmp.lifr_hwaddr.sa_data, 6);
					dst->has_mac = 1;
					dst->sdl_type = XSIM_BSD_IFT_ETHER;
					break;
				case XSIM_LINUX_ARPHRD_LOOPBACK:
					dst->sdl_type = XSIM_BSD_IFT_LOOP;
					break;
				case XSIM_LINUX_ARPHRD_PPP:
					dst->sdl_type = XSIM_BSD_IFT_PPP;
					break;
				default:
					dst->sdl_type = XSIM_BSD_IFT_OTHER;
			}
		}

		xsim_net_memset(&tmp, 0, sizeof(tmp));
		xsim_net_strlcpy(tmp.lifr_name, curr->lifr_name, sizeof(tmp.lifr_name));
		if (LINUX_SYSCALL(__NR_ioctl, sock, XSIM_LINUX_SIOCGIFNETMASK, &tmp) == 0 &&
		    tmp.lifr_netmask.sa_family == XSIM_LINUX_AF_INET) {
			xsim_net_memcpy(&dst->ipv4_netmask_be32, tmp.lifr_netmask.sa_data + 2, 4);
			dst->has_netmask = 1;
		}

		if (dst->bsd_flags & XSIM_BSD_IFF_BROADCAST) {
			xsim_net_memset(&tmp, 0, sizeof(tmp));
			xsim_net_strlcpy(tmp.lifr_name, curr->lifr_name, sizeof(tmp.lifr_name));
			if (LINUX_SYSCALL(__NR_ioctl, sock, XSIM_LINUX_SIOCGIFBRDADDR, &tmp) == 0 &&
			    tmp.lifr_broadaddr.sa_family == XSIM_LINUX_AF_INET) {
				xsim_net_memcpy(&dst->ipv4_broadaddr_be32, tmp.lifr_broadaddr.sa_data + 2, 4);
				dst->has_broadaddr = 1;
			}
		}
	}

	close_internal((int)sock);
	xsim_net_name_ifaces(out, count);
	return count;
}

static inline const struct xsim_net_iface *xsim_net_find_iface_by_index(
	const struct xsim_net_iface *ifaces, int count, uint32_t if_index)
{
	if (!ifaces || if_index == 0)
		return NULL;
	for (int i = 0; i < count; ++i) {
		if (ifaces[i].if_index == if_index)
			return &ifaces[i];
	}
	return NULL;
}

static inline const struct xsim_net_iface *xsim_net_find_iface_by_name(
	const struct xsim_net_iface *ifaces, int count, const char *name)
{
	if (!ifaces || !name || !name[0])
		return NULL;
	for (int i = 0; i < count; ++i) {
		if (xsim_net_streq(ifaces[i].name, name))
			return &ifaces[i];
	}
	return NULL;
}

static inline int xsim_net_parse_hex_u32(const char *s, size_t len, uint32_t *out)
{
	uint32_t v = 0;
	if (len == 0)
		return -1;
	for (size_t i = 0; i < len; ++i) {
		char c = s[i];
		uint32_t d;
		if (c >= '0' && c <= '9')
			d = (uint32_t)(c - '0');
		else if (c >= 'a' && c <= 'f')
			d = (uint32_t)(10 + (c - 'a'));
		else if (c >= 'A' && c <= 'F')
			d = (uint32_t)(10 + (c - 'A'));
		else
			return -1;
		v = (v << 4) | d;
	}
	*out = v;
	return 0;
}

static inline int xsim_net_parse_dec_u32(const char *s, size_t len, uint32_t *out)
{
	uint32_t v = 0;
	if (len == 0)
		return -1;
	for (size_t i = 0; i < len; ++i) {
		char c = s[i];
		if (c < '0' || c > '9')
			return -1;
		v = v * 10u + (uint32_t)(c - '0');
	}
	*out = v;
	return 0;
}

static inline int xsim_net_parse_v4_routes_buf(
	const char *buf, size_t len,
	const struct xsim_net_iface *ifaces, int iface_count,
	struct xsim_net_v4_route *out, int max_routes)
{
	if (!buf || !out || max_routes <= 0)
		return 0;
	int cap = max_routes > XSIM_NET_MAX_ROUTES ? XSIM_NET_MAX_ROUTES : max_routes;
	int n = 0;
	size_t pos = 0;
	int line_idx = 0;

	while (pos < len && n < cap) {
		size_t line_start = pos;
		while (pos < len && buf[pos] != '\n')
			++pos;
		size_t line_end = pos;
		if (pos < len && buf[pos] == '\n')
			++pos;

		if (line_idx == 0) {
			++line_idx;
			continue;
		}
		++line_idx;

		const char *tok[8];
		size_t tok_len[8];
		int ntok = 0;
		size_t p = line_start;
		while (p < line_end && ntok < 8) {
			while (p < line_end && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == '\r'))
				++p;
			if (p >= line_end)
				break;
			size_t t0 = p;
			while (p < line_end && buf[p] != ' ' && buf[p] != '\t' && buf[p] != '\r')
				++p;
			tok[ntok] = &buf[t0];
			tok_len[ntok] = p - t0;
			++ntok;
		}
		if (ntok < 8)
			continue;

		struct xsim_net_v4_route r;
		xsim_net_memset(&r, 0, sizeof(r));
		size_t ncopy = tok_len[0] < 15 ? tok_len[0] : 15;
		xsim_net_memcpy(r.iface, tok[0], ncopy);
		r.iface[ncopy] = '\0';

		if (xsim_net_parse_hex_u32(tok[1], tok_len[1], &r.dest_be32) != 0)
			continue;
		if (xsim_net_parse_hex_u32(tok[2], tok_len[2], &r.gateway_be32) != 0)
			continue;
		if (xsim_net_parse_hex_u32(tok[3], tok_len[3], &r.flags) != 0)
			continue;
		if (xsim_net_parse_dec_u32(tok[6], tok_len[6], &r.metric) != 0)
			r.metric = 0;
		if (xsim_net_parse_hex_u32(tok[7], tok_len[7], &r.mask_be32) != 0)
			continue;

		const struct xsim_net_iface *matched = xsim_net_find_iface_by_name(ifaces, iface_count, r.iface);
		if (matched)
			r.if_index = matched->if_index;
		else
			(void)xsim_net_ifname_to_index(r.iface, &r.if_index);

		out[n++] = r;
	}
	return n;
}

static inline int xsim_net_read_v4_routes(
	const char *proc_route_path,
	const struct xsim_net_iface *ifaces, int iface_count,
	struct xsim_net_v4_route *out, int max_routes)
{
	const char *path = proc_route_path ? proc_route_path : "/proc/net/route";
	long fd = LINUX_SYSCALL(__NR_openat, XSIM_LINUX_AT_FDCWD, path,
		XSIM_LINUX_O_RDONLY | XSIM_LINUX_O_CLOEXEC, 0);
	if (fd < 0)
		return errno_linux_to_bsd((int)fd);

	char buf[8192];
	size_t total = 0;
	while (total < sizeof(buf)) {
		long n = LINUX_SYSCALL(__NR_read, (int)fd, buf + total, sizeof(buf) - total);
		if (n <= 0)
			break;
		total += (size_t)n;
	}
	close_internal((int)fd);

	return xsim_net_parse_v4_routes_buf(buf, total, ifaces, iface_count, out, max_routes);
}

/* The interface of the best IPv4 default route, or NULL. */
static inline const struct xsim_net_v4_route *xsim_net_default_v4_route(
	const struct xsim_net_v4_route *routes, int count)
{
	const struct xsim_net_v4_route *best = NULL;
	for (int i = 0; i < count; ++i) {
		const struct xsim_net_v4_route *r = &routes[i];
		if (!(r->flags & XSIM_RTF_UP) || r->dest_be32 != 0u || r->mask_be32 != 0u)
			continue;
		if (!best || r->metric < best->metric)
			best = r;
	}
	return best;
}

/*
 * Programs look for the interfaces of a Mac: "lo0", and "en0" for the address
 * in the local network. So "lo" is "lo0", and the interface of the default
 * route is "en0" unless Linux has another one of that name. The others keep
 * their names. A name with an alias ("eth0:1") becomes that of its interface.
 */
static inline void xsim_net_guest_name(const char *host, const char *primary, char out[16])
{
	char base[16];
	size_t n = 0;
	while (n < sizeof(base) - 1 && host[n] != '\0' && host[n] != ':') {
		base[n] = host[n];
		++n;
	}
	base[n] = '\0';
	if (xsim_net_streq(base, "lo"))
		xsim_net_strlcpy(out, "lo0", 16);
	else if (primary[0] != '\0' && xsim_net_streq(base, primary))
		xsim_net_strlcpy(out, "en0", 16);
	else
		xsim_net_strlcpy(out, base, 16);
}

/* The Linux name of the interface that programs see as "en0", or "" if there is none. */
static inline void xsim_net_primary_name(const struct xsim_net_iface *ifaces, int count, char out[16])
{
	struct xsim_net_v4_route routes[XSIM_NET_MAX_ROUTES];
	uint32_t taken;

	out[0] = '\0';
	if (xsim_net_ifname_to_index("en0", &taken) == 0)
		return;
	int n = xsim_net_read_v4_routes(NULL, ifaces, count, routes, XSIM_NET_MAX_ROUTES);
	const struct xsim_net_v4_route *route = xsim_net_default_v4_route(routes, n);
	if (route)
		xsim_net_strlcpy(out, route->iface, 16);
}

static inline void xsim_net_name_ifaces(struct xsim_net_iface *ifaces, int count)
{
	char primary[16];
	xsim_net_primary_name(ifaces, count, primary);
	for (int i = 0; i < count; ++i)
		xsim_net_guest_name(ifaces[i].name, primary, ifaces[i].guest_name);
}

/* The Linux name for a name that a program passes in. Linux names work too. */
static inline void xsim_net_host_name(const char *guest, char out[16])
{
	if (xsim_net_streq(guest, "lo0")) {
		xsim_net_strlcpy(out, "lo", 16);
		return;
	}
	if (xsim_net_streq(guest, "en0")) {
		xsim_net_primary_name(NULL, 0, out);
		if (out[0] != '\0')
			return;
	}
	xsim_net_strlcpy(out, guest, 16);
}

static inline const struct xsim_net_iface *xsim_net_find_iface_by_guest_name(
	const struct xsim_net_iface *ifaces, int count, const char *name)
{
	for (int i = 0; i < count; ++i) {
		if (xsim_net_streq(ifaces[i].guest_name, name))
			return &ifaces[i];
	}
	return xsim_net_find_iface_by_name(ifaces, count, name);
}

static inline int xsim_net_mask_prefix_len(uint32_t mask_be32)
{
	return __builtin_popcount(mask_be32);
}

static inline int xsim_net_lookup_v4_route(
	const struct xsim_net_v4_route *routes, int route_count,
	uint32_t dst_be32, uint32_t required_ifindex,
	struct xsim_net_v4_route *best_out)
{
	int found = 0;
	int best_prefix = -1;
	uint32_t best_metric = 0xffffffffu;

	for (int i = 0; i < route_count; ++i) {
		const struct xsim_net_v4_route *r = &routes[i];
		if (!(r->flags & XSIM_RTF_UP))
			continue;
		if (required_ifindex != 0 && r->if_index != required_ifindex)
			continue;
		if ((dst_be32 & r->mask_be32) != (r->dest_be32 & r->mask_be32))
			continue;
		int plen = xsim_net_mask_prefix_len(r->mask_be32);
		if (!found || plen > best_prefix || (plen == best_prefix && r->metric < best_metric)) {
			found = 1;
			best_prefix = plen;
			best_metric = r->metric;
			if (best_out)
				*best_out = *r;
		}
	}
	return found;
}

struct xsim_net_v6_route {
	char iface[16];
	uint32_t if_index;
	uint8_t dest[16];
	uint8_t gw[16];
	uint8_t has_gw;
	uint32_t prefix_len;
	uint32_t flags;
	uint32_t metric;
};

static inline int xsim_net_hex_val(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

static inline int xsim_net_parse_hex_bytes(const char *s, size_t nchars, uint8_t *out, size_t nbytes)
{
	if (nchars != nbytes * 2)
		return -1;
	for (size_t i = 0; i < nbytes; ++i) {
		int hi = xsim_net_hex_val(s[i * 2]);
		int lo = xsim_net_hex_val(s[i * 2 + 1]);
		if (hi < 0 || lo < 0)
			return -1;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

static inline int xsim_net_is_nonzero_v6(const uint8_t addr[16])
{
	for (int i = 0; i < 16; ++i) {
		if (addr[i] != 0)
			return 1;
	}
	return 0;
}

static inline int xsim_net_parse_v6_routes_buf(
	const char *buf, size_t len,
	const struct xsim_net_iface *ifaces, int iface_count,
	struct xsim_net_v6_route *out, int max_routes)
{
	int count = 0;
	size_t pos = 0;

	while (pos < len && count < max_routes) {
		size_t line_start = pos;
		while (pos < len && buf[pos] != '\n')
			++pos;
		size_t line_end = pos;
		if (pos < len && buf[pos] == '\n')
			++pos;

		const char *tok[10];
		size_t tok_len[10];
		int ntok = 0;
		size_t p = line_start;
		while (p < line_end && ntok < 10) {
			while (p < line_end && (buf[p] == ' ' || buf[p] == '\t' || buf[p] == '\r'))
				++p;
			if (p >= line_end)
				break;
			size_t s = p;
			while (p < line_end && buf[p] != ' ' && buf[p] != '\t' && buf[p] != '\r')
				++p;
			tok[ntok] = buf + s;
			tok_len[ntok] = p - s;
			++ntok;
		}
		if (ntok < 10)
			continue;

		struct xsim_net_v6_route r;
		xsim_net_memset(&r, 0, sizeof(r));
		if (xsim_net_parse_hex_bytes(tok[0], tok_len[0], r.dest, 16) != 0)
			continue;
		if (xsim_net_parse_hex_u32(tok[1], tok_len[1], &r.prefix_len) != 0 || r.prefix_len > 128)
			continue;
		if (xsim_net_parse_hex_bytes(tok[4], tok_len[4], r.gw, 16) != 0)
			continue;
		if (xsim_net_parse_hex_u32(tok[5], tok_len[5], &r.metric) != 0)
			continue;
		if (xsim_net_parse_hex_u32(tok[8], tok_len[8], &r.flags) != 0)
			continue;

		size_t ncopy = tok_len[9];
		if (ncopy >= sizeof(r.iface))
			ncopy = sizeof(r.iface) - 1;
		xsim_net_memcpy(r.iface, tok[9], ncopy);
		r.iface[ncopy] = '\0';

		r.has_gw = xsim_net_is_nonzero_v6(r.gw) ? 1 : 0;
		const struct xsim_net_iface *iface = xsim_net_find_iface_by_name(ifaces, iface_count, r.iface);
		if (!iface)
			continue;
		r.if_index = iface->if_index;
		out[count++] = r;
	}
	return count;
}

static inline int xsim_net_read_v6_routes(
	const char *proc_ipv6_route_path,
	const struct xsim_net_iface *ifaces, int iface_count,
	struct xsim_net_v6_route *out, int max_routes)
{
	const char *path = proc_ipv6_route_path ? proc_ipv6_route_path : "/proc/net/ipv6_route";
	long fd = LINUX_SYSCALL(__NR_openat, XSIM_LINUX_AT_FDCWD, path,
		XSIM_LINUX_O_RDONLY | XSIM_LINUX_O_CLOEXEC, 0);
	if (fd < 0)
		return 0;

	char buf[8192];
	size_t total = 0;
	while (total < sizeof(buf)) {
		long n = LINUX_SYSCALL(__NR_read, (int)fd, buf + total, sizeof(buf) - total);
		if (n <= 0)
			break;
		total += (size_t)n;
	}
	close_internal((int)fd);

	return xsim_net_parse_v6_routes_buf(buf, total, ifaces, iface_count, out, max_routes);
}

#define XSIM_NET_MAX_V6_ADDRS 64

struct xsim_net_v6_addr {
	uint32_t if_index;
	uint32_t prefix_len;
	uint8_t addr[16];
};

/* Lines of /proc/net/if_inet6: address, interface index, prefix length, scope and flags in hexadecimal, then the name. */
static inline int xsim_net_parse_v6_addrs_buf(
	const char *buf, size_t len, struct xsim_net_v6_addr *out, int max_addrs)
{
	int count = 0;
	size_t pos = 0;

	while (pos < len && count < max_addrs) {
		const char *tok[3];
		size_t tok_len[3];
		int ntok = 0;
		while (pos < len && buf[pos] != '\n') {
			size_t s = pos;
			while (pos < len && buf[pos] != ' ' && buf[pos] != '\n')
				++pos;
			if (pos > s && ntok < 3) {
				tok[ntok] = buf + s;
				tok_len[ntok] = pos - s;
				++ntok;
			}
			while (pos < len && buf[pos] == ' ')
				++pos;
		}
		if (pos == len)
			break; /* the last line was cut off */
		++pos;

		struct xsim_net_v6_addr a;
		if (ntok < 3 || xsim_net_parse_hex_bytes(tok[0], tok_len[0], a.addr, 16) != 0 ||
		    xsim_net_parse_hex_u32(tok[1], tok_len[1], &a.if_index) != 0 ||
		    xsim_net_parse_hex_u32(tok[2], tok_len[2], &a.prefix_len) != 0 || a.prefix_len > 128)
			continue;
		out[count++] = a;
	}
	return count;
}

/* The IPv6 addresses of all interfaces; none if Linux runs without IPv6. */
static inline int xsim_net_read_v6_addrs(
	const char *proc_if_inet6_path, struct xsim_net_v6_addr *out, int max_addrs)
{
	const char *path = proc_if_inet6_path ? proc_if_inet6_path : "/proc/net/if_inet6";
	long fd = LINUX_SYSCALL(__NR_openat, XSIM_LINUX_AT_FDCWD, path,
		XSIM_LINUX_O_RDONLY | XSIM_LINUX_O_CLOEXEC, 0);
	if (fd < 0)
		return 0;

	char buf[4096];
	size_t total = 0;
	while (total < sizeof(buf)) {
		long n = LINUX_SYSCALL(__NR_read, (int)fd, buf + total, sizeof(buf) - total);
		if (n <= 0)
			break;
		total += (size_t)n;
	}
	close_internal((int)fd);

	return xsim_net_parse_v6_addrs_buf(buf, total, out, max_addrs);
}

/* Whether an interface has a usable default route for IPv6. Linux also lists "unreachable" default routes: they do not count. */
static inline int xsim_net_has_default_v6_route(
	const struct xsim_net_v6_route *routes, int route_count, uint32_t if_index)
{
	for (int i = 0; i < route_count; ++i) {
		const struct xsim_net_v6_route *r = &routes[i];
		if (r->if_index == if_index && r->prefix_len == 0 && (r->flags & XSIM_RTF_UP) &&
		    !(r->flags & (XSIM_LINUX_RTF_REJECT | XSIM_LINUX_RTF_V6_REJECT)))
			return 1;
	}
	return 0;
}

/* XSIM_NET_LINUX_END */

#endif /* XSIM_NET_LINUX_H */
