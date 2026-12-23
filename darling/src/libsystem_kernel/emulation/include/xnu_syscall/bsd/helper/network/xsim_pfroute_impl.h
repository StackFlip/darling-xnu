#ifndef XSIM_PFROUTE_IMPL_H
#define XSIM_PFROUTE_IMPL_H

#ifndef XSIM_HOST_TEST
#include <stddef.h>
#include <stdint.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_net_linux.h>
#endif

/* XSIM_PFROUTE_IMPL_BEGIN */

#define XSIM_PFROUTE_MAX_FDS       64
#define XSIM_PFROUTE_MAX_V6_ROUTES 64

#define XSIM_BSD_EPERM             1
#define XSIM_BSD_ESRCH             3
#define XSIM_BSD_ENOMEM            12
#define XSIM_BSD_EFAULT            14
#define XSIM_BSD_EINVAL            22
#define XSIM_BSD_EPROTONOSUPPORT   43
#define XSIM_BSD_EOPNOTSUPP        45
#define XSIM_BSD_EAFNOSUPPORT      47

#define XSIM_BSD_PF_ROUTE          17
#define XSIM_BSD_AF_LINK           18

#define XSIM_RTM_VERSION           5
#define XSIM_RTM_GET               0x04
#define XSIM_RTM_GET_SILENT        0x11

#define XSIM_RTA_DST               0x01
#define XSIM_RTA_GATEWAY           0x02
#define XSIM_RTA_NETMASK           0x04
#define XSIM_RTA_IFP               0x10

#define XSIM_RTF_DONE              0x00000040u
#define XSIM_RTF_IFSCOPE           0x01000000u

#define XSIM_LINUX_PF_LOCAL        1
#define XSIM_LINUX_F_SETFD         2
#define XSIM_LINUX_FD_CLOEXEC      1
#define XSIM_LINUX_MSG_DONTWAIT    0x40
#define XSIM_LINUX_SYS_SOCKETPAIR  8
#define XSIM_LINUX_SYS_SENDTO      11
#define XSIM_LINUX_RTF_V6_REJECT   0x00200000u

struct xsim_rt_msghdr {
	uint16_t rtm_msglen;
	uint8_t rtm_version;
	uint8_t rtm_type;
	uint16_t rtm_index;
	uint16_t _pad;
	int32_t rtm_flags;
	int32_t rtm_addrs;
	int32_t rtm_pid;
	int32_t rtm_seq;
	int32_t rtm_errno;
	int32_t rtm_use;
	uint32_t rtm_inits;
	uint32_t rmx[14];
};

struct xsim_pfroute_sockaddr_in {
	uint8_t sin_len;
	uint8_t sin_family;
	uint16_t sin_port;
	uint32_t sin_addr;
	uint8_t sin_zero[8];
};

struct xsim_pfroute_sockaddr_in6 {
	uint8_t sin6_len;
	uint8_t sin6_family;
	uint16_t sin6_port;
	uint32_t sin6_flowinfo;
	uint8_t sin6_addr[16];
	uint32_t sin6_scope_id;
};

struct xsim_pfroute_sockaddr_dl {
	uint8_t sdl_len;
	uint8_t sdl_family;
	uint16_t sdl_index;
	uint8_t sdl_type;
	uint8_t sdl_nlen;
	uint8_t sdl_alen;
	uint8_t sdl_slen;
	char sdl_data[16];
};

struct xsim_pfroute_slot {
	int in_use;
	int fd;
	int peer_fd;
	int protocol;
};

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

static volatile int xsim_pfroute_lock_word = 0;
static volatile int xsim_pfroute_active_count = 0;
static struct xsim_pfroute_slot xsim_pfroute_slots[XSIM_PFROUTE_MAX_FDS];

static inline void xsim_pfroute_lock(void)
{
	while (__atomic_exchange_n(&xsim_pfroute_lock_word, 1, __ATOMIC_ACQUIRE) != 0) {
#if defined(__i386__) || defined(__x86_64__)
		__builtin_ia32_pause();
#endif
	}
}

static inline void xsim_pfroute_unlock(void)
{
	__atomic_store_n(&xsim_pfroute_lock_word, 0, __ATOMIC_RELEASE);
}

static inline uint32_t xsim_pfroute_htonl(uint32_t v)
{
	return ((v & 0x000000ffu) << 24) |
	       ((v & 0x0000ff00u) << 8) |
	       ((v & 0x00ff0000u) >> 8) |
	       ((v & 0xff000000u) >> 24);
}

static inline size_t xsim_pfroute_round4(size_t n)
{
	if (n == 0)
		return 4;
	return (n + 3u) & ~(size_t)3u;
}

static inline int xsim_pfroute_hex_val(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

static inline int xsim_pfroute_parse_hex_bytes(const char *s, size_t nchars, uint8_t *out, size_t nbytes)
{
	if (nchars != nbytes * 2)
		return -1;
	for (size_t i = 0; i < nbytes; ++i) {
		int hi = xsim_pfroute_hex_val(s[i * 2]);
		int lo = xsim_pfroute_hex_val(s[i * 2 + 1]);
		if (hi < 0 || lo < 0)
			return -1;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

static inline int xsim_pfroute_find_slot_locked(int fd)
{
	if (fd < 0)
		return -1;
	for (int i = 0; i < XSIM_PFROUTE_MAX_FDS; ++i) {
		if (xsim_pfroute_slots[i].in_use && xsim_pfroute_slots[i].fd == fd)
			return i;
	}
	return -1;
}

static inline int xsim_pfroute_is_nonzero_v6(const uint8_t addr[16])
{
	for (int i = 0; i < 16; ++i) {
		if (addr[i] != 0)
			return 1;
	}
	return 0;
}

static inline int xsim_pfroute_is_loopback_v6(const uint8_t addr[16])
{
	for (int i = 0; i < 15; ++i) {
		if (addr[i] != 0)
			return 0;
	}
	return addr[15] == 1;
}

static inline int xsim_pfroute_v6_prefix_match(
	const uint8_t addr[16], const uint8_t net[16], uint32_t plen)
{
	if (plen > 128)
		return 0;
	uint32_t full = plen / 8u;
	uint32_t rem = plen % 8u;
	for (uint32_t i = 0; i < full; ++i) {
		if (addr[i] != net[i])
			return 0;
	}
	if (rem != 0) {
		uint8_t mask = (uint8_t)(0xffu << (8u - rem));
		if (((addr[full] ^ net[full]) & mask) != 0)
			return 0;
	}
	return 1;
}

static inline void xsim_pfroute_fill_v6_netmask(uint32_t plen, uint8_t out[16])
{
	xsim_net_memset(out, 0, 16);
	if (plen > 128)
		plen = 128;
	uint32_t full = plen / 8u;
	uint32_t rem = plen % 8u;
	for (uint32_t i = 0; i < full; ++i)
		out[i] = 0xffu;
	if (rem != 0 && full < 16)
		out[full] = (uint8_t)(0xffu << (8u - rem));
}

static inline int xsim_pfroute_parse_v6_routes_buf(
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
		if (xsim_pfroute_parse_hex_bytes(tok[0], tok_len[0], r.dest, 16) != 0)
			continue;
		if (xsim_net_parse_hex_u32(tok[1], tok_len[1], &r.prefix_len) != 0 || r.prefix_len > 128)
			continue;
		if (xsim_pfroute_parse_hex_bytes(tok[4], tok_len[4], r.gw, 16) != 0)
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

		r.has_gw = xsim_pfroute_is_nonzero_v6(r.gw) ? 1 : 0;
		const struct xsim_net_iface *iface = xsim_net_find_iface_by_name(ifaces, iface_count, r.iface);
		if (!iface)
			continue;
		r.if_index = iface->if_index;
		out[count++] = r;
	}
	return count;
}

static inline int xsim_pfroute_read_v6_routes(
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

	return xsim_pfroute_parse_v6_routes_buf(buf, total, ifaces, iface_count, out, max_routes);
}

static inline long xsim_pfroute_open_impl(int protocol)
{
	if (protocol != 0 &&
	    protocol != XSIM_BSD_PF_ROUTE &&
	    protocol != XSIM_BSD_AF_INET &&
	    protocol != XSIM_BSD_AF_INET6)
		return -XSIM_BSD_EPROTONOSUPPORT;

	int sv[2] = { -1, -1 };
#ifdef __NR_socketcall
	long args[6] = {
		XSIM_LINUX_PF_LOCAL,
		XSIM_LINUX_SOCK_DGRAM,
		0,
		(long)sv,
		0,
		0
	};
	long r = LINUX_SYSCALL(__NR_socketcall, XSIM_LINUX_SYS_SOCKETPAIR, args);
#else
	long r = LINUX_SYSCALL(__NR_socketpair, XSIM_LINUX_PF_LOCAL, XSIM_LINUX_SOCK_DGRAM, 0, sv);
#endif
	if (r < 0)
		return errno_linux_to_bsd((int)r);

	(void)LINUX_SYSCALL(__NR_fcntl, sv[1], XSIM_LINUX_F_SETFD, XSIM_LINUX_FD_CLOEXEC);

	int stale_peer = -1;
	xsim_pfroute_lock();
	int stale = xsim_pfroute_find_slot_locked(sv[0]);
	if (stale >= 0) {
		stale_peer = xsim_pfroute_slots[stale].peer_fd;
		xsim_net_memset(&xsim_pfroute_slots[stale], 0, sizeof(xsim_pfroute_slots[stale]));
		int cur = __atomic_load_n(&xsim_pfroute_active_count, __ATOMIC_RELAXED);
		if (cur > 0)
			__atomic_store_n(&xsim_pfroute_active_count, cur - 1, __ATOMIC_RELEASE);
	}

	int free_idx = -1;
	for (int i = 0; i < XSIM_PFROUTE_MAX_FDS; ++i) {
		if (!xsim_pfroute_slots[i].in_use) {
			free_idx = i;
			break;
		}
	}
	if (free_idx < 0) {
		xsim_pfroute_unlock();
		if (stale_peer >= 0)
			close_internal(stale_peer);
		close_internal(sv[0]);
		close_internal(sv[1]);
		return -XSIM_BSD_ENOMEM;
	}

	xsim_pfroute_slots[free_idx].in_use = 1;
	xsim_pfroute_slots[free_idx].fd = sv[0];
	xsim_pfroute_slots[free_idx].peer_fd = sv[1];
	xsim_pfroute_slots[free_idx].protocol = protocol;
	__atomic_add_fetch(&xsim_pfroute_active_count, 1, __ATOMIC_RELEASE);
	xsim_pfroute_unlock();

	if (stale_peer >= 0)
		close_internal(stale_peer);

	return (long)sv[0];
}

static inline void xsim_pfroute_on_close_impl(int fd)
{
	if (fd < 0)
		return;
	if (__atomic_load_n(&xsim_pfroute_active_count, __ATOMIC_ACQUIRE) == 0)
		return;

	int peer_fd = -1;
	xsim_pfroute_lock();
	int idx = xsim_pfroute_find_slot_locked(fd);
	if (idx >= 0) {
		peer_fd = xsim_pfroute_slots[idx].peer_fd;
		xsim_net_memset(&xsim_pfroute_slots[idx], 0, sizeof(xsim_pfroute_slots[idx]));
		int cur = __atomic_load_n(&xsim_pfroute_active_count, __ATOMIC_RELAXED);
		if (cur > 0)
			__atomic_store_n(&xsim_pfroute_active_count, cur - 1, __ATOMIC_RELEASE);
	}
	xsim_pfroute_unlock();

	if (peer_fd >= 0)
		close_internal(peer_fd);
}

static inline int xsim_pfroute_try_write_with_routes(
	int fd, const void *buf, size_t len, long *retval_out,
	const char *proc_route_path, const char *proc_ipv6_route_path)
{
	if (fd < 0 || !retval_out)
		return 0;
	if (__atomic_load_n(&xsim_pfroute_active_count, __ATOMIC_ACQUIRE) == 0)
		return 0;

	int peer_fd = -1;
	xsim_pfroute_lock();
	int slot_idx = xsim_pfroute_find_slot_locked(fd);
	if (slot_idx >= 0)
		peer_fd = xsim_pfroute_slots[slot_idx].peer_fd;
	xsim_pfroute_unlock();

	if (peer_fd < 0)
		return 0;

	if (!buf) {
		*retval_out = -XSIM_BSD_EFAULT;
		return 1;
	}
	if (len < sizeof(struct xsim_rt_msghdr)) {
		*retval_out = -XSIM_BSD_EINVAL;
		return 1;
	}

	struct xsim_rt_msghdr req;
	xsim_net_memcpy(&req, buf, sizeof(req));
	if (req.rtm_version != XSIM_RTM_VERSION) {
		*retval_out = -XSIM_BSD_EPROTONOSUPPORT;
		return 1;
	}
	if (req.rtm_type != XSIM_RTM_GET && req.rtm_type != XSIM_RTM_GET_SILENT) {
		*retval_out = -XSIM_BSD_EPERM;
		return 1;
	}
	if (!(req.rtm_addrs & XSIM_RTA_DST) || len < sizeof(struct xsim_rt_msghdr) + 4) {
		*retval_out = -XSIM_BSD_EINVAL;
		return 1;
	}

	const uint8_t *dst_ptr = (const uint8_t *)buf + sizeof(struct xsim_rt_msghdr);
	size_t avail = len - sizeof(struct xsim_rt_msghdr);
	uint8_t dst_len = dst_ptr[0];
	uint8_t dst_family = dst_ptr[1];
	if (dst_len < 4 || dst_len > avail) {
		*retval_out = -XSIM_BSD_EINVAL;
		return 1;
	}

	uint32_t scoped_ifindex = ((uint32_t)req.rtm_flags & XSIM_RTF_IFSCOPE) ? req.rtm_index : 0;

	struct xsim_net_iface ifaces[XSIM_NET_MAX_IFACES];
	int n_ifaces = xsim_net_enumerate_ifaces(ifaces, XSIM_NET_MAX_IFACES);
	if (n_ifaces <= 0) {
		*retval_out = -XSIM_BSD_ESRCH;
		return 1;
	}

	const struct xsim_net_iface *matched_iface = NULL;
	int is_v6 = 0;
	int has_gw = 0;
	uint32_t v4_dst_be32 = 0;
	uint32_t v4_gw_be32 = 0;
	uint32_t v4_mask_be32 = 0;
	uint8_t v6_dst[16];
	uint8_t v6_gw[16];
	uint8_t v6_mask[16];
	xsim_net_memset(v6_dst, 0, sizeof(v6_dst));
	xsim_net_memset(v6_gw, 0, sizeof(v6_gw));
	xsim_net_memset(v6_mask, 0, sizeof(v6_mask));

	if (dst_family == XSIM_BSD_AF_INET) {
		if (dst_len < 8) {
			*retval_out = -XSIM_BSD_EINVAL;
			return 1;
		}
		xsim_net_memcpy(&v4_dst_be32, dst_ptr + 4, sizeof(v4_dst_be32));

		int best_plen = -1;
		int best_direct = 0;
		uint32_t lo_default_mask = xsim_pfroute_htonl(0xff000000u);

		if (v4_dst_be32 != 0) {
			for (int i = 0; i < n_ifaces; ++i) {
				const struct xsim_net_iface *ifc = &ifaces[i];
				if (!(ifc->linux_flags & XSIM_LINUX_IFF_UP) || !ifc->has_ipv4)
					continue;
				if (scoped_ifindex != 0 && ifc->if_index != scoped_ifindex)
					continue;
				uint32_t mask = ifc->has_netmask ? ifc->ipv4_netmask_be32
					: ((ifc->linux_flags & XSIM_LINUX_IFF_LOOPBACK) ? lo_default_mask : 0xffffffffu);
				if ((v4_dst_be32 & mask) != (ifc->ipv4_addr_be32 & mask))
					continue;
				int plen = xsim_net_mask_prefix_len(mask);
				if (matched_iface == NULL || plen > best_plen) {
					matched_iface = ifc;
					best_plen = plen;
					best_direct = 1;
					has_gw = 0;
					v4_gw_be32 = 0;
					v4_mask_be32 = mask;
				}
			}
		}

		struct xsim_net_v4_route v4_routes[XSIM_NET_MAX_ROUTES];
		int n_v4 = xsim_net_read_v4_routes(proc_route_path, ifaces, n_ifaces, v4_routes, XSIM_NET_MAX_ROUTES);
		struct xsim_net_v4_route best_r;
		if (n_v4 > 0 && xsim_net_lookup_v4_route(v4_routes, n_v4, v4_dst_be32, scoped_ifindex, &best_r)) {
			const struct xsim_net_iface *rifc = xsim_net_find_iface_by_index(ifaces, n_ifaces, best_r.if_index);
			if (rifc && (rifc->linux_flags & XSIM_LINUX_IFF_UP)) {
				int rplen = xsim_net_mask_prefix_len(best_r.mask_be32);
				int rdirect = (best_r.flags & XSIM_RTF_GATEWAY) ? 0 : 1;
				if (matched_iface == NULL ||
				    rplen > best_plen ||
				    (rplen == best_plen && rdirect > best_direct)) {
					matched_iface = rifc;
					best_plen = rplen;
					best_direct = rdirect;
					has_gw = (best_r.flags & XSIM_RTF_GATEWAY) && best_r.gateway_be32 != 0;
					v4_gw_be32 = has_gw ? best_r.gateway_be32 : 0;
					v4_mask_be32 = best_r.mask_be32;
				}
			}
		}

		if (!matched_iface) {
			*retval_out = -XSIM_BSD_ESRCH;
			return 1;
		}
	} else if (dst_family == XSIM_BSD_AF_INET6) {
		if (dst_len < 24) {
			*retval_out = -XSIM_BSD_EINVAL;
			return 1;
		}
		is_v6 = 1;
		xsim_net_memcpy(v6_dst, dst_ptr + 8, 16);

		struct xsim_net_v6_route v6_routes[XSIM_PFROUTE_MAX_V6_ROUTES];
		int n_v6 = xsim_pfroute_read_v6_routes(proc_ipv6_route_path, ifaces, n_ifaces, v6_routes, XSIM_PFROUTE_MAX_V6_ROUTES);
		int best_plen = -1;
		uint32_t best_metric = 0xffffffffu;
		for (int i = 0; i < n_v6; ++i) {
			const struct xsim_net_v6_route *r = &v6_routes[i];
			if (!(r->flags & XSIM_RTF_UP) || (r->flags & XSIM_LINUX_RTF_V6_REJECT))
				continue;
			if (scoped_ifindex != 0 && r->if_index != scoped_ifindex)
				continue;
			const struct xsim_net_iface *rifc = xsim_net_find_iface_by_index(ifaces, n_ifaces, r->if_index);
			if (!rifc || !(rifc->linux_flags & XSIM_LINUX_IFF_UP))
				continue;
			if (!xsim_pfroute_v6_prefix_match(v6_dst, r->dest, r->prefix_len))
				continue;
			int plen = (int)r->prefix_len;
			if (matched_iface == NULL || plen > best_plen || (plen == best_plen && r->metric < best_metric)) {
				matched_iface = rifc;
				best_plen = plen;
				best_metric = r->metric;
				has_gw = r->has_gw;
				xsim_net_memcpy(v6_gw, r->gw, 16);
				xsim_pfroute_fill_v6_netmask(r->prefix_len, v6_mask);
			}
		}

		if (!matched_iface && xsim_pfroute_is_loopback_v6(v6_dst)) {
			for (int i = 0; i < n_ifaces; ++i) {
				const struct xsim_net_iface *ifc = &ifaces[i];
				if (!(ifc->linux_flags & XSIM_LINUX_IFF_UP) ||
				    !(ifc->linux_flags & XSIM_LINUX_IFF_LOOPBACK))
					continue;
				if (scoped_ifindex != 0 && ifc->if_index != scoped_ifindex)
					continue;
				matched_iface = ifc;
				has_gw = 0;
				xsim_pfroute_fill_v6_netmask(128, v6_mask);
				break;
			}
		}

		if (!matched_iface) {
			*retval_out = -XSIM_BSD_ESRCH;
			return 1;
		}
	} else {
		*retval_out = -XSIM_BSD_EAFNOSUPPORT;
		return 1;
	}

	uint8_t reply_buf[256];
	xsim_net_memset(reply_buf, 0, sizeof(reply_buf));
	size_t off = sizeof(struct xsim_rt_msghdr);

	size_t name_len = xsim_net_strnlen(matched_iface->guest_name, sizeof(matched_iface->guest_name));
	size_t sdl_raw = 8u + name_len;
	if (sdl_raw < 20u)
		sdl_raw = 20u;
	size_t sdl_aligned = xsim_pfroute_round4(sdl_raw);
	if (sdl_aligned > sizeof(struct xsim_pfroute_sockaddr_dl))
		sdl_aligned = sizeof(struct xsim_pfroute_sockaddr_dl);

	struct xsim_pfroute_sockaddr_dl sdl;
	xsim_net_memset(&sdl, 0, sizeof(sdl));
	sdl.sdl_len = (uint8_t)sdl_raw;
	sdl.sdl_family = XSIM_BSD_AF_LINK;
	sdl.sdl_index = (uint16_t)matched_iface->if_index;
	sdl.sdl_type = matched_iface->sdl_type;
	sdl.sdl_nlen = (uint8_t)name_len;
	if (name_len > sizeof(sdl.sdl_data))
		name_len = sizeof(sdl.sdl_data);
	xsim_net_memcpy(sdl.sdl_data, matched_iface->guest_name, name_len);

	if (!is_v6) {
		struct xsim_pfroute_sockaddr_in sa_dst;
		xsim_net_memset(&sa_dst, 0, sizeof(sa_dst));
		sa_dst.sin_len = (uint8_t)sizeof(sa_dst);
		sa_dst.sin_family = XSIM_BSD_AF_INET;
		sa_dst.sin_addr = v4_dst_be32;
		xsim_net_memcpy(reply_buf + off, &sa_dst, sizeof(sa_dst));
		off += xsim_pfroute_round4(sizeof(sa_dst));

		if (has_gw) {
			struct xsim_pfroute_sockaddr_in sa_gw;
			xsim_net_memset(&sa_gw, 0, sizeof(sa_gw));
			sa_gw.sin_len = (uint8_t)sizeof(sa_gw);
			sa_gw.sin_family = XSIM_BSD_AF_INET;
			sa_gw.sin_addr = v4_gw_be32;
			xsim_net_memcpy(reply_buf + off, &sa_gw, sizeof(sa_gw));
			off += xsim_pfroute_round4(sizeof(sa_gw));
		} else {
			xsim_net_memcpy(reply_buf + off, &sdl, sdl_raw);
			off += sdl_aligned;
		}

		struct xsim_pfroute_sockaddr_in sa_mask;
		xsim_net_memset(&sa_mask, 0, sizeof(sa_mask));
		sa_mask.sin_len = (uint8_t)sizeof(sa_mask);
		sa_mask.sin_family = XSIM_BSD_AF_INET;
		sa_mask.sin_addr = v4_mask_be32;
		xsim_net_memcpy(reply_buf + off, &sa_mask, sizeof(sa_mask));
		off += xsim_pfroute_round4(sizeof(sa_mask));
	} else {
		struct xsim_pfroute_sockaddr_in6 sa_dst6;
		xsim_net_memset(&sa_dst6, 0, sizeof(sa_dst6));
		sa_dst6.sin6_len = (uint8_t)sizeof(sa_dst6);
		sa_dst6.sin6_family = XSIM_BSD_AF_INET6;
		xsim_net_memcpy(sa_dst6.sin6_addr, v6_dst, 16);
		xsim_net_memcpy(reply_buf + off, &sa_dst6, sizeof(sa_dst6));
		off += xsim_pfroute_round4(sizeof(sa_dst6));

		if (has_gw) {
			struct xsim_pfroute_sockaddr_in6 sa_gw6;
			xsim_net_memset(&sa_gw6, 0, sizeof(sa_gw6));
			sa_gw6.sin6_len = (uint8_t)sizeof(sa_gw6);
			sa_gw6.sin6_family = XSIM_BSD_AF_INET6;
			xsim_net_memcpy(sa_gw6.sin6_addr, v6_gw, 16);
			xsim_net_memcpy(reply_buf + off, &sa_gw6, sizeof(sa_gw6));
			off += xsim_pfroute_round4(sizeof(sa_gw6));
		} else {
			xsim_net_memcpy(reply_buf + off, &sdl, sdl_raw);
			off += sdl_aligned;
		}

		struct xsim_pfroute_sockaddr_in6 sa_mask6;
		xsim_net_memset(&sa_mask6, 0, sizeof(sa_mask6));
		sa_mask6.sin6_len = (uint8_t)sizeof(sa_mask6);
		sa_mask6.sin6_family = XSIM_BSD_AF_INET6;
		xsim_net_memcpy(sa_mask6.sin6_addr, v6_mask, 16);
		xsim_net_memcpy(reply_buf + off, &sa_mask6, sizeof(sa_mask6));
		off += xsim_pfroute_round4(sizeof(sa_mask6));
	}

	xsim_net_memcpy(reply_buf + off, &sdl, sdl_raw);
	off += sdl_aligned;

	struct xsim_rt_msghdr reply;
	xsim_net_memset(&reply, 0, sizeof(reply));
	reply.rtm_msglen = (uint16_t)off;
	reply.rtm_version = XSIM_RTM_VERSION;
	reply.rtm_type = XSIM_RTM_GET;
	reply.rtm_index = (uint16_t)matched_iface->if_index;
	reply.rtm_flags = (int32_t)(XSIM_RTF_UP | XSIM_RTF_DONE |
		(has_gw ? XSIM_RTF_GATEWAY : 0u) |
		(scoped_ifindex ? XSIM_RTF_IFSCOPE : 0u));
	reply.rtm_addrs = XSIM_RTA_DST | XSIM_RTA_GATEWAY | XSIM_RTA_NETMASK | XSIM_RTA_IFP;
	reply.rtm_pid = (req.rtm_pid != 0) ? req.rtm_pid : (int32_t)LINUX_SYSCALL(__NR_getpid);
	reply.rtm_seq = req.rtm_seq;
	reply.rtm_errno = 0;
	reply.rtm_inits = 0;
	reply.rmx[1] = matched_iface->mtu;
	xsim_net_memcpy(reply_buf, &reply, sizeof(reply));

#ifdef __NR_socketcall
	long sargs[6] = {
		(long)peer_fd,
		(long)reply_buf,
		(long)off,
		(long)XSIM_LINUX_MSG_DONTWAIT,
		0,
		0
	};
	long sr = LINUX_SYSCALL(__NR_socketcall, XSIM_LINUX_SYS_SENDTO, sargs);
#else
	long sr = LINUX_SYSCALL(__NR_sendto, peer_fd, reply_buf, off, XSIM_LINUX_MSG_DONTWAIT, NULL, 0);
#endif
	if (sr < 0) {
		*retval_out = errno_linux_to_bsd((int)sr);
		return 1;
	}

	*retval_out = (long)len;
	return 1;
}

/* XSIM_PFROUTE_IMPL_END */

#endif /* XSIM_PFROUTE_IMPL_H */
