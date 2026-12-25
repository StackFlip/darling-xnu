#ifndef XSIM_NECP_IMPL_H
#define XSIM_NECP_IMPL_H

#ifndef XSIM_HOST_TEST
#include <stddef.h>
#include <stdint.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_net_linux.h>
#endif

/* XSIM_NECP_IMPL_BEGIN */

#define XSIM_LINUX_EFD_NONBLOCK 04000
#define XSIM_LINUX_EFD_CLOEXEC  02000000

#define XSIM_NECP_OPEN_FLAG_OBSERVER      0x01
#define XSIM_NECP_OPEN_FLAG_BACKGROUND    0x02
#define XSIM_NECP_OPEN_FLAG_PUSH_OBSERVER 0x04
#define XSIM_NECP_OPEN_VALID_FLAGS        0x07

#define XSIM_NECP_ACTION_ADD                    1
#define XSIM_NECP_ACTION_REMOVE                 2
#define XSIM_NECP_ACTION_COPY_PARAMETERS        3
#define XSIM_NECP_ACTION_COPY_RESULT            4
#define XSIM_NECP_ACTION_COPY_LIST              5
#define XSIM_NECP_ACTION_REQUEST_NEXUS          6
#define XSIM_NECP_ACTION_AGENT                  7
#define XSIM_NECP_ACTION_COPY_AGENT             8
#define XSIM_NECP_ACTION_COPY_INTERFACE         9
#define XSIM_NECP_ACTION_SET_STATISTICS         10
#define XSIM_NECP_ACTION_COPY_ROUTE_STATISTICS  11
#define XSIM_NECP_ACTION_AGENT_USE              12
#define XSIM_NECP_ACTION_MAP_SYSCTLS            13
#define XSIM_NECP_ACTION_UPDATE_CACHE           14
#define XSIM_NECP_ACTION_COPY_CLIENT_UPDATE     15
#define XSIM_NECP_ACTION_COPY_UPDATED_RESULT    16
#define XSIM_NECP_ACTION_ADD_FLOW               17
#define XSIM_NECP_ACTION_REMOVE_FLOW            18
#define XSIM_NECP_ACTION_CLAIM                  19
#define XSIM_NECP_ACTION_GET_INTERFACE_ADDRESS  21
#define XSIM_NECP_ACTION_COPY_UPDATED_RESULT_FINAL 26

#define XSIM_NECP_PARAM_BOUND_INTERFACE         9
#define XSIM_NECP_PARAM_LOCAL_ADDRESS           12
#define XSIM_NECP_PARAM_REMOTE_ADDRESS          13
#define XSIM_NECP_PARAM_PROHIBIT_INTERFACE      100
#define XSIM_NECP_PARAM_PROHIBIT_IF_TYPE        101
#define XSIM_NECP_PARAM_REQUIRE_IF_TYPE         111
#define XSIM_NECP_PARAM_LOCAL_ENDPOINT          200
#define XSIM_NECP_PARAM_REMOTE_ENDPOINT         201
#define XSIM_NECP_PARAM_FLAGS                   250

#define XSIM_NECP_PARAM_FLAG_MULTIPATH          0x0001u
#define XSIM_NECP_PARAM_FLAG_BROWSE             0x0002u
#define XSIM_NECP_PARAM_FLAG_LISTENER           0x0008u

#define XSIM_NECP_RESULT_CLIENT_ID              1
#define XSIM_NECP_RESULT_POLICY_RESULT          2
#define XSIM_NECP_RESULT_POLICY_RESULT_PARAM    3
#define XSIM_NECP_RESULT_INTERFACE_INDEX        5
#define XSIM_NECP_RESULT_FLAGS                  7
#define XSIM_NECP_RESULT_INTERFACE              8
#define XSIM_NECP_RESULT_EFFECTIVE_MTU          10
#define XSIM_NECP_RESULT_FLOW                   11
#define XSIM_NECP_RESULT_FLOW_ID                16
#define XSIM_NECP_RESULT_INTERFACE_TIME_DELTA   17
#define XSIM_NECP_RESULT_GATEWAY                212
#define XSIM_NECP_RESULT_LINK_QUALITY           218

#define XSIM_NECP_RESULT_FLAG_IS_LOCAL          0x0001u
#define XSIM_NECP_RESULT_FLAG_IS_DIRECT         0x0002u
#define XSIM_NECP_RESULT_FLAG_HAS_IPV4          0x0004u
#define XSIM_NECP_RESULT_FLAG_HAS_IPV6          0x0008u
#define XSIM_NECP_RESULT_FLAG_DEFUNCT           0x0010u
#define XSIM_NECP_RESULT_FLAG_SATISFIED         0x0020u
#define XSIM_NECP_RESULT_FLAG_FLOW_ASSIGNED     0x0040u
#define XSIM_NECP_RESULT_FLAG_FLOW_VIABLE       0x0080u
#define XSIM_NECP_RESULT_FLAG_IS_GLOBAL_INTERNET 0x100000u

#define XSIM_NECP_POLICY_RESULT_NONE            0u
#define XSIM_NECP_POLICY_RESULT_PASS            1u
#define XSIM_NECP_POLICY_RESULT_DROP            3u
#define XSIM_NECP_POLICY_RESULT_SOCKET_SCOPED   12u

#define XSIM_NECP_IF_FLAG_HAS_NETMASK           0x0080u
#define XSIM_NECP_IF_FLAG_HAS_BROADCAST         0x0100u
#define XSIM_NECP_IF_FLAG_SUPPORTS_MULTICAST    0x0200u
#define XSIM_NECP_IF_FLAG_IPV4_ROUTABLE         0x1000u
#define XSIM_NECP_IF_FLAG_IPV6_ROUTABLE         0x2000u

#define XSIM_IFRTYPE_FUNCTIONAL_UNKNOWN         0u
#define XSIM_IFRTYPE_FUNCTIONAL_LOOPBACK        1u
#define XSIM_IFRTYPE_FUNCTIONAL_WIRED           2u

#define XSIM_NECP_FLOW_FLAG_OVERRIDE_ADDRESS    0x0010u

#define XSIM_NECP_MAX_FDS                       32
#define XSIM_NECP_MAX_CLIENTS                   128
#define XSIM_NECP_MAX_FLOWS                     256
#define XSIM_NECP_MAX_PARAM_SIZE                1024
#define XSIM_NECP_MAX_RESULT_SIZE               512

struct xsim_necp_tlv_header {
	uint8_t type;
	uint32_t length;
} __attribute__((__packed__));

struct xsim_necp_result_interface {
	uint32_t generation;
	uint32_t index;
};

struct xsim_necp_interface_signature {
	uint8_t signature[20];
	uint8_t signature_len;
};

struct xsim_necp_interface_details {
	char name[24];
	uint32_t index;
	uint32_t generation;
	uint32_t functional_type;
	uint32_t delegate_index;
	uint32_t flags;
	uint32_t mtu;
	struct xsim_necp_interface_signature ipv4_signature;
	struct xsim_necp_interface_signature ipv6_signature;
	uint32_t ipv4_netmask;
	uint32_t ipv4_broadcast;
	uint32_t tso_max_segment_size_v4;
	uint32_t tso_max_segment_size_v6;
	uint32_t hwcsum_flags;
	uint8_t radio_type;
	uint8_t radio_channel;
	uint8_t l4s_mode;
};

struct xsim_necp_client_flow_stats {
	uint32_t stats_type;
	uint32_t stats_version;
	uint32_t stats_size;
	uint64_t stats_addr;
};

struct xsim_necp_client_add_flow {
	uint8_t agent_uuid[16];
	uint8_t registration_id[16];
	uint16_t flags;
	uint16_t stats_request_count;
} __attribute__((__packed__));

struct xsim_necp_flow_header {
	struct xsim_necp_tlv_header outer_header;
	struct xsim_necp_tlv_header flow_id_tlv_header;
	uint8_t flow_id[16];
	struct xsim_necp_tlv_header flags_tlv_header;
	uint32_t flags_value;
	struct xsim_necp_tlv_header interface_tlv_header;
	struct xsim_necp_result_interface interface_value;
} __attribute__((__packed__));

struct xsim_necp_stat_counts {
	uint64_t rxpackets;
	uint64_t rxbytes;
	uint64_t txpackets;
	uint64_t txbytes;
	uint32_t rxduplicatebytes;
	uint32_t rxoutoforderbytes;
	uint32_t txretransmit;
	uint32_t connectattempts;
	uint32_t connectsuccesses;
	uint32_t min_rtt;
	uint32_t avg_rtt;
	uint32_t var_rtt;
	uint32_t route_flags;
};

struct xsim_necp_fd_slot {
	int in_use;
	int fd;
	int flags;
	int signaled;
};

struct xsim_necp_parsed_params {
	char bound_ifname[24];
	uint8_t has_bound_if;
	uint32_t param_flags;
	uint8_t req_if_type;
	uint8_t has_req_if_type;
	uint8_t prohib_if_types[4];
	uint8_t num_prohib_if_types;
	char prohib_ifnames[4][24];
	uint8_t num_prohib_ifnames;
	uint8_t has_remote_v4;
	uint32_t remote_v4_be32;
	uint8_t has_remote_v6;
	uint8_t remote_v6[16];
};

struct xsim_necp_client_slot {
	int in_use;
	int fd_slot_idx;
	uint8_t client_id[16];
	uint8_t parameters[XSIM_NECP_MAX_PARAM_SIZE];
	uint32_t parameters_length;
	uint8_t result[XSIM_NECP_MAX_RESULT_SIZE];
	uint32_t result_length;
	uint32_t routed_if_index;
	uint32_t result_flags;
	int result_read;
};

struct xsim_necp_flow_slot {
	int in_use;
	int fd_slot_idx;
	int client_idx;
	uint8_t flow_id[16];
	uint32_t interface_index;
	uint32_t flow_flags;
	int assigned;
	int viable;
	int flow_result_read;
};

static volatile int xsim_necp_lock_word = 0;
static uint64_t xsim_necp_uuid_seq = 1;
static struct xsim_necp_fd_slot xsim_necp_fds[XSIM_NECP_MAX_FDS];
static struct xsim_necp_client_slot xsim_necp_clients[XSIM_NECP_MAX_CLIENTS];
static struct xsim_necp_flow_slot xsim_necp_flows[XSIM_NECP_MAX_FLOWS];

static inline void xsim_necp_lock(void)
{
	while (__atomic_exchange_n(&xsim_necp_lock_word, 1, __ATOMIC_ACQUIRE) != 0) {
#if defined(__i386__) || defined(__x86_64__)
		__builtin_ia32_pause();
#endif
	}
}

static inline void xsim_necp_unlock(void)
{
	__atomic_store_n(&xsim_necp_lock_word, 0, __ATOMIC_RELEASE);
}

static inline void xsim_necp_gen_uuid(uint8_t out[16], int is_flow)
{
	long r = LINUX_SYSCALL(__NR_getrandom, out, 16, 0);
	if (r != 16) {
		uint64_t s = __atomic_add_fetch(&xsim_necp_uuid_seq, 1ULL, __ATOMIC_RELAXED);
		uint64_t a = s * 0x9e3779b97f4a7c15ULL ^ 0x5853494d4e454350ULL;
		uint64_t b = (s + 0x10001ULL) * 0xbf58476d1ce4e5b9ULL;
		xsim_net_memcpy(out, &a, 8);
		xsim_net_memcpy(out + 8, &b, 8);
	}
	out[6] = (uint8_t)((out[6] & 0x0fU) | 0x40U);
	out[8] = (uint8_t)((out[8] & 0x3fU) | 0x80U);
	if (is_flow)
		out[9] = (uint8_t)(out[9] | 0x01U);
	else
		out[9] = (uint8_t)(out[9] & (uint8_t)~0x01U);
}

static inline uint32_t xsim_necp_write_tlv(
	uint8_t *buf, uint32_t cap, uint32_t cursor,
	uint8_t type, uint32_t length, const void *value)
{
	uint32_t needed = (uint32_t)sizeof(struct xsim_necp_tlv_header) + length;
	if (cursor > cap || needed > (cap - cursor))
		return cursor;
	struct xsim_necp_tlv_header hdr;
	hdr.type = type;
	hdr.length = length;
	xsim_net_memcpy(buf + cursor, &hdr, sizeof(hdr));
	if (length > 0 && value != NULL)
		xsim_net_memcpy(buf + cursor + sizeof(hdr), value, length);
	return cursor + needed;
}

static inline void xsim_necp_extract_sockaddr(const uint8_t *sa, uint32_t avail, struct xsim_necp_parsed_params *p)
{
	if (avail < 16)
		return;
	uint8_t sa_family = sa[1];
	if (sa_family == XSIM_BSD_AF_INET) {
		uint32_t addr = 0;
		xsim_net_memcpy(&addr, sa + 4, 4);
		if (addr != 0) {
			p->has_remote_v4 = 1;
			p->remote_v4_be32 = addr;
		}
	} else if (sa_family == XSIM_BSD_AF_INET6 && avail >= 28) {
		int nonzero = 0;
		for (int i = 0; i < 16; ++i) {
			if (sa[8 + i] != 0) {
				nonzero = 1;
				break;
			}
		}
		if (nonzero) {
			p->has_remote_v6 = 1;
			xsim_net_memcpy(p->remote_v6, sa + 8, 16);
		}
	}
}

static inline void xsim_necp_parse_params(
	const uint8_t *buf, uint32_t len, struct xsim_necp_parsed_params *out)
{
	xsim_net_memset(out, 0, sizeof(*out));
	uint32_t off = 0;
	while (off + sizeof(struct xsim_necp_tlv_header) <= len) {
		struct xsim_necp_tlv_header hdr;
		xsim_net_memcpy(&hdr, buf + off, sizeof(hdr));
		uint32_t body_off = off + (uint32_t)sizeof(hdr);
		if (hdr.length > (len - body_off))
			break;
		const uint8_t *val = buf + body_off;
		switch (hdr.type) {
		case XSIM_NECP_PARAM_BOUND_INTERFACE:
			if (hdr.length > 0 && hdr.length <= 24) {
				uint32_t n = hdr.length < 23 ? hdr.length : 23;
				xsim_net_memcpy(out->bound_ifname, val, n);
				out->bound_ifname[n] = '\0';
				out->has_bound_if = 1;
			}
			break;
		case XSIM_NECP_PARAM_REMOTE_ADDRESS:
			if (hdr.length >= 17)
				xsim_necp_extract_sockaddr(val + 1, hdr.length - 1, out);
			break;
		case XSIM_NECP_PARAM_REMOTE_ENDPOINT:
			if (hdr.length >= 16)
				xsim_necp_extract_sockaddr(val, hdr.length, out);
			break;
		case XSIM_NECP_PARAM_PROHIBIT_INTERFACE:
			if (out->num_prohib_ifnames < 4 && hdr.length > 0 && hdr.length <= 24) {
				uint32_t n = hdr.length < 23 ? hdr.length : 23;
				xsim_net_memcpy(out->prohib_ifnames[out->num_prohib_ifnames], val, n);
				out->prohib_ifnames[out->num_prohib_ifnames][n] = '\0';
				out->num_prohib_ifnames++;
			}
			break;
		case XSIM_NECP_PARAM_PROHIBIT_IF_TYPE:
			if (out->num_prohib_if_types < 4 && hdr.length >= 1)
				out->prohib_if_types[out->num_prohib_if_types++] = val[0];
			break;
		case XSIM_NECP_PARAM_REQUIRE_IF_TYPE:
			if (hdr.length >= 1 && val[0] != 0) {
				out->req_if_type = val[0];
				out->has_req_if_type = 1;
			}
			break;
		case XSIM_NECP_PARAM_FLAGS:
			if (hdr.length >= 4)
				xsim_net_memcpy(&out->param_flags, val, 4);
			break;
		default:
			break;
		}
		off = body_off + hdr.length;
	}
}

static inline uint32_t xsim_necp_iface_functional_type(const struct xsim_net_iface *iface)
{
	return (iface->bsd_flags & XSIM_BSD_IFF_LOOPBACK)
		? XSIM_IFRTYPE_FUNCTIONAL_LOOPBACK
		: XSIM_IFRTYPE_FUNCTIONAL_WIRED;
}

static inline int xsim_necp_iface_allowed(
	const struct xsim_net_iface *iface, const struct xsim_necp_parsed_params *p)
{
	if (!iface)
		return 0;
	if (!(iface->bsd_flags & XSIM_BSD_IFF_UP) || !(iface->bsd_flags & XSIM_BSD_IFF_RUNNING))
		return 0;
	for (uint8_t i = 0; i < p->num_prohib_ifnames; ++i) {
		if (xsim_net_streq(iface->guest_name, p->prohib_ifnames[i]))
			return 0;
	}
	uint32_t ftype = xsim_necp_iface_functional_type(iface);
	for (uint8_t i = 0; i < p->num_prohib_if_types; ++i) {
		if (ftype == p->prohib_if_types[i])
			return 0;
	}
	if (p->has_req_if_type && ftype != p->req_if_type)
		return 0;
	return 1;
}

static inline int xsim_necp_is_loopback_v6(const uint8_t addr[16])
{
	for (int i = 0; i < 15; ++i) {
		if (addr[i] != 0)
			return 0;
	}
	return addr[15] == 1;
}

static inline int xsim_necp_iface_routes_v6(
	const struct xsim_net_iface *ifaces, int n_if, const struct xsim_net_iface *iface)
{
	if (iface->bsd_flags & XSIM_BSD_IFF_LOOPBACK)
		return 0;
	struct xsim_net_v6_route routes[XSIM_NET_MAX_V6_ROUTES];
	int n_rt = xsim_net_read_v6_routes(NULL, ifaces, n_if, routes, XSIM_NET_MAX_V6_ROUTES);
	return xsim_net_has_default_v6_route(routes, n_rt, iface->if_index);
}

static inline void xsim_necp_evaluate_client_result(
	struct xsim_necp_client_slot *c, const char *proc_route_path)
{
	struct xsim_necp_parsed_params p;
	xsim_necp_parse_params(c->parameters, c->parameters_length, &p);

	struct xsim_net_iface ifaces[XSIM_NET_MAX_IFACES];
	int n_if = xsim_net_enumerate_ifaces(ifaces, XSIM_NET_MAX_IFACES);
	if (n_if < 0)
		n_if = 0;

	struct xsim_net_v4_route routes[XSIM_NET_MAX_ROUTES];
	int n_rt = xsim_net_read_v4_routes(proc_route_path, ifaces, n_if, routes, XSIM_NET_MAX_ROUTES);
	if (n_rt < 0)
		n_rt = 0;

	const struct xsim_net_iface *chosen = NULL;
	struct xsim_net_v4_route chosen_route;
	xsim_net_memset(&chosen_route, 0, sizeof(chosen_route));
	int have_route = 0;
	uint32_t scoped_if_index = 0;

	if (p.has_bound_if) {
		const struct xsim_net_iface *bound = xsim_net_find_iface_by_guest_name(ifaces, n_if, p.bound_ifname);
		if (bound && xsim_necp_iface_allowed(bound, &p)) {
			chosen = bound;
			scoped_if_index = bound->if_index;
			if (p.has_remote_v4)
				have_route = xsim_net_lookup_v4_route(routes, n_rt, p.remote_v4_be32, bound->if_index, &chosen_route);
			else
				have_route = xsim_net_lookup_v4_route(routes, n_rt, 0u, bound->if_index, &chosen_route);
		}
	} else if (p.has_remote_v4) {
		uint8_t first_octet = (uint8_t)(p.remote_v4_be32 & 0xffu);
		if (first_octet == 127u) {
			for (int i = 0; i < n_if; ++i) {
				if ((ifaces[i].bsd_flags & XSIM_BSD_IFF_LOOPBACK) && xsim_necp_iface_allowed(&ifaces[i], &p)) {
					chosen = &ifaces[i];
					break;
				}
			}
		} else {
			if (xsim_net_lookup_v4_route(routes, n_rt, p.remote_v4_be32, 0u, &chosen_route)) {
				const struct xsim_net_iface *r_if = xsim_net_find_iface_by_index(ifaces, n_if, chosen_route.if_index);
				if (r_if && xsim_necp_iface_allowed(r_if, &p)) {
					chosen = r_if;
					have_route = 1;
				}
			}
			if (!chosen) {
				for (int i = 0; i < n_if; ++i) {
					if (ifaces[i].has_ipv4 && ifaces[i].ipv4_addr_be32 == p.remote_v4_be32 &&
					    xsim_necp_iface_allowed(&ifaces[i], &p)) {
						chosen = &ifaces[i];
						break;
					}
				}
			}
		}
	} else if (p.has_remote_v6) {
		if (xsim_necp_is_loopback_v6(p.remote_v6)) {
			for (int i = 0; i < n_if; ++i) {
				if ((ifaces[i].bsd_flags & XSIM_BSD_IFF_LOOPBACK) && xsim_necp_iface_allowed(&ifaces[i], &p)) {
					chosen = &ifaces[i];
					break;
				}
			}
		}
	} else {
		/* Default evaluator path: prefer UP interface owning default IPv4 route 0.0.0.0/0. */
		if (xsim_net_lookup_v4_route(routes, n_rt, 0u, 0u, &chosen_route)) {
			const struct xsim_net_iface *r_if = xsim_net_find_iface_by_index(ifaces, n_if, chosen_route.if_index);
			if (r_if && !(r_if->bsd_flags & XSIM_BSD_IFF_LOOPBACK) && xsim_necp_iface_allowed(r_if, &p)) {
				chosen = r_if;
				have_route = 1;
			}
		}
		if (!chosen) {
			for (int i = 0; i < n_if; ++i) {
				if (!(ifaces[i].bsd_flags & XSIM_BSD_IFF_LOOPBACK) && ifaces[i].has_ipv4 &&
				    xsim_necp_iface_allowed(&ifaces[i], &p)) {
					chosen = &ifaces[i];
					break;
				}
			}
		}
		if (!chosen && p.has_req_if_type && p.req_if_type == XSIM_IFRTYPE_FUNCTIONAL_LOOPBACK) {
			for (int i = 0; i < n_if; ++i) {
				if ((ifaces[i].bsd_flags & XSIM_BSD_IFF_LOOPBACK) && xsim_necp_iface_allowed(&ifaces[i], &p)) {
					chosen = &ifaces[i];
					break;
				}
			}
		}
	}

	uint32_t flags = 0;
	uint32_t policy_result = XSIM_NECP_POLICY_RESULT_PASS;
	if (scoped_if_index != 0)
		policy_result = XSIM_NECP_POLICY_RESULT_SOCKET_SCOPED;

	if (p.param_flags & XSIM_NECP_PARAM_FLAG_LISTENER) {
		flags |= XSIM_NECP_RESULT_FLAG_SATISFIED | XSIM_NECP_RESULT_FLAG_HAS_IPV4;
	} else if (chosen != NULL) {
		flags |= XSIM_NECP_RESULT_FLAG_SATISFIED | XSIM_NECP_RESULT_FLAG_FLOW_VIABLE;
		if (chosen->has_ipv4)
			flags |= XSIM_NECP_RESULT_FLAG_HAS_IPV4;
		if (xsim_necp_iface_routes_v6(ifaces, n_if, chosen))
			flags |= XSIM_NECP_RESULT_FLAG_HAS_IPV6;
		if (chosen->bsd_flags & XSIM_BSD_IFF_LOOPBACK) {
			flags |= XSIM_NECP_RESULT_FLAG_IS_LOCAL | XSIM_NECP_RESULT_FLAG_IS_DIRECT;
		} else if (have_route && (chosen_route.flags & XSIM_RTF_GATEWAY) && chosen_route.gateway_be32 != 0) {
			flags |= XSIM_NECP_RESULT_FLAG_IS_GLOBAL_INTERNET;
		} else {
			flags |= XSIM_NECP_RESULT_FLAG_IS_DIRECT;
		}
	} else if (p.has_bound_if || p.has_req_if_type) {
		policy_result = XSIM_NECP_POLICY_RESULT_DROP;
	}

	c->routed_if_index = chosen ? chosen->if_index : 0u;
	c->result_flags = flags;

	uint8_t *out = c->result;
	uint32_t cur = 0;
	cur = xsim_necp_write_tlv(out, XSIM_NECP_MAX_RESULT_SIZE, cur, XSIM_NECP_RESULT_FLAGS, sizeof(flags), &flags);
	cur = xsim_necp_write_tlv(out, XSIM_NECP_MAX_RESULT_SIZE, cur, XSIM_NECP_RESULT_CLIENT_ID, 16u, c->client_id);
	cur = xsim_necp_write_tlv(out, XSIM_NECP_MAX_RESULT_SIZE, cur, XSIM_NECP_RESULT_POLICY_RESULT, sizeof(policy_result), &policy_result);
	if (policy_result == XSIM_NECP_POLICY_RESULT_SOCKET_SCOPED && scoped_if_index != 0) {
		cur = xsim_necp_write_tlv(out, XSIM_NECP_MAX_RESULT_SIZE, cur, XSIM_NECP_RESULT_POLICY_RESULT_PARAM, sizeof(scoped_if_index), &scoped_if_index);
	}
	if (chosen != NULL) {
		uint32_t if_idx = chosen->if_index;
		cur = xsim_necp_write_tlv(out, XSIM_NECP_MAX_RESULT_SIZE, cur, XSIM_NECP_RESULT_INTERFACE_INDEX, sizeof(if_idx), &if_idx);
		if (chosen->mtu > 0) {
			uint32_t mtu = chosen->mtu;
			cur = xsim_necp_write_tlv(out, XSIM_NECP_MAX_RESULT_SIZE, cur, XSIM_NECP_RESULT_EFFECTIVE_MTU, sizeof(mtu), &mtu);
		}
		int8_t lqm = 100;
		cur = xsim_necp_write_tlv(out, XSIM_NECP_MAX_RESULT_SIZE, cur, XSIM_NECP_RESULT_LINK_QUALITY, sizeof(lqm), &lqm);
		if (have_route && (chosen_route.flags & XSIM_RTF_GATEWAY) && chosen_route.gateway_be32 != 0) {
			uint8_t ep[28];
			xsim_net_memset(ep, 0, sizeof(ep));
			ep[0] = 16;
			ep[1] = XSIM_BSD_AF_INET;
			xsim_net_memcpy(ep + 4, &chosen_route.gateway_be32, 4);
			cur = xsim_necp_write_tlv(out, XSIM_NECP_MAX_RESULT_SIZE, cur, XSIM_NECP_RESULT_GATEWAY, sizeof(ep), ep);
		}
		struct xsim_necp_result_interface iface_tlv;
		iface_tlv.generation = 1u;
		iface_tlv.index = chosen->if_index;
		cur = xsim_necp_write_tlv(out, XSIM_NECP_MAX_RESULT_SIZE, cur, XSIM_NECP_RESULT_INTERFACE, sizeof(iface_tlv), &iface_tlv);
		uint32_t delta = 1u;
		cur = xsim_necp_write_tlv(out, XSIM_NECP_MAX_RESULT_SIZE, cur, XSIM_NECP_RESULT_INTERFACE_TIME_DELTA, sizeof(delta), &delta);
	}
	c->result_length = cur;
}

static inline int xsim_necp_find_fd_slot_locked(int fd)
{
	if (fd < 0)
		return -1;
	for (int i = 0; i < XSIM_NECP_MAX_FDS; ++i) {
		if (xsim_necp_fds[i].in_use && xsim_necp_fds[i].fd == fd)
			return i;
	}
	return -1;
}

static inline int xsim_necp_fd_has_unread_locked(int fd_slot_idx)
{
	for (int i = 0; i < XSIM_NECP_MAX_CLIENTS; ++i) {
		if (!xsim_necp_clients[i].in_use || xsim_necp_clients[i].fd_slot_idx != fd_slot_idx)
			continue;
		if (!xsim_necp_clients[i].result_read)
			return 1;
		for (int j = 0; j < XSIM_NECP_MAX_FLOWS; ++j) {
			if (xsim_necp_flows[j].in_use && xsim_necp_flows[j].client_idx == i &&
			    !xsim_necp_flows[j].flow_result_read)
				return 1;
		}
	}
	return 0;
}

static inline void xsim_necp_sync_eventfd_locked(int fd_slot_idx)
{
	struct xsim_necp_fd_slot *slot = &xsim_necp_fds[fd_slot_idx];
	int want = xsim_necp_fd_has_unread_locked(fd_slot_idx);
	if (want && !slot->signaled) {
		uint64_t inc = 1ULL;
		long w = LINUX_SYSCALL(__NR_write, slot->fd, &inc, sizeof(inc));
		if (w == (long)sizeof(inc))
			slot->signaled = 1;
	} else if (!want && slot->signaled) {
		uint64_t val = 0ULL;
		(void)LINUX_SYSCALL(__NR_read, slot->fd, &val, sizeof(val));
		slot->signaled = 0;
	}
}

static inline int xsim_necp_find_client_locked(
	int fd_slot_idx, const uint8_t uuid[16], int *matched_flow_idx_out)
{
	if (matched_flow_idx_out)
		*matched_flow_idx_out = -1;
	if (uuid[9] & 0x01U) {
		for (int j = 0; j < XSIM_NECP_MAX_FLOWS; ++j) {
			if (xsim_necp_flows[j].in_use && xsim_necp_flows[j].fd_slot_idx == fd_slot_idx &&
			    xsim_net_memcmp(xsim_necp_flows[j].flow_id, uuid, 16) == 0) {
				if (matched_flow_idx_out)
					*matched_flow_idx_out = j;
				return xsim_necp_flows[j].client_idx;
			}
		}
		return -1;
	}
	for (int i = 0; i < XSIM_NECP_MAX_CLIENTS; ++i) {
		if (xsim_necp_clients[i].in_use && xsim_necp_clients[i].fd_slot_idx == fd_slot_idx &&
		    xsim_net_memcmp(xsim_necp_clients[i].client_id, uuid, 16) == 0)
			return i;
	}
	return -1;
}

static inline void xsim_necp_cleanup_fd_locked(int fd_slot_idx)
{
	for (int j = 0; j < XSIM_NECP_MAX_FLOWS; ++j) {
		if (xsim_necp_flows[j].in_use && xsim_necp_flows[j].fd_slot_idx == fd_slot_idx)
			xsim_net_memset(&xsim_necp_flows[j], 0, sizeof(xsim_necp_flows[j]));
	}
	for (int i = 0; i < XSIM_NECP_MAX_CLIENTS; ++i) {
		if (xsim_necp_clients[i].in_use && xsim_necp_clients[i].fd_slot_idx == fd_slot_idx)
			xsim_net_memset(&xsim_necp_clients[i], 0, sizeof(xsim_necp_clients[i]));
	}
	xsim_net_memset(&xsim_necp_fds[fd_slot_idx], 0, sizeof(xsim_necp_fds[fd_slot_idx]));
}

static inline void xsim_necp_on_close_impl(int fd)
{
	if (fd < 0)
		return;
	xsim_necp_lock();
	int idx = xsim_necp_find_fd_slot_locked(fd);
	if (idx >= 0)
		xsim_necp_cleanup_fd_locked(idx);
	xsim_necp_unlock();
}

static inline long xsim_necp_open_impl(int flags)
{
	if (flags & ~XSIM_NECP_OPEN_VALID_FLAGS)
		return -22; /* -EINVAL */
	if (flags & (XSIM_NECP_OPEN_FLAG_OBSERVER | XSIM_NECP_OPEN_FLAG_PUSH_OBSERVER)) {
		/* Truthful privilege check matching XNU unless root. */
#ifdef __NR_geteuid32
		long euid = LINUX_SYSCALL(__NR_geteuid32);
#else
		long euid = LINUX_SYSCALL(__NR_geteuid);
#endif
		if (euid != 0)
			return -13; /* -EACCES */
	}

	long efd = LINUX_SYSCALL(__NR_eventfd2, 0, XSIM_LINUX_EFD_CLOEXEC | XSIM_LINUX_EFD_NONBLOCK);
	if (efd < 0)
		return errno_linux_to_bsd((int)efd);

	xsim_necp_lock();
	int stale = xsim_necp_find_fd_slot_locked((int)efd);
	if (stale >= 0)
		xsim_necp_cleanup_fd_locked(stale);

	int free_idx = -1;
	for (int i = 0; i < XSIM_NECP_MAX_FDS; ++i) {
		if (!xsim_necp_fds[i].in_use) {
			free_idx = i;
			break;
		}
	}
	if (free_idx < 0) {
		xsim_necp_unlock();
		close_internal((int)efd);
		return -12; /* -ENOMEM */
	}
	xsim_net_memset(&xsim_necp_fds[free_idx], 0, sizeof(xsim_necp_fds[free_idx]));
	xsim_necp_fds[free_idx].in_use = 1;
	xsim_necp_fds[free_idx].fd = (int)efd;
	xsim_necp_fds[free_idx].flags = flags;
	xsim_necp_fds[free_idx].signaled = 0;
	xsim_necp_unlock();
	return efd;
}

static inline long xsim_necp_client_action_with_routes(
	int necp_fd, uint32_t action,
	uint8_t *client_id, size_t client_id_len,
	uint8_t *buffer, size_t buffer_size,
	const char *proc_route_path)
{
	xsim_necp_lock();
	int fd_slot_idx = xsim_necp_find_fd_slot_locked(necp_fd);
	if (fd_slot_idx < 0) {
		xsim_necp_unlock();
		return -9; /* -EBADF */
	}

	switch (action) {
	case XSIM_NECP_ACTION_ADD: {
		if (xsim_necp_fds[fd_slot_idx].flags & XSIM_NECP_OPEN_FLAG_PUSH_OBSERVER) {
			xsim_necp_unlock();
			return -22;
		}
		if (!client_id || client_id_len != 16u || !buffer || buffer_size == 0 || buffer_size > XSIM_NECP_MAX_PARAM_SIZE) {
			xsim_necp_unlock();
			return -22;
		}
		int c_idx = -1;
		for (int i = 0; i < XSIM_NECP_MAX_CLIENTS; ++i) {
			if (!xsim_necp_clients[i].in_use) {
				c_idx = i;
				break;
			}
		}
		if (c_idx < 0) {
			xsim_necp_unlock();
			return -12; /* -ENOMEM */
		}
		struct xsim_necp_client_slot *c = &xsim_necp_clients[c_idx];
		xsim_net_memset(c, 0, sizeof(*c));
		c->in_use = 1;
		c->fd_slot_idx = fd_slot_idx;
		xsim_necp_gen_uuid(c->client_id, 0);
		c->parameters_length = (uint32_t)buffer_size;
		xsim_net_memcpy(c->parameters, buffer, buffer_size);
		xsim_necp_evaluate_client_result(c, proc_route_path);
		c->result_read = 0;
		xsim_net_memcpy(client_id, c->client_id, 16u);
		xsim_necp_sync_eventfd_locked(fd_slot_idx);
		xsim_necp_unlock();
		return 0;
	}

	case XSIM_NECP_ACTION_REMOVE: {
		if (!client_id || client_id_len != 16u) {
			xsim_necp_unlock();
			return -22;
		}
		int c_idx = xsim_necp_find_client_locked(fd_slot_idx, client_id, NULL);
		if (c_idx >= 0) {
			for (int j = 0; j < XSIM_NECP_MAX_FLOWS; ++j) {
				if (xsim_necp_flows[j].in_use && xsim_necp_flows[j].client_idx == c_idx)
					xsim_net_memset(&xsim_necp_flows[j], 0, sizeof(xsim_necp_flows[j]));
			}
			xsim_net_memset(&xsim_necp_clients[c_idx], 0, sizeof(xsim_necp_clients[c_idx]));
			xsim_necp_sync_eventfd_locked(fd_slot_idx);
		}
		xsim_necp_unlock();
		return 0;
	}

	case XSIM_NECP_ACTION_CLAIM: {
		if (!client_id || client_id_len != 16u) {
			xsim_necp_unlock();
			return -22;
		}
		int c_idx = xsim_necp_find_client_locked(fd_slot_idx, client_id, NULL);
		xsim_necp_unlock();
		return (c_idx >= 0) ? 0 : -2; /* -ENOENT */
	}

	case XSIM_NECP_ACTION_COPY_PARAMETERS: {
		if (!client_id || client_id_len != 16u) {
			xsim_necp_unlock();
			return -22;
		}
		int c_idx = xsim_necp_find_client_locked(fd_slot_idx, client_id, NULL);
		if (c_idx < 0) {
			xsim_necp_unlock();
			return -2;
		}
		struct xsim_necp_client_slot *c = &xsim_necp_clients[c_idx];
		if (!buffer || buffer_size < c->parameters_length) {
			xsim_necp_unlock();
			return -22;
		}
		xsim_net_memcpy(buffer, c->parameters, c->parameters_length);
		long ret = (long)c->parameters_length;
		xsim_necp_unlock();
		return ret;
	}

	case XSIM_NECP_ACTION_COPY_RESULT:
	case XSIM_NECP_ACTION_COPY_UPDATED_RESULT:
	case XSIM_NECP_ACTION_COPY_UPDATED_RESULT_FINAL: {
		if (!client_id || client_id_len != 16u) {
			xsim_necp_unlock();
			return -22;
		}
		int matched_flow_idx = -1;
		int c_idx = xsim_necp_find_client_locked(fd_slot_idx, client_id, &matched_flow_idx);
		if (c_idx < 0) {
			xsim_necp_unlock();
			return -2;
		}
		struct xsim_necp_client_slot *c = &xsim_necp_clients[c_idx];

		int any_unread_flow = 0;
		if (matched_flow_idx >= 0) {
			any_unread_flow = !xsim_necp_flows[matched_flow_idx].flow_result_read;
		} else {
			for (int j = 0; j < XSIM_NECP_MAX_FLOWS; ++j) {
				if (xsim_necp_flows[j].in_use && xsim_necp_flows[j].client_idx == c_idx &&
				    !xsim_necp_flows[j].flow_result_read) {
					any_unread_flow = 1;
					break;
				}
			}
		}

		if ((action == XSIM_NECP_ACTION_COPY_UPDATED_RESULT ||
		     action == XSIM_NECP_ACTION_COPY_UPDATED_RESULT_FINAL) &&
		    c->result_read && !any_unread_flow) {
			xsim_necp_unlock();
			return 0;
		}

		if (action == XSIM_NECP_ACTION_COPY_RESULT)
			xsim_necp_evaluate_client_result(c, proc_route_path);

		size_t flow_bytes = 0;
		for (int j = 0; j < XSIM_NECP_MAX_FLOWS; ++j) {
			if (!xsim_necp_flows[j].in_use || xsim_necp_flows[j].client_idx != c_idx)
				continue;
			if (matched_flow_idx >= 0 && j != matched_flow_idx)
				continue;
			flow_bytes += sizeof(struct xsim_necp_flow_header);
		}

		size_t needed = (size_t)c->result_length + flow_bytes;
		if (!buffer || buffer_size < needed) {
			if (action == XSIM_NECP_ACTION_COPY_UPDATED_RESULT_FINAL) {
				c->result_read = 1;
				for (int j = 0; j < XSIM_NECP_MAX_FLOWS; ++j) {
					if (xsim_necp_flows[j].in_use && xsim_necp_flows[j].client_idx == c_idx)
						xsim_necp_flows[j].flow_result_read = 1;
				}
				xsim_necp_sync_eventfd_locked(fd_slot_idx);
			}
			xsim_necp_unlock();
			return -22;
		}

		xsim_net_memcpy(buffer, c->result, c->result_length);
		size_t cursor = c->result_length;
		for (int j = 0; j < XSIM_NECP_MAX_FLOWS; ++j) {
			if (!xsim_necp_flows[j].in_use || xsim_necp_flows[j].client_idx != c_idx)
				continue;
			if (matched_flow_idx >= 0 && j != matched_flow_idx)
				continue;
			struct xsim_necp_flow_header fh;
			xsim_net_memset(&fh, 0, sizeof(fh));
			fh.outer_header.type = XSIM_NECP_RESULT_FLOW;
			fh.outer_header.length = (uint32_t)(sizeof(struct xsim_necp_flow_header) - sizeof(struct xsim_necp_tlv_header));
			fh.flow_id_tlv_header.type = XSIM_NECP_RESULT_FLOW_ID;
			fh.flow_id_tlv_header.length = 16u;
			xsim_net_memcpy(fh.flow_id, xsim_necp_flows[j].flow_id, 16u);
			fh.flags_tlv_header.type = XSIM_NECP_RESULT_FLAGS;
			fh.flags_tlv_header.length = 4u;
			fh.flags_value = (xsim_necp_flows[j].assigned ? XSIM_NECP_RESULT_FLAG_FLOW_ASSIGNED : 0u) |
					 (xsim_necp_flows[j].viable ? XSIM_NECP_RESULT_FLAG_FLOW_VIABLE : 0u);
			fh.interface_tlv_header.type = XSIM_NECP_RESULT_INTERFACE;
			fh.interface_tlv_header.length = (uint32_t)sizeof(struct xsim_necp_result_interface);
			fh.interface_value.generation = 0u;
			fh.interface_value.index = xsim_necp_flows[j].interface_index;
			xsim_net_memcpy(buffer + cursor, &fh, sizeof(fh));
			cursor += sizeof(fh);
			xsim_necp_flows[j].flow_result_read = 1;
		}

		c->result_read = 1;
		xsim_necp_sync_eventfd_locked(fd_slot_idx);
		xsim_necp_unlock();
		return (long)cursor;
	}

	case XSIM_NECP_ACTION_COPY_LIST: {
		if (!(xsim_necp_fds[fd_slot_idx].flags & XSIM_NECP_OPEN_FLAG_OBSERVER)) {
			xsim_necp_unlock();
			return -13; /* -EACCES */
		}
		if (!buffer || buffer_size < sizeof(uint32_t)) {
			xsim_necp_unlock();
			return -22;
		}
		uint32_t req_count = 0;
		xsim_net_memcpy(&req_count, buffer, sizeof(req_count));
		if (req_count > 65536u || (buffer_size - sizeof(uint32_t)) != ((size_t)req_count * 16u)) {
			xsim_necp_unlock();
			return -22;
		}
		uint32_t total = 0;
		for (int i = 0; i < XSIM_NECP_MAX_CLIENTS; ++i) {
			if (!xsim_necp_clients[i].in_use)
				continue;
			if (total < req_count)
				xsim_net_memcpy(buffer + sizeof(uint32_t) + ((size_t)total * 16u), xsim_necp_clients[i].client_id, 16u);
			total++;
		}
		xsim_net_memcpy(buffer, &total, sizeof(total));
		xsim_necp_unlock();
		return 0;
	}

	case XSIM_NECP_ACTION_ADD_FLOW: {
		if (!client_id || client_id_len != 16u || !buffer ||
		    buffer_size < sizeof(struct xsim_necp_client_add_flow) ||
		    buffer_size > 2048u) {
			xsim_necp_unlock();
			return -22;
		}
		int c_idx = xsim_necp_find_client_locked(fd_slot_idx, client_id, NULL);
		if (c_idx < 0) {
			xsim_necp_unlock();
			return -2;
		}
		int f_idx = -1;
		for (int j = 0; j < XSIM_NECP_MAX_FLOWS; ++j) {
			if (!xsim_necp_flows[j].in_use) {
				f_idx = j;
				break;
			}
		}
		if (f_idx < 0) {
			xsim_necp_unlock();
			return -12;
		}
		struct xsim_necp_client_add_flow req;
		xsim_net_memcpy(&req, buffer, sizeof(req));
		struct xsim_necp_flow_slot *fl = &xsim_necp_flows[f_idx];
		xsim_net_memset(fl, 0, sizeof(*fl));
		fl->in_use = 1;
		fl->fd_slot_idx = fd_slot_idx;
		fl->client_idx = c_idx;
		xsim_necp_gen_uuid(fl->flow_id, 1);
		fl->interface_index = xsim_necp_clients[c_idx].routed_if_index;
		fl->flow_flags = req.flags;
		fl->assigned = 1;
		fl->viable = (xsim_necp_clients[c_idx].routed_if_index != 0) ? 1 : 0;
		fl->flow_result_read = 0;
		xsim_net_memcpy(buffer + 16, fl->flow_id, 16u);
		xsim_necp_sync_eventfd_locked(fd_slot_idx);
		xsim_necp_unlock();
		return 0;
	}

	case XSIM_NECP_ACTION_REMOVE_FLOW: {
		if (!client_id || client_id_len != 16u) {
			xsim_necp_unlock();
			return -22;
		}
		for (int j = 0; j < XSIM_NECP_MAX_FLOWS; ++j) {
			if (xsim_necp_flows[j].in_use && xsim_necp_flows[j].fd_slot_idx == fd_slot_idx &&
			    xsim_net_memcmp(xsim_necp_flows[j].flow_id, client_id, 16u) == 0) {
				xsim_net_memset(&xsim_necp_flows[j], 0, sizeof(xsim_necp_flows[j]));
				break;
			}
		}
		xsim_necp_sync_eventfd_locked(fd_slot_idx);
		xsim_necp_unlock();
		return 0;
	}

	case XSIM_NECP_ACTION_COPY_INTERFACE: {
		xsim_necp_unlock();
		if (!client_id || client_id_len != sizeof(uint32_t) || !buffer ||
		    buffer_size < 100u)
			return -22;
		uint32_t ifindex = 0;
		xsim_net_memcpy(&ifindex, client_id, sizeof(ifindex));
		if (ifindex == 0)
			return -2; /* -ENOENT */

		struct xsim_net_iface ifaces[XSIM_NET_MAX_IFACES];
		int n_if = xsim_net_enumerate_ifaces(ifaces, XSIM_NET_MAX_IFACES);
		if (n_if < 0)
			return -2;
		const struct xsim_net_iface *iface = xsim_net_find_iface_by_index(ifaces, n_if, ifindex);
		if (!iface)
			return -2;

		struct xsim_net_v4_route routes[XSIM_NET_MAX_ROUTES];
		int n_rt = xsim_net_read_v4_routes(proc_route_path, ifaces, n_if, routes, XSIM_NET_MAX_ROUTES);
		int routable_v4 = 0;
		if (n_rt > 0 && !(iface->bsd_flags & XSIM_BSD_IFF_LOOPBACK)) {
			for (int r = 0; r < n_rt; ++r) {
				if ((routes[r].flags & XSIM_RTF_UP) && routes[r].if_index == ifindex) {
					routable_v4 = 1;
					break;
				}
			}
		}

		struct xsim_necp_interface_details details;
		xsim_net_memset(&details, 0, sizeof(details));
		xsim_net_strlcpy(details.name, iface->guest_name, sizeof(details.name));
		details.index = iface->if_index;
		details.generation = 1u;
		details.functional_type = xsim_necp_iface_functional_type(iface);
		details.delegate_index = 0u;
		if (iface->has_netmask) {
			details.flags |= XSIM_NECP_IF_FLAG_HAS_NETMASK;
			details.ipv4_netmask = iface->ipv4_netmask_be32;
		}
		if (iface->has_broadaddr) {
			details.flags |= XSIM_NECP_IF_FLAG_HAS_BROADCAST;
			details.ipv4_broadcast = iface->ipv4_broadaddr_be32;
		}
		if (iface->bsd_flags & XSIM_BSD_IFF_MULTICAST)
			details.flags |= XSIM_NECP_IF_FLAG_SUPPORTS_MULTICAST;
		if (routable_v4)
			details.flags |= XSIM_NECP_IF_FLAG_IPV4_ROUTABLE;
		if (xsim_necp_iface_routes_v6(ifaces, n_if, iface))
			details.flags |= XSIM_NECP_IF_FLAG_IPV6_ROUTABLE;
		details.mtu = iface->mtu;

		size_t clear_len = buffer_size < sizeof(details) ? buffer_size : sizeof(details);
		xsim_net_memset(buffer, 0, buffer_size);
		xsim_net_memcpy(buffer, &details, clear_len);
		return 0;
	}

	case XSIM_NECP_ACTION_GET_INTERFACE_ADDRESS: {
		xsim_necp_unlock();
		if (!client_id || client_id_len != sizeof(uint32_t) || !buffer ||
		    buffer_size < 16u || buffer_size > 128u)
			return -22;
		uint32_t ifindex = 0;
		xsim_net_memcpy(&ifindex, client_id, sizeof(ifindex));
		if (ifindex == 0)
			return -2;
		uint8_t sa_len = buffer[0];
		uint8_t sa_family = buffer[1];
		if ((sa_family != XSIM_BSD_AF_INET && sa_family != XSIM_BSD_AF_INET6) ||
		    sa_len != buffer_size)
			return -22;

		struct xsim_net_iface ifaces[XSIM_NET_MAX_IFACES];
		int n_if = xsim_net_enumerate_ifaces(ifaces, XSIM_NET_MAX_IFACES);
		if (n_if < 0)
			return -2;
		const struct xsim_net_iface *iface = xsim_net_find_iface_by_index(ifaces, n_if, ifindex);
		if (!iface)
			return -2;
		if (sa_family == XSIM_BSD_AF_INET && iface->has_ipv4) {
			uint8_t sin[16];
			xsim_net_memset(sin, 0, sizeof(sin));
			sin[0] = 16;
			sin[1] = XSIM_BSD_AF_INET;
			xsim_net_memcpy(sin + 4, &iface->ipv4_addr_be32, 4);
			xsim_net_memcpy(buffer, sin, sizeof(sin));
			return 0;
		}
		return -49; /* -EADDRNOTAVAIL */
	}

	case XSIM_NECP_ACTION_UPDATE_CACHE: {
		for (int i = 0; i < XSIM_NECP_MAX_CLIENTS; ++i) {
			if (!xsim_necp_clients[i].in_use || xsim_necp_clients[i].fd_slot_idx != fd_slot_idx)
				continue;
			uint8_t prev[XSIM_NECP_MAX_RESULT_SIZE];
			uint32_t prev_len = xsim_necp_clients[i].result_length;
			xsim_net_memcpy(prev, xsim_necp_clients[i].result, prev_len);
			xsim_necp_evaluate_client_result(&xsim_necp_clients[i], proc_route_path);
			if (xsim_necp_clients[i].result_length != prev_len ||
			    xsim_net_memcmp(prev, xsim_necp_clients[i].result, prev_len) != 0)
				xsim_necp_clients[i].result_read = 0;
		}
		xsim_necp_sync_eventfd_locked(fd_slot_idx);
		xsim_necp_unlock();
		return 0;
	}

	case XSIM_NECP_ACTION_COPY_ROUTE_STATISTICS: {
		if (!client_id || client_id_len != 16u || !buffer ||
		    buffer_size < sizeof(struct xsim_necp_stat_counts)) {
			xsim_necp_unlock();
			return -22;
		}
		int c_idx = xsim_necp_find_client_locked(fd_slot_idx, client_id, NULL);
		if (c_idx < 0) {
			xsim_necp_unlock();
			return -2;
		}
		xsim_net_memset(buffer, 0, sizeof(struct xsim_necp_stat_counts));
		xsim_necp_unlock();
		return 0;
	}

	case XSIM_NECP_ACTION_REQUEST_NEXUS:
	case XSIM_NECP_ACTION_AGENT:
	case XSIM_NECP_ACTION_COPY_AGENT:
	case XSIM_NECP_ACTION_SET_STATISTICS:
	case XSIM_NECP_ACTION_AGENT_USE:
	case XSIM_NECP_ACTION_MAP_SYSCTLS:
	case XSIM_NECP_ACTION_COPY_CLIENT_UPDATE:
		xsim_necp_unlock();
		return -45; /* -ENOTSUP */

	default:
		xsim_necp_unlock();
		return -22; /* -EINVAL */
	}
}

/* XSIM_NECP_IMPL_END */

#endif /* XSIM_NECP_IMPL_H */
