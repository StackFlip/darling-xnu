#include <darling/emulation/xnu_syscall/bsd/helper/misc/sysctl_net.h>

#include <sys/errno.h>
#include <net/route.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netinet/in.h>

#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_net_linux.h>

static sysctl_handler(handle_route);

enum {
	_NET_ROUTE = 17,
};

enum {
	_NET_RT_DUMP = 1,
	_NET_RT_FLAGS = 2,
	_NET_RT_IFLIST = 3,
	_NET_RT_IFLIST2 = 6,
	_NET_RT_DUMP2 = 7,
};

const struct known_sysctl sysctls_net[] = {
	{ .oid = _NET_ROUTE, .type = CTLTYPE_OPAQUE, .exttype = "", .name = "route", .handler = handle_route },
	{ .oid = -1 },
};

static unsigned long round_up_sizeof_u32(unsigned long number)
{
	return (number + (sizeof(uint32_t) - 1)) & ~(sizeof(uint32_t) - 1);
}

static void fill_sockaddr_in(struct sockaddr_in *sin, uint32_t addr_be32)
{
	xsim_net_memset(sin, 0, sizeof(*sin));
	sin->sin_len = (unsigned char)sizeof(*sin);
	sin->sin_family = AF_INET;
	sin->sin_addr.s_addr = addr_be32;
}

static int do_iflist(int af, void *old, unsigned long *oldlen, int is_iflist2)
{
	struct xsim_net_iface ifaces[XSIM_NET_MAX_IFACES];
	int count = xsim_net_enumerate_ifaces(ifaces, XSIM_NET_MAX_IFACES);
	if (count < 0) {
		*oldlen = 0;
		return count;
	}

	unsigned long orig_len = *oldlen;
	char *old_ptr = (char *)old;
	unsigned long total_len = 0;
	unsigned long hdr_size = is_iflist2 ? round_up_sizeof_u32(sizeof(struct if_msghdr2))
					    : round_up_sizeof_u32(sizeof(struct if_msghdr));
	unsigned long sa_step = round_up_sizeof_u32(sizeof(struct sockaddr_in));

	uint32_t seen_ifidx[XSIM_NET_MAX_IFACES];
	int n_seen = 0;

	for (int i = 0; i < count; ++i) {
		const struct xsim_net_iface *iface = &ifaces[i];
		int already_seen = 0;
		for (int s = 0; s < n_seen; ++s) {
			if (seen_ifidx[s] == iface->if_index) {
				already_seen = 1;
				break;
			}
		}

		if (!already_seen) {
			if (n_seen < XSIM_NET_MAX_IFACES)
				seen_ifidx[n_seen++] = iface->if_index;

			size_t name_len = xsim_net_strnlen(iface->name, sizeof(iface->name));
			size_t mac_len = iface->has_mac ? 6u : 0u;
			size_t sdl_payload = name_len + mac_len;
			size_t extra_sdl = (sdl_payload <= sizeof(((struct sockaddr_dl *)NULL)->sdl_data))
				? 0u
				: (sdl_payload - sizeof(((struct sockaddr_dl *)NULL)->sdl_data));
			size_t sdl_len = sizeof(struct sockaddr_dl) + extra_sdl;
			size_t ifm_length = hdr_size + round_up_sizeof_u32(sdl_len);

			if (old && orig_len >= total_len + ifm_length) {
				xsim_net_memset(old_ptr, 0, ifm_length);
				if (is_iflist2) {
					struct if_msghdr2 *ifm2 = (struct if_msghdr2 *)old_ptr;
					ifm2->ifm_msglen = (unsigned short)ifm_length;
					ifm2->ifm_version = RTM_VERSION;
					ifm2->ifm_type = RTM_IFINFO2;
					ifm2->ifm_addrs = RTA_IFP;
					ifm2->ifm_flags = (int)iface->bsd_flags;
					ifm2->ifm_index = (unsigned short)iface->if_index;
					ifm2->ifm_snd_maxlen = 128;
					ifm2->ifm_data.ifi_type = iface->sdl_type;
					ifm2->ifm_data.ifi_addrlen = (unsigned char)mac_len;
					ifm2->ifm_data.ifi_mtu = iface->mtu;
				} else {
					struct if_msghdr *ifm = (struct if_msghdr *)old_ptr;
					ifm->ifm_msglen = (unsigned short)ifm_length;
					ifm->ifm_version = RTM_VERSION;
					ifm->ifm_type = RTM_IFINFO;
					ifm->ifm_addrs = RTA_IFP;
					ifm->ifm_flags = (int)iface->bsd_flags;
					ifm->ifm_index = (unsigned short)iface->if_index;
					ifm->ifm_data.ifi_type = iface->sdl_type;
					ifm->ifm_data.ifi_addrlen = (unsigned char)mac_len;
					ifm->ifm_data.ifi_mtu = iface->mtu;
				}

				struct sockaddr_dl *dl = (struct sockaddr_dl *)(old_ptr + hdr_size);
				dl->sdl_len = (unsigned char)sdl_len;
				dl->sdl_family = AF_LINK;
				dl->sdl_index = (unsigned short)iface->if_index;
				dl->sdl_type = iface->sdl_type;
				dl->sdl_nlen = (unsigned char)name_len;
				dl->sdl_alen = (unsigned char)mac_len;
				dl->sdl_slen = 0;
				xsim_net_memcpy(dl->sdl_data, iface->name, name_len);
				if (mac_len > 0)
					xsim_net_memcpy(LLADDR(dl), iface->mac, mac_len);
				old_ptr += ifm_length;
			}
			total_len += ifm_length;
		}

		if (iface->has_ipv4 && (af == 0 || af == AF_INET)) {
			int has_brd = ((iface->bsd_flags & IFF_BROADCAST) != 0) && iface->has_broadaddr;
			size_t addr_count = has_brd ? 3u : 2u;
			size_t ifam_length = round_up_sizeof_u32(sizeof(struct ifa_msghdr)) + sa_step * addr_count;

			if (old && orig_len >= total_len + ifam_length) {
				struct ifa_msghdr *ifam = (struct ifa_msghdr *)old_ptr;
				size_t off = round_up_sizeof_u32(sizeof(struct ifa_msghdr));
				struct sockaddr_in *netmask = (struct sockaddr_in *)(old_ptr + off);
				struct sockaddr_in *ip_addr = (struct sockaddr_in *)(old_ptr + off + sa_step);

				xsim_net_memset(old_ptr, 0, ifam_length);
				ifam->ifam_msglen = (unsigned short)ifam_length;
				ifam->ifam_index = (unsigned short)iface->if_index;
				ifam->ifam_type = RTM_NEWADDR;
				ifam->ifam_version = RTM_VERSION;
				ifam->ifam_flags = (int)iface->bsd_flags;
				ifam->ifam_addrs = RTA_NETMASK | RTA_IFA | (has_brd ? RTA_BRD : 0);

				fill_sockaddr_in(netmask, iface->has_netmask ? iface->ipv4_netmask_be32 : 0u);
				fill_sockaddr_in(ip_addr, iface->ipv4_addr_be32);
				if (has_brd) {
					struct sockaddr_in *broad_addr = (struct sockaddr_in *)(old_ptr + off + sa_step * 2u);
					fill_sockaddr_in(broad_addr, iface->ipv4_broadaddr_be32);
				}
				old_ptr += ifam_length;
			}
			total_len += ifam_length;
		}
	}

	*oldlen = total_len;
	if (old != NULL && orig_len < total_len)
		return -ENOMEM;
	return 0;
}

static int do_rt_dump(int af, int req_flags, void *old, unsigned long *oldlen, int mode)
{
	if (af != 0 && af != AF_INET) {
		*oldlen = 0;
		return 0;
	}

	struct xsim_net_iface ifaces[XSIM_NET_MAX_IFACES];
	int n_if = xsim_net_enumerate_ifaces(ifaces, XSIM_NET_MAX_IFACES);
	if (n_if < 0)
		n_if = 0;

	struct xsim_net_v4_route routes[XSIM_NET_MAX_ROUTES];
	int n_rt = xsim_net_read_v4_routes(NULL, ifaces, n_if, routes, XSIM_NET_MAX_ROUTES);
	if (n_rt < 0)
		n_rt = 0;

	unsigned long orig_len = *oldlen;
	char *old_ptr = (char *)old;
	unsigned long total_len = 0;
	int is_dump2 = (mode == _NET_RT_DUMP2);
	unsigned long hdr_size = is_dump2 ? round_up_sizeof_u32(sizeof(struct rt_msghdr2))
					  : round_up_sizeof_u32(sizeof(struct rt_msghdr));
	unsigned long sa_step = round_up_sizeof_u32(sizeof(struct sockaddr_in));

	for (int i = 0; i < n_rt; ++i) {
		const struct xsim_net_v4_route *r = &routes[i];
		if (!(r->flags & XSIM_RTF_UP))
			continue;
		int bsd_flags = (int)(r->flags & (RTF_UP | RTF_GATEWAY | RTF_HOST));
		if (r->dest_be32 == 0u && r->mask_be32 == 0u)
			bsd_flags |= RTF_STATIC;
		if (mode == _NET_RT_FLAGS && req_flags != 0 && (bsd_flags & req_flags) != req_flags)
			continue;

		int has_gw = (r->flags & XSIM_RTF_GATEWAY) != 0;
		size_t sa_count = has_gw ? 3u : 2u;
		size_t msg_len = hdr_size + sa_step * sa_count;
		const struct xsim_net_iface *iface = xsim_net_find_iface_by_index(ifaces, n_if, r->if_index);
		uint32_t mtu = (iface && iface->mtu > 0) ? iface->mtu : 0u;

		if (old && orig_len >= total_len + msg_len) {
			xsim_net_memset(old_ptr, 0, msg_len);
			int rtm_addrs = RTA_DST | (has_gw ? RTA_GATEWAY : 0) | RTA_NETMASK;
			if (is_dump2) {
				struct rt_msghdr2 *rtm2 = (struct rt_msghdr2 *)old_ptr;
				rtm2->rtm_msglen = (unsigned short)msg_len;
				rtm2->rtm_version = RTM_VERSION;
				rtm2->rtm_type = RTM_GET2;
				rtm2->rtm_index = (unsigned short)r->if_index;
				rtm2->rtm_flags = bsd_flags;
				rtm2->rtm_addrs = rtm_addrs;
				rtm2->rtm_rmx.rmx_mtu = mtu;
			} else {
				struct rt_msghdr *rtm = (struct rt_msghdr *)old_ptr;
				rtm->rtm_msglen = (unsigned short)msg_len;
				rtm->rtm_version = RTM_VERSION;
				rtm->rtm_type = RTM_GET;
				rtm->rtm_index = (unsigned short)r->if_index;
				rtm->rtm_flags = bsd_flags;
				rtm->rtm_addrs = rtm_addrs;
				rtm->rtm_rmx.rmx_mtu = mtu;
			}

			size_t off = hdr_size;
			fill_sockaddr_in((struct sockaddr_in *)(old_ptr + off), r->dest_be32);
			off += sa_step;
			if (has_gw) {
				fill_sockaddr_in((struct sockaddr_in *)(old_ptr + off), r->gateway_be32);
				off += sa_step;
			}
			fill_sockaddr_in((struct sockaddr_in *)(old_ptr + off), r->mask_be32);
			old_ptr += msg_len;
		}
		total_len += msg_len;
	}

	*oldlen = total_len;
	if (old != NULL && orig_len < total_len)
		return -ENOMEM;
	return 0;
}

static sysctl_handler(handle_route)
{
	if (nlen != 6)
		return -EINVAL;

	int af = name[3];
	int op = name[4];
	int arg = name[5];

	switch (op) {
		case _NET_RT_DUMP:
		case _NET_RT_DUMP2:
		case _NET_RT_FLAGS:
			return do_rt_dump(af, arg, old, oldlen, op);
		case _NET_RT_IFLIST:
			return do_iflist(af, old, oldlen, 0);
		case _NET_RT_IFLIST2:
			return do_iflist(af, old, oldlen, 1);
		default:
			return -EINVAL;
	}
}
