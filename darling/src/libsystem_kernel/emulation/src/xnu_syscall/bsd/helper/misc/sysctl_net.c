#include <darling/emulation/xnu_syscall/bsd/helper/misc/sysctl_net.h>

#include <sys/errno.h>
#include <net/route.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <darling/emulation/conversion/network/ifreq.h>
#include <netinet/in.h>
#include <net/if_var.h>
#include <sys/mman.h>
#include <stdint.h>
#include <limits.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/common/string.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readline.h>

#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_net_linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/socket.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/impl/ioctl/ioctl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>

extern void* memset(void* destination, int value, size_t length);
extern void* memcpy(void* destination, const void* source, size_t n);
extern size_t strnlen(const char* string, size_t max_length);
extern char* strncpy(char* destination, const char* source, size_t length);
extern size_t strlcpy(char* destination, const char* source, size_t size);

static sysctl_handler(handle_route);
static int interface_statistics(const char* name, struct if_data64* stats);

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

static void fill_sockaddr_in6(struct sockaddr_in6 *sin6, const uint8_t addr[16], uint32_t if_index)
{
	xsim_net_memset(sin6, 0, sizeof(*sin6));
	sin6->sin6_len = (unsigned char)sizeof(*sin6);
	sin6->sin6_family = AF_INET6;
	xsim_net_memcpy(&sin6->sin6_addr, addr, 16);
	if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80)
		sin6->sin6_scope_id = if_index;
}

// The interfaces (all, or the one with wanted_index) with their addresses of the family af (0: all families).
// As Linux lists them for IPv4 (SIOCGIFCONF), an interface with IPv6 addresses only is missing.
static int xsim_iflist(int af, void *old, unsigned long *oldlen, int is_iflist2, uint32_t wanted_index)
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

	unsigned long sa6_step = round_up_sizeof_u32(sizeof(struct sockaddr_in6));

	uint32_t seen_ifidx[XSIM_NET_MAX_IFACES];
	int n_seen = 0;

	struct xsim_net_v6_addr v6_addrs[XSIM_NET_MAX_V6_ADDRS];
	int n_v6 = af == 0 || af == AF_INET6 ? xsim_net_read_v6_addrs(NULL, v6_addrs, XSIM_NET_MAX_V6_ADDRS) : 0;

	for (int i = 0; i < count; ++i) {
		const struct xsim_net_iface *iface = &ifaces[i];
		int already_seen = 0;
		if (wanted_index && iface->if_index != wanted_index)
			continue;
		for (int s = 0; s < n_seen; ++s) {
			if (seen_ifidx[s] == iface->if_index) {
				already_seen = 1;
				break;
			}
		}

		if (!already_seen) {
			if (n_seen < XSIM_NET_MAX_IFACES)
				seen_ifidx[n_seen++] = iface->if_index;

			size_t name_len = xsim_net_strnlen(iface->guest_name, sizeof(iface->guest_name));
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
					// An interface that ends at this moment has no counters any more.
					(void)interface_statistics(iface->name, &ifm2->ifm_data);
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
				xsim_net_memcpy(dl->sdl_data, iface->guest_name, name_len);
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

		for (int a = 0; !already_seen && a < n_v6; ++a) {
			if (v6_addrs[a].if_index != iface->if_index)
				continue;
			size_t off = round_up_sizeof_u32(sizeof(struct ifa_msghdr));
			size_t ifam_length = off + sa6_step * 2u;

			if (old && orig_len >= total_len + ifam_length) {
				struct ifa_msghdr *ifam = (struct ifa_msghdr *)old_ptr;
				uint8_t mask[16] = {0};

				for (uint32_t bit = 0; bit < v6_addrs[a].prefix_len; ++bit)
					mask[bit / 8] |= (uint8_t)(0x80 >> (bit % 8));
				xsim_net_memset(old_ptr, 0, ifam_length);
				ifam->ifam_msglen = (unsigned short)ifam_length;
				ifam->ifam_index = (unsigned short)iface->if_index;
				ifam->ifam_type = RTM_NEWADDR;
				ifam->ifam_version = RTM_VERSION;
				ifam->ifam_flags = (int)iface->bsd_flags;
				ifam->ifam_addrs = RTA_NETMASK | RTA_IFA;
				fill_sockaddr_in6((struct sockaddr_in6 *)(old_ptr + off), mask, 0);
				fill_sockaddr_in6((struct sockaddr_in6 *)(old_ptr + off + sa6_step), v6_addrs[a].addr, iface->if_index);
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

static int number(const char** input, unsigned base, uint64_t* result) {
    const char* p = *input;
    while (*p == ' ' || *p == '\t') p++;
    uint64_t value = 0;
    unsigned count = 0;
    for (;;) {
        unsigned digit = *p >= '0' && *p <= '9' ? *p - '0' :
            *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 :
            *p >= 'A' && *p <= 'F' ? *p - 'A' + 10 : base;
        if (digit >= base) break;
        if (value > (UINT64_MAX - digit) / base) return -EOVERFLOW;
        value = value * base + digit; p++; count++;
    }
    if (!count || (*p && *p != ' ' && *p != '\t')) return -EIO;
    *input = p; *result = value; return 0;
}

static int interface_statistics(const char* name, struct if_data64* stats) {
    int fd = sys_open_nocancel("/proc/net/dev", BSD_O_RDONLY, 0);
    if (fd < 0) return fd;
    struct rdline_buffer buffer;
    _readline_init(&buffer);
    const char* line;
    int status = -ENOENT;
    size_t length = strnlen(name, LINUX_IFNAMSIZ);
    while ((line = _readline(fd, &buffer)) != NULL) {
        while (*line == ' ' || *line == '\t') line++;
        if (strncmp(line, name, length) || line[length] != ':') continue;
        line += length + 1;
        uint64_t values[16];
        status = 0;
        for (int i = 0; i < 16; i++) {
            status = number(&line, 10, &values[i]);
            if (status) break;
        }
        if (status) break;
        stats->ifi_ibytes = values[0]; stats->ifi_ipackets = values[1];
        stats->ifi_ierrors = values[2]; stats->ifi_iqdrops = values[3];
        stats->ifi_imcasts = values[7]; stats->ifi_obytes = values[8];
        stats->ifi_opackets = values[9]; stats->ifi_oerrors = values[10];
        stats->ifi_collisions = values[13];
        break;
    }
    close_internal(fd);
    return status;
}

static int route_name(const char** input, char* name) {
    const char* p = *input;
    while (*p == ' ' || *p == '\t') p++;
    unsigned length = 0;
    while (*p && *p != ' ' && *p != '\t') {
        if (length >= LINUX_IFNAMSIZ - 1) return -EOVERFLOW;
        name[length++] = *p++;
    }
    if (!length) return -EIO;
    name[length] = 0; *input = p; return 0;
}

static int ipv6_bytes(const char** input, unsigned char* bytes) {
    const char* p = *input;
    while (*p == ' ' || *p == '\t') p++;
    for (unsigned i = 0; i < 16; i++) {
        unsigned value = 0;
        for (unsigned j = 0; j < 2; j++) {
            unsigned digit = *p >= '0' && *p <= '9' ? *p - '0' :
                *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 :
                *p >= 'A' && *p <= 'F' ? *p - 'A' + 10 : 16;
            if (digit == 16) return -EIO;
            value = value * 16 + digit; p++;
        }
        bytes[i] = value;
    }
    if (*p && *p != ' ' && *p != '\t') return -EIO;
    *input = p; return 0;
}

static int append_route(int socket, const char* name, int family, uint64_t flags,
    const unsigned char* destination, const unsigned char* gateway, const unsigned char* mask,
    void* output, unsigned long capacity, unsigned long* total) {
    struct linux_ifreq request = {0};
    strlcpy(request.lifr_name, name, LINUX_IFNAMSIZ);
    int status = __real_ioctl(socket, LINUX_SIOCGIFINDEX, &request);
    if (status < 0) return status;
    if (request.lifr_ifindex <= 0 || request.lifr_ifindex > UINT16_MAX) return -EOVERFLOW;
    size_t address_length = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    size_t length = sizeof(struct rt_msghdr) + 3 * address_length;
    if (*total > ULONG_MAX - length) return -EOVERFLOW;
    if (output && capacity >= *total + length) {
        struct rt_msghdr* header = (void*)((char*)output + *total);
        memset(header, 0, length);
        header->rtm_msglen = length; header->rtm_version = RTM_VERSION;
        header->rtm_type = RTM_GET; header->rtm_index = request.lifr_ifindex;
        header->rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
        if (flags & 1) header->rtm_flags |= RTF_UP;
        if (flags & 2) header->rtm_flags |= RTF_GATEWAY;
        if (flags & 4) header->rtm_flags |= RTF_HOST;
        if (flags & 0x10) header->rtm_flags |= RTF_DYNAMIC;
        if (flags & 0x20) header->rtm_flags |= RTF_MODIFIED;
        if (flags & 0x200) header->rtm_flags |= RTF_REJECT;
        const unsigned char* values[] = {destination, gateway, mask};
        for (unsigned i = 0; i < 3; i++) {
            char* address = (char*)(header + 1) + i * address_length;
            if (family == AF_INET) {
                struct sockaddr_in* ipv4 = (void*)address;
                ipv4->sin_len = address_length; ipv4->sin_family = AF_INET;
                memcpy(&ipv4->sin_addr, values[i], 4);
            } else {
                struct sockaddr_in6* ipv6 = (void*)address;
                ipv6->sin6_len = address_length; ipv6->sin6_family = AF_INET6;
                memcpy(&ipv6->sin6_addr, values[i], 16);
                if (values[i][0] == 0xfe && (values[i][1] & 0xc0) == 0x80)
                    ipv6->sin6_scope_id = request.lifr_ifindex;
            }
        }
    }
    *total += length;
    return 0;
}

static int route_file(int socket, int family, void* output, unsigned long capacity, unsigned long* total) {
    int fd = sys_open_nocancel(family == AF_INET ? "/proc/net/route" : "/proc/net/ipv6_route", BSD_O_RDONLY, 0);
    if (fd < 0) return family == AF_INET6 && fd == -ENOENT ? 0 : fd;
    struct rdline_buffer buffer; _readline_init(&buffer);
    const char* line;
    int status = 0;
    while ((line = _readline(fd, &buffer)) != NULL) {
        char name[LINUX_IFNAMSIZ];
        unsigned char destination[16] = {0}, gateway[16] = {0}, mask[16] = {0};
        uint64_t flags;
        if (family == AF_INET) {
            if (strncmp(line, "Iface", 5) == 0) continue;
            if ((status = route_name(&line, name)) < 0) break;
            uint64_t fields[10];
            for (unsigned i = 0; i < 10; i++) {
                status = number(&line, i == 0 || i == 1 || i == 2 || i == 6 ? 16 : 10, &fields[i]);
                if (status) break;
            }
            if (status) break;
            if (fields[0] > UINT32_MAX || fields[1] > UINT32_MAX || fields[6] > UINT32_MAX) {status = -EOVERFLOW; break;}
            uint32_t address = fields[0]; memcpy(destination, &address, 4);
            address = fields[1]; memcpy(gateway, &address, 4);
            address = fields[6]; memcpy(mask, &address, 4); flags = fields[2];
        } else {
            unsigned char source[16];
            uint64_t prefix, source_prefix, metric, refs, use;
            if ((status = ipv6_bytes(&line, destination)) < 0 || (status = number(&line, 16, &prefix)) < 0 ||
                (status = ipv6_bytes(&line, source)) < 0 || (status = number(&line, 16, &source_prefix)) < 0 ||
                (status = ipv6_bytes(&line, gateway)) < 0 || (status = number(&line, 16, &metric)) < 0 ||
                (status = number(&line, 16, &refs)) < 0 || (status = number(&line, 16, &use)) < 0 ||
                (status = number(&line, 16, &flags)) < 0 || (status = route_name(&line, name)) < 0) break;
            if (prefix > 128 || source_prefix > 128) {status = -EIO; break;}
            // Source-specific routes cannot be represented by this legacy ABI.
            if (source_prefix) continue;
            for (unsigned bit = 0; bit < prefix; bit++) mask[bit / 8] |= 0x80 >> (bit % 8);
        }
        status = append_route(socket, name, family, flags, destination, gateway, mask, output, capacity, total);
        if (status) break;
    }
    close_internal(fd); return status;
}

static int do_routes(int family, void* output, unsigned long* length) {
    if (family != 0 && family != AF_INET && family != AF_INET6) return -EAFNOSUPPORT;
    int socket = sys_socket(AF_INET, SOCK_DGRAM, 0);
    if (socket < 0) return socket;
    unsigned long capacity = *length, total = 0;
    int status = 0;
    if (family == 0 || family == AF_INET) status = route_file(socket, AF_INET, output, capacity, &total);
    if (!status && (family == 0 || family == AF_INET6)) status = route_file(socket, AF_INET6, output, capacity, &total);
    close_internal(socket); *length = total;
    if (!status && output && capacity < total) status = -ENOMEM;
    return status;
}

static sysctl_handler(handle_route) {
	int status = 0;

	if (nlen != 6 || !oldlen) {
		status = -EINVAL;
		goto out;
	}

	if (_new || newlen) return -EPERM;

	// name[4] is the desired operation
	switch (name[4]) {
		case _NET_RT_DUMP2:
		case _NET_RT_FLAGS:
			return do_rt_dump(name[3], name[5], old, oldlen, name[4]);
		case _NET_RT_DUMP:
			if (name[3] == AF_INET)
				return do_rt_dump(name[3], name[5], old, oldlen, name[4]);
            status = do_routes(name[3], old, oldlen);
            break;
		case _NET_RT_IFLIST:
        case _NET_RT_IFLIST2:
			return xsim_iflist(name[3], old, oldlen, name[4] == _NET_RT_IFLIST2, (uint32_t)name[5]);
		default:
			status = -EINVAL;
			goto out;
	}

out:
	return status;
}
