#include <darling/emulation/xnu_syscall/bsd/helper/ioctl/socket.h>

#include <sys/errno.h>
#include <sys/socket.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_media.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <stddef.h>
#include <sys/mman.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <netinet/in.h>
#include <sys/sockio.h>
#include <netinet6/in6_var.h>
#include <darling/emulation/conversion/network/ifreq.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_net_linux.h>

#define LINUX_ARPHRD_ETHER 1
#define LINUX_ARPHRD_LOOPBACK 772
#define LINUX_AF_INET 2

// Upper bound on the size of the address list read from Linux.
#define IFCONF_MAX_BYTES (1024 * 1024)

extern void* memset(void* destination, int value, size_t length);
extern void* memcpy(void* destination, const void* source, size_t n);
extern size_t strnlen(const char* string, size_t max_length);

// Length of an interface name without a Linux alias label ("name:label").
static size_t ifconf_base_name_length(const char* name)
{
	size_t length = 0;
	while (length < LINUX_IFNAMSIZ - 1 && name[length] != '\0' && name[length] != ':')
		length++;
	return length;
}

// Answers SIOCGIFCONF from Linux's address list. Darwin lists, for each interface, a
// link-level record followed by one record per address; Linux lists IPv4 addresses only.
// Records have variable length (name plus sockaddr), only whole records that fit in
// ifc_len are written, and ifc_len is set to the number of bytes written. The call
// succeeds when the buffer is too short for everything.
static int ifconf_from_linux(int fd, struct ifconf* ifc)
{
	char* list = NULL;
	int list_size = 0;
	int status;
	int space;
	int written = 0;
	struct linux_ifconf lifc = { .lifc_len = 0, .lifc_buf = NULL };
	const char* previous = NULL;
	size_t previous_length = 0;
	char primary[16];

	if (ifc == NULL)
		return -EFAULT;

	space = ifc->ifc_len > 0 ? ifc->ifc_len : 0;
	if (ifc->ifc_buf == NULL)
	{
		if (space > 0)
			return -EFAULT;
		ifc->ifc_len = 0;
		return 0;
	}

	// Linux reports the size it needs when no buffer is given; retry if the list grows.
	status = __real_ioctl(fd, LINUX_SIOCGIFCONF, &lifc);
	if (status < 0)
		return status;
	list_size = lifc.lifc_len;
	for (;;)
	{
		if (list_size < 0 || list_size > IFCONF_MAX_BYTES - 2 * (int) sizeof(struct linux_ifreq))
			return -EOVERFLOW;
		list_size += 2 * sizeof(struct linux_ifreq);
		// Mapped rather than allocated: libsystem_kernel sits below malloc.
		list = sys_mmap(NULL, list_size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
		if ((unsigned long) list > -4096ul)
			return -ENOMEM;
		lifc.lifc_buf = list;
		lifc.lifc_len = list_size;
		status = __real_ioctl(fd, LINUX_SIOCGIFCONF, &lifc);
		if (status < 0 || lifc.lifc_len <= list_size - (int) sizeof(struct linux_ifreq))
			break;
		sys_munmap(list, list_size);
		list = NULL;
		list_size *= 2;
	}
	if (status < 0)
	{
		sys_munmap(list, list_size);
		return status;
	}

	xsim_net_primary_name(NULL, 0, primary);
	for (int i = 0; i + (int) sizeof(struct linux_ifreq) <= lifc.lifc_len; i += sizeof(struct linux_ifreq))
	{
		struct linux_ifreq* curr = &((struct linux_ifreq*) lifc.lifc_req)[i / sizeof(struct linux_ifreq)];
		size_t name_len = ifconf_base_name_length(curr->lifr_name);
		char guest_name[16];
		xsim_net_guest_name(curr->lifr_name, primary, guest_name);
		size_t guest_length = ifconf_base_name_length(guest_name);
		struct ifreq* ifr;

		if (curr->lifr_addr.sa_family != LINUX_AF_INET)
			continue;

		// The link-level record comes once per interface, before its first address.
		if (previous == NULL || previous_length != name_len || __builtin_memcmp(previous, curr->lifr_name, name_len) != 0)
		{
			struct linux_ifreq hw = {0};
			struct linux_ifreq index = {0};
			struct sockaddr_dl* dl;
			size_t dl_len = offsetof(struct sockaddr_dl, sdl_data) + guest_length;
			size_t record;
			int ethernet;

			memcpy(hw.lifr_name, curr->lifr_name, name_len);
			ethernet = __real_ioctl(fd, LINUX_SIOCGIFHWADDR, &hw) == 0 && hw.lifr_hwaddr.sa_family == LINUX_ARPHRD_ETHER;
			if (ethernet)
				dl_len += MAC_LENGTH;
			if (dl_len < sizeof(struct sockaddr_dl))
				dl_len = sizeof(struct sockaddr_dl);

			// A record is an ifreq, or longer when its address does not fit in one.
			record = IFNAMSIZ + dl_len;
			if (record < sizeof(struct ifreq))
				record = sizeof(struct ifreq);
			if ((size_t) (space - written) < record)
				break;

			memcpy(index.lifr_name, curr->lifr_name, name_len);
			if (__real_ioctl(fd, LINUX_SIOCGIFINDEX, &index) < 0)
				index.lifr_ifindex = 0;

			ifr = (struct ifreq*) (ifc->ifc_buf + written);
			memset(ifr, 0, record);
			memcpy(ifr->ifr_name, guest_name, guest_length);

			dl = (struct sockaddr_dl*) &ifr->ifr_addr;
			dl->sdl_len = dl_len;
			dl->sdl_family = AF_LINK;
			dl->sdl_index = index.lifr_ifindex;
			dl->sdl_nlen = guest_length;
			memcpy(dl->sdl_data, guest_name, guest_length);
			if (ethernet)
			{
				dl->sdl_type = IFT_ETHER;
				dl->sdl_alen = MAC_LENGTH;
				memcpy(LLADDR(dl), hw.lifr_hwaddr.sa_data, MAC_LENGTH);
			}
			else
			{
				dl->sdl_type = (hw.lifr_hwaddr.sa_family == LINUX_ARPHRD_LOOPBACK) ? IFT_LOOP : IFT_OTHER;
			}
			written += record;
			previous = curr->lifr_name;
			previous_length = name_len;
		}

		// QUIRK: an address record is listed only when more than its own length
		// remains in the buffer; a link-level record needs exactly its length.
		// Not documented. Evidence: black-box observation on macOS 26.7.3
		// (tier 2): with room for the link record plus exactly one ifreq, the
		// address record is left out, with one byte more it is listed. Callers
		// that grow their buffer while ifc_len is within an ifreq of it rely on this.
		// Test: tests/src/ioctl_siocgifconf.c (test_quirk_siocgifconf_address_record_needs_spare_byte)
		if ((size_t) (space - written) <= sizeof(struct ifreq))
			break;
		ifr = (struct ifreq*) (ifc->ifc_buf + written);
		memset(ifr, 0, sizeof(struct ifreq));
		memcpy(ifr->ifr_name, guest_name, guest_length);
		ifr->ifr_addr.sa_len = sizeof(struct sockaddr_in);
		ifr->ifr_addr.sa_family = AF_INET;
		memcpy(ifr->ifr_addr.sa_data, curr->lifr_addr.sa_data, sizeof(curr->lifr_addr.sa_data));
		written += sizeof(struct ifreq);
	}

	sys_munmap(list, list_size);
	ifc->ifc_len = written;
	return 0;
}


#define XSIM_IFRTYPE_LOOPBACK        1u
#define XSIM_IFRTYPE_WIRED           2u

#define XSIM_SIOCGIFDELEGATE         0xc020699dU
#define XSIM_SIOCGIFEXPENSIVE        0xc02069a0U
#define XSIM_SIOCGIFFUNCTIONALTYPE   0xc02069adU
#define XSIM_SIOCGIFCONSTRAINED      0xc02069ccU
#define XSIM_SIOCGIFULTRACONSTRAINED 0xc02069daU

static int xsim_fill_linux_ifreq_name(struct xsim_linux_ifreq *lifr, const struct ifreq *ifr)
{
	if (!ifr)
		return -EFAULT;
	xsim_net_memset(lifr, 0, sizeof(*lifr));
	xsim_net_host_name(ifr->ifr_name, lifr->lifr_name);
	return 0;
}

static int xsim_ioctl_get_sockaddr(int fd, unsigned int linux_cmd, struct ifreq *ifr)
{
	struct xsim_linux_ifreq lifr;
	int err = xsim_fill_linux_ifreq_name(&lifr, ifr);
	if (err < 0)
		return err;
	long r = __real_ioctl(fd, (int)linux_cmd, &lifr);
	if (r < 0)
		return errno_linux_to_bsd((int)r);
	int flen = sockaddr_fixup_from_linux((struct sockaddr_fixup *)&ifr->ifr_addr, &lifr.lifr_addr, sizeof(lifr.lifr_addr), sizeof(ifr->ifr_addr));
	return (flen < 0) ? flen : 0;
}

int handle_socket(int fd, unsigned int cmd, void* arg, int* retval)
{
	struct ifreq* ifr = (struct ifreq*)arg;
	struct xsim_linux_ifreq lifr;

	switch (cmd)
	{
		case SIOCGIFFLAGS:
		{
			int err = xsim_fill_linux_ifreq_name(&lifr, ifr);
			if (err < 0) {
				*retval = err;
				return IOCTL_HANDLED;
			}
			long r = __real_ioctl(fd, XSIM_LINUX_SIOCGIFFLAGS, &lifr);
			if (r < 0) {
				*retval = errno_linux_to_bsd((int)r);
				return IOCTL_HANDLED;
			}
			ifr->ifr_flags = (short)xsim_iff_flags_linux_to_bsd((unsigned short)lifr.lifr_flags);
			*retval = 0;
			return IOCTL_HANDLED;
		}
		case SIOCGIFMTU:
		{
			int err = xsim_fill_linux_ifreq_name(&lifr, ifr);
			if (err < 0) {
				*retval = err;
				return IOCTL_HANDLED;
			}
			long r = __real_ioctl(fd, XSIM_LINUX_SIOCGIFMTU, &lifr);
			if (r < 0) {
				*retval = errno_linux_to_bsd((int)r);
				return IOCTL_HANDLED;
			}
			ifr->ifr_mtu = lifr.lifr_mtu;
			*retval = 0;
			return IOCTL_HANDLED;
		}
		case SIOCGIFDEVMTU:
		{
			int err = xsim_fill_linux_ifreq_name(&lifr, ifr);
			if (err < 0) {
				*retval = err;
				return IOCTL_HANDLED;
			}
			long r = __real_ioctl(fd, XSIM_LINUX_SIOCGIFMTU, &lifr);
			if (r < 0) {
				*retval = errno_linux_to_bsd((int)r);
				return IOCTL_HANDLED;
			}
			ifr->ifr_devmtu.ifdm_current = lifr.lifr_mtu;
			ifr->ifr_devmtu.ifdm_min = 68;
			ifr->ifr_devmtu.ifdm_max = lifr.lifr_mtu;
			*retval = 0;
			return IOCTL_HANDLED;
		}
		case SIOCGIFMETRIC:
		{
			int err = xsim_fill_linux_ifreq_name(&lifr, ifr);
			if (err < 0) {
				*retval = err;
				return IOCTL_HANDLED;
			}
			long r = __real_ioctl(fd, XSIM_LINUX_SIOCGIFMETRIC, &lifr);
			if (r < 0) {
				*retval = errno_linux_to_bsd((int)r);
				return IOCTL_HANDLED;
			}
			ifr->ifr_metric = lifr.lifr_metric;
			*retval = 0;
			return IOCTL_HANDLED;
		}
		case SIOCGIFADDR:
			*retval = xsim_ioctl_get_sockaddr(fd, XSIM_LINUX_SIOCGIFADDR, ifr);
			return IOCTL_HANDLED;
		case SIOCGIFNETMASK:
			*retval = xsim_ioctl_get_sockaddr(fd, XSIM_LINUX_SIOCGIFNETMASK, ifr);
			return IOCTL_HANDLED;
		case SIOCGIFBRDADDR:
			*retval = xsim_ioctl_get_sockaddr(fd, XSIM_LINUX_SIOCGIFBRDADDR, ifr);
			return IOCTL_HANDLED;
		case SIOCGIFDSTADDR:
			*retval = xsim_ioctl_get_sockaddr(fd, XSIM_LINUX_SIOCGIFDSTADDR, ifr);
			return IOCTL_HANDLED;
		case XSIM_SIOCGIFFUNCTIONALTYPE:
		case XSIM_SIOCGIFEXPENSIVE:
		case XSIM_SIOCGIFCONSTRAINED:
		case XSIM_SIOCGIFULTRACONSTRAINED:
		case XSIM_SIOCGIFDELEGATE:
		{
			int err = xsim_fill_linux_ifreq_name(&lifr, ifr);
			if (err < 0) {
				*retval = err;
				return IOCTL_HANDLED;
			}
			long r = __real_ioctl(fd, XSIM_LINUX_SIOCGIFFLAGS, &lifr);
			if (r < 0) {
				*retval = errno_linux_to_bsd((int)r);
				return IOCTL_HANDLED;
			}
			uint32_t val = 0u;
			if (cmd == XSIM_SIOCGIFFUNCTIONALTYPE) {
				val = (lifr.lifr_flags & XSIM_LINUX_IFF_LOOPBACK)
					? XSIM_IFRTYPE_LOOPBACK
					: XSIM_IFRTYPE_WIRED;
			}
			xsim_net_memcpy(&ifr->ifr_ifru, &val, sizeof(val));
			*retval = 0;
			return IOCTL_HANDLED;
		}
        case SIOCGIFCONF:
            *retval = ifconf_from_linux(fd, arg);
            return IOCTL_HANDLED;
        case SIOCGIFMEDIA:
        case SIOCGIFXMEDIA: {
            if (!arg) {
                *retval = -EFAULT;
                return IOCTL_HANDLED;
            }
            struct ifmediareq* request = arg;
            struct linux_ifreq host_request = {0};
            xsim_net_host_name(request->ifm_name, host_request.lifr_name);
            *retval = __real_ioctl(fd, LINUX_SIOCGIFFLAGS, &host_request);
            if (*retval < 0) {
                // XNU's ifioctl returns ENXIO for an unknown interface; __real_ioctl mapped Linux ENODEV to ENODEV.
                if (*retval == -ENODEV)
                    *retval = -ENXIO;
                return IOCTL_HANDLED;
            }
            unsigned int flags = if_flags_linux_to_bsd(host_request.lifr_flags);
            // XNU's lo0 does not implement media requests.
            if (flags & IFF_LOOPBACK) {
                *retval = -EOPNOTSUPP;
                return IOCTL_HANDLED;
            }
            // Linux has no media word; report a single autoselect medium,
            // 802.11 for Linux wireless names (wl*), Ethernet otherwise.
            int wireless = host_request.lifr_name[0] == 'w' && host_request.lifr_name[1] == 'l';
            int media = (wireless ? IFM_IEEE80211 : IFM_ETHER) | IFM_AUTO;
            request->ifm_current = media;
            request->ifm_active = media;
            request->ifm_mask = 0;
            request->ifm_status = IFM_AVALID;
            if ((flags & IFF_UP) && (flags & IFF_RUNNING))
                request->ifm_status |= IFM_ACTIVE;
            // As XNU drivers do: a NULL list asks for the count; otherwise fill up to ifm_count entries.
            if (request->ifm_ulist == NULL) {
                request->ifm_count = 1;
            } else if (request->ifm_count > 0) {
                request->ifm_ulist[0] = media;
                request->ifm_count = 1;
            }
            *retval = 0;
            return IOCTL_HANDLED;
        }
        // Mutating network configuration remains unsupported.
		case SIOCSIFFLAGS:
		case SIOCAIFADDR:
		case SIOCAIFADDR_IN6:
			*retval = -ENOTSUP;
			return IOCTL_HANDLED;
	}
	return IOCTL_PASS;
}
