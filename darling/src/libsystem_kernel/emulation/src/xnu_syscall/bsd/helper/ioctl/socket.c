#include <darling/emulation/xnu_syscall/bsd/helper/ioctl/socket.h>

#include <sys/errno.h>
#include <sys/socket.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/sockio.h>
#include <netinet6/in6_var.h>

#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_net_linux.h>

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
	xsim_net_strlcpy(lifr->lifr_name, ifr->ifr_name, sizeof(lifr->lifr_name));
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
	int flen = sockaddr_fixup_from_linux((struct sockaddr_fixup *)&ifr->ifr_addr, &lifr.lifr_addr, sizeof(lifr.lifr_addr));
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
		case SIOCSIFFLAGS:
		case SIOCAIFADDR:
		case SIOCAIFADDR_IN6:
			*retval = -ENOTSUP;
			return IOCTL_HANDLED;
	}
	return IOCTL_PASS;
}
