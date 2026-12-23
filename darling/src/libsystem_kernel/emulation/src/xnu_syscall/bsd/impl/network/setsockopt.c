#include <darling/emulation/xnu_syscall/bsd/impl/network/setsockopt.h>

#include <stddef.h>
#include <sys/errno.h>
#include <sys/sys_domain.h>

#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockopt.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/network/getsockopt.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/gettimeofday.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/xsim_net_linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/kernel_control.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/sockopt_extra.h>

#define LINGER_TICKS_PER_SEC	100
#define XSIM_SOCKOPT_SLOTS      512

struct xsim_sockopt_entry {
	int in_use;
	int fd;
	int defunct_ok;
	int use_loopback;
	int noaddrerr;
	int recv_anyif;
	int nosigpipe;
	int traffic_class;
	uint32_t bound_if;
	int enable_ecn;
	int fastopen;
	int rxt_conndroptime;
	int sendmoreacks;
	int recvdstaddr;
	int recvif;
	uint32_t npx_flags;
	uint32_t npx_mask;
	uint8_t necp_client_uuid[16];
	int has_necp_client_uuid;
	uint8_t necp_listen_uuid[16];
	int has_necp_listen_uuid;
};

static volatile int xsim_sockopt_lock_word = 0;
static struct xsim_sockopt_entry xsim_sockopt_table[XSIM_SOCKOPT_SLOTS];

static void xsim_sockopt_lock(void)
{
	while (__atomic_exchange_n(&xsim_sockopt_lock_word, 1, __ATOMIC_ACQUIRE) != 0) {
#if defined(__i386__) || defined(__x86_64__)
		__builtin_ia32_pause();
#endif
	}
}

static void xsim_sockopt_unlock(void)
{
	__atomic_store_n(&xsim_sockopt_lock_word, 0, __ATOMIC_RELEASE);
}

static struct xsim_sockopt_entry *xsim_sockopt_get_slot_locked(int fd, int create)
{
	if (fd < 0)
		return NULL;
	int first_free = -1;
	for (int i = 0; i < XSIM_SOCKOPT_SLOTS; ++i) {
		if (xsim_sockopt_table[i].in_use) {
			if (xsim_sockopt_table[i].fd == fd)
				return &xsim_sockopt_table[i];
		} else if (first_free < 0) {
			first_free = i;
		}
	}
	if (!create || first_free < 0)
		return NULL;
	struct xsim_sockopt_entry *e = &xsim_sockopt_table[first_free];
	xsim_net_memset(e, 0, sizeof(*e));
	e->in_use = 1;
	e->fd = fd;
	e->defunct_ok = 1;
	e->use_loopback = 1;
	return e;
}

void xsim_sockopt_on_close(int fd)
{
	if (fd < 0)
		return;
	xsim_sockopt_lock();
	for (int i = 0; i < XSIM_SOCKOPT_SLOTS; ++i) {
		if (xsim_sockopt_table[i].in_use && xsim_sockopt_table[i].fd == fd) {
			xsim_net_memset(&xsim_sockopt_table[i], 0, sizeof(xsim_sockopt_table[i]));
			break;
		}
	}
	xsim_sockopt_unlock();
}

static int xsim_read_opt_int(const void *optval, int optlen, int *out)
{
	if (!optval || optlen < (int)sizeof(int))
		return -EINVAL;
	xsim_net_memcpy(out, optval, sizeof(int));
	return 0;
}

static int xsim_write_opt_int(void *optval, int *optlen, int val)
{
	if (!optval || !optlen || *optlen < (int)sizeof(int))
		return -EINVAL;
	xsim_net_memcpy(optval, &val, sizeof(int));
	*optlen = (int)sizeof(int);
	return 0;
}

int xsim_sockopt_set_meta(int fd, int level, int optname, const void* optval, int optlen, long* retval_out)
{
	if (level == BSD_SOL_SOCKET) {
		switch (optname) {
		case BSD_SO_ISDEFUNCT:
			*retval_out = -EINVAL;
			return 1;
		case BSD_SO_DEFUNCTOK:
		case BSD_SO_USELOOPBACK:
		case BSD_SO_NOADDRERR:
		case BSD_SO_RECV_ANYIF:
		case BSD_SO_NOSIGNAL:
		case BSD_SO_TRAFFIC_CLASS: {
			int v = 0;
			int err = xsim_read_opt_int(optval, optlen, &v);
			if (err < 0) {
				*retval_out = err;
				return 1;
			}
			xsim_sockopt_lock();
			struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 1);
			if (e) {
				if (optname == BSD_SO_DEFUNCTOK) e->defunct_ok = v ? 1 : 0;
				else if (optname == BSD_SO_USELOOPBACK) e->use_loopback = v ? 1 : 0;
				else if (optname == BSD_SO_NOADDRERR) e->noaddrerr = v ? 1 : 0;
				else if (optname == BSD_SO_RECV_ANYIF) e->recv_anyif = v ? 1 : 0;
				else if (optname == BSD_SO_NOSIGNAL) e->nosigpipe = v ? 1 : 0;
				else if (optname == BSD_SO_TRAFFIC_CLASS) e->traffic_class = v;
			}
			xsim_sockopt_unlock();
			if (optname == BSD_SO_TRAFFIC_CLASS) {
				int prio = (v >= 0 && v <= 6) ? v : 0;
				(void)xsim_net_linux_setsockopt(fd, LINUX_SOL_SOCKET, LINUX_SO_PRIORITY, &prio, sizeof(prio));
			}
			*retval_out = 0;
			return 1;
		}
		case BSD_SO_NP_EXTENSIONS: {
			if (!optval || optlen != 8) {
				*retval_out = -EINVAL;
				return 1;
			}
			uint32_t vals[2];
			xsim_net_memcpy(vals, optval, sizeof(vals));
			xsim_sockopt_lock();
			struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 1);
			if (e) {
				e->npx_flags = vals[0];
				e->npx_mask = vals[1];
			}
			xsim_sockopt_unlock();
			*retval_out = 0;
			return 1;
		}
		case BSD_SO_NECP_ATTRIBUTES: {
			if (!optval || optlen <= 0 || optlen > 512) {
				*retval_out = -EINVAL;
				return 1;
			}
			*retval_out = 0;
			return 1;
		}
		case BSD_SO_NECP_CLIENTUUID:
		case BSD_SO_NECP_LISTENUUID: {
			if (!optval || optlen != 16) {
				*retval_out = -EINVAL;
				return 1;
			}
			xsim_sockopt_lock();
			struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 1);
			if (e) {
				if (optname == BSD_SO_NECP_CLIENTUUID) {
					xsim_net_memcpy(e->necp_client_uuid, optval, 16);
					e->has_necp_client_uuid = 1;
				} else {
					xsim_net_memcpy(e->necp_listen_uuid, optval, 16);
					e->has_necp_listen_uuid = 1;
				}
			}
			xsim_sockopt_unlock();
			*retval_out = 0;
			return 1;
		}
		}
	} else if ((level == XNU_IPPROTO_IP && optname == BSD_IP_BOUND_IF) ||
		   (level == XNU_IPPROTO_IPV6 && optname == BSD_IPV6_BOUND_IF)) {
		uint32_t ifindex = 0;
		if (!optval || optlen != (int)sizeof(uint32_t)) {
			*retval_out = -EINVAL;
			return 1;
		}
		xsim_net_memcpy(&ifindex, optval, sizeof(ifindex));
		int err = xsim_net_bind_fd_to_ifindex(fd, ifindex);
		if (err == 0) {
			xsim_sockopt_lock();
			struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 1);
			if (e)
				e->bound_if = ifindex;
			xsim_sockopt_unlock();
		}
		*retval_out = err;
		return 1;
	} else if (level == XNU_IPPROTO_IP && (optname == BSD_IP_RECVDSTADDR || optname == BSD_IP_RECVIF)) {
		int v = 0;
		int err = xsim_read_opt_int(optval, optlen, &v);
		if (err < 0) {
			*retval_out = err;
			return 1;
		}
		xsim_sockopt_lock();
		struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 1);
		if (e) {
			if (optname == BSD_IP_RECVDSTADDR) e->recvdstaddr = v ? 1 : 0;
			else e->recvif = v ? 1 : 0;
		}
		xsim_sockopt_unlock();
		*retval_out = 0;
		return 1;
	} else if (level == XNU_IPPROTO_TCP &&
		   (optname == BSD_TCP_ENABLE_ECN || optname == BSD_TCP_FASTOPEN ||
		    optname == BSD_TCP_RXT_CONNDROPTIME || optname == BSD_TCP_SENDMOREACKS)) {
		int v = 0;
		int err = xsim_read_opt_int(optval, optlen, &v);
		if (err < 0) {
			*retval_out = err;
			return 1;
		}
		xsim_sockopt_lock();
		struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 1);
		if (e) {
			if (optname == BSD_TCP_ENABLE_ECN) e->enable_ecn = v ? 1 : 0;
			else if (optname == BSD_TCP_FASTOPEN) e->fastopen = v ? 1 : 0;
			else if (optname == BSD_TCP_RXT_CONNDROPTIME) e->rxt_conndroptime = v;
			else if (optname == BSD_TCP_SENDMOREACKS) e->sendmoreacks = v ? 1 : 0;
		}
		xsim_sockopt_unlock();
		if (optname == BSD_TCP_FASTOPEN) {
			int on = v ? 1 : 0;
			(void)xsim_net_linux_setsockopt(fd, XNU_IPPROTO_TCP, LINUX_TCP_FASTOPEN_CONNECT, &on, sizeof(on));
		}
		*retval_out = 0;
		return 1;
	}
	return 0;
}

int xsim_sockopt_get_meta(int fd, int level, int optname, void* optval, int* optlen, long* retval_out)
{
	if (level == BSD_SOL_SOCKET) {
		switch (optname) {
		case BSD_SO_ISDEFUNCT:
			*retval_out = xsim_write_opt_int(optval, optlen, 0);
			return 1;
		case BSD_SO_DEFUNCTOK:
		case BSD_SO_USELOOPBACK:
		case BSD_SO_NOADDRERR:
		case BSD_SO_RECV_ANYIF:
		case BSD_SO_NOSIGNAL:
		case BSD_SO_TRAFFIC_CLASS: {
			int val = (optname == BSD_SO_DEFUNCTOK || optname == BSD_SO_USELOOPBACK) ? 1 : 0;
			xsim_sockopt_lock();
			struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 0);
			if (e) {
				if (optname == BSD_SO_DEFUNCTOK) val = e->defunct_ok;
				else if (optname == BSD_SO_USELOOPBACK) val = e->use_loopback;
				else if (optname == BSD_SO_NOADDRERR) val = e->noaddrerr;
				else if (optname == BSD_SO_RECV_ANYIF) val = e->recv_anyif;
				else if (optname == BSD_SO_NOSIGNAL) val = e->nosigpipe;
				else if (optname == BSD_SO_TRAFFIC_CLASS) val = e->traffic_class;
			}
			xsim_sockopt_unlock();
			*retval_out = xsim_write_opt_int(optval, optlen, val);
			return 1;
		}
		case BSD_SO_NP_EXTENSIONS: {
			if (!optval || !optlen || *optlen < 8) {
				*retval_out = -EINVAL;
				return 1;
			}
			uint32_t vals[2] = { 0u, 0u };
			xsim_sockopt_lock();
			struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 0);
			if (e) {
				vals[0] = e->npx_flags;
				vals[1] = e->npx_mask;
			}
			xsim_sockopt_unlock();
			xsim_net_memcpy(optval, vals, sizeof(vals));
			*optlen = 8;
			*retval_out = 0;
			return 1;
		}
		case BSD_SO_NECP_CLIENTUUID:
		case BSD_SO_NECP_LISTENUUID: {
			if (!optval || !optlen || *optlen < 16) {
				*retval_out = -EINVAL;
				return 1;
			}
			uint8_t uuid[16];
			xsim_net_memset(uuid, 0, sizeof(uuid));
			xsim_sockopt_lock();
			struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 0);
			if (e) {
				if (optname == BSD_SO_NECP_CLIENTUUID && e->has_necp_client_uuid)
					xsim_net_memcpy(uuid, e->necp_client_uuid, 16);
				else if (optname == BSD_SO_NECP_LISTENUUID && e->has_necp_listen_uuid)
					xsim_net_memcpy(uuid, e->necp_listen_uuid, 16);
			}
			xsim_sockopt_unlock();
			xsim_net_memcpy(optval, uuid, 16);
			*optlen = 16;
			*retval_out = 0;
			return 1;
		}
		}
	} else if ((level == XNU_IPPROTO_IP && optname == BSD_IP_BOUND_IF) ||
		   (level == XNU_IPPROTO_IPV6 && optname == BSD_IPV6_BOUND_IF)) {
		uint32_t bound = 0;
		xsim_sockopt_lock();
		struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 0);
		if (e)
			bound = e->bound_if;
		xsim_sockopt_unlock();
		*retval_out = xsim_write_opt_int(optval, optlen, (int)bound);
		return 1;
	} else if (level == XNU_IPPROTO_IP && (optname == BSD_IP_RECVDSTADDR || optname == BSD_IP_RECVIF)) {
		int v = 0;
		xsim_sockopt_lock();
		struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 0);
		if (e)
			v = (optname == BSD_IP_RECVDSTADDR) ? e->recvdstaddr : e->recvif;
		xsim_sockopt_unlock();
		*retval_out = xsim_write_opt_int(optval, optlen, v);
		return 1;
	} else if (level == XNU_IPPROTO_TCP &&
		   (optname == BSD_TCP_ENABLE_ECN || optname == BSD_TCP_FASTOPEN ||
		    optname == BSD_TCP_RXT_CONNDROPTIME || optname == BSD_TCP_SENDMOREACKS)) {
		int v = 0;
		xsim_sockopt_lock();
		struct xsim_sockopt_entry *e = xsim_sockopt_get_slot_locked(fd, 0);
		if (e) {
			if (optname == BSD_TCP_ENABLE_ECN) v = e->enable_ecn;
			else if (optname == BSD_TCP_FASTOPEN) v = e->fastopen;
			else if (optname == BSD_TCP_RXT_CONNDROPTIME) v = e->rxt_conndroptime;
			else if (optname == BSD_TCP_SENDMOREACKS) v = e->sendmoreacks;
		}
		xsim_sockopt_unlock();
		*retval_out = xsim_write_opt_int(optval, optlen, v);
		return 1;
	}
	return 0;
}

// Fails like any option on a descriptor that is not a socket.
static long check_socket(int fd)
{
	int type;
	int len = sizeof(type);

	return sys_getsockopt(fd, BSD_SOL_SOCKET, BSD_SO_TYPE, &type, &len);
}

long sys_setsockopt(int fd, int level, int optname, const void* optval, int optlen)
{
	int ret, linux_level, linux_optname;
	char buf[100];

	if (level == SYSPROTO_CONTROL) {
		ret = kernel_control_setsockopt(fd, optname, optval, optlen);
		if (ret != -ENOTTY)
			return ret;
	}

	if (level == BSD_SOL_SOCKET && optname == BSD_SO_NOSIGPIPE)
	{
		ret = check_socket(fd);
		if (ret < 0)
			return ret;
		if (optlen < (int)sizeof(int))
			return -EINVAL;
		if (!optval)
			return -EFAULT;
		return nosigpipe_set(fd, *(const int*) optval != 0);
	}

	if ((level == XNU_IPPROTO_IP && optname == BSD_IP_DONTFRAG) ||
		(level == XNU_IPPROTO_IPV6 && optname == BSD_IPV6_DONTFRAG))
		return sockopt_extra_set_dontfrag(fd, level, optval, optlen);

	// XNU keeps these options itself; Linux has no equivalent with the same numbering or scale.
	if (level == BSD_SOL_SOCKET && (optname == BSD_SO_TRAFFIC_CLASS ||
		optname == BSD_SO_RECV_TRAFFIC_CLASS || optname == BSD_SO_NET_SERVICE_TYPE))
		return sockopt_extra_set_tc(fd, optname, optval, optlen);

	// The protocol-independent multicast API (RFC 3678: MCAST_JOIN_GROUP 80 .. MCAST_UNBLOCK_SOURCE 85 at
	// IPPROTO_IP or IPPROTO_IPV6). Linux has the same operations at 42..47 with the same payload layout, but
	// Darwin packs the sockaddr_storage at 4/132 and Linux at 8/136, and the family has no sa_len byte.
	if ((level == 0 || level == 41) && optname >= 80 && optname <= 85)
	{
		static const int lname[6] = { 42, 45, 46, 47, 43, 44 };
		int nsa = optname >= 82 ? 2 : 1;
		// the Linux structs align the sockaddr_storage to 8 bytes, except for a 32-bit process, where it is 4
#if defined(__i386__) || defined(__ppc__)
		const int gap = 0;
#else
		const int gap = 4;
#endif
		int bsd_len = 4 + 128 * nsa, linux_len = 4 + gap + 128 * nsa;
		unsigned char gr[8 + 128 * 2];
		if (optval == NULL || optlen < bsd_len)
			return -EINVAL;
		const unsigned char* in = optval;
		for (int i = 0; i < linux_len; i++) gr[i] = 0;
		// the interface index, an integer in the kernel's byte order
		unsigned int ifindex;
		__builtin_memcpy(&ifindex, in, sizeof(ifindex));
		ifindex = linux_le32(ifindex);
		__builtin_memcpy(gr, &ifindex, sizeof(ifindex));
		for (int k = 0; k < nsa; k++) {
			const unsigned char* bsa = in + 4 + 128 * k;
			unsigned char* sa = gr + 4 + gap + 128 * k;
			for (int i = 0; i < 128; i++) sa[i] = bsa[i];
			int fam = bsa[1] == 30 ? 10 : bsa[1]; // AF_INET6 30 -> 10; AF_INET 2 on both
			sa[0] = (unsigned char) fam; sa[1] = (unsigned char) (fam >> 8);
		}
#ifdef __NR_socketcall
		ret = LINUX_SOCKETCALL(LINUX_SYS_SETSOCKOPT, fd, level, lname[optname - 80], gr, linux_len, 0);
#else
		ret = LINUX_SYSCALL(__NR_setsockopt, fd, level, lname[optname - 80], gr, linux_len);
#endif
		return ret < 0 ? errno_linux_to_bsd(ret) : 0;
	}
	if ((level == BSD_SOL_SOCKET && optname == BSD_SO_RECV_ANYIF) ||
		(level == 0 && (optname == BSD_IP_RECVIF || optname == BSD_IP_RECVDSTADDR_OPT)))
		return sockopt_extra_set_flag(fd, level, optname, optval, optlen);

	// IP_MULTICAST_IFINDEX takes an int; Linux's IP_MULTICAST_IF takes a struct ip_mreqn with the index last.
	if (level == 0 && optname == 66)
	{
		if (optval == NULL || optlen < (int)sizeof(int))
			return -EINVAL;
		// the addresses are in network byte order, the index in the kernel's
		struct { unsigned int multiaddr, address; int ifindex; } mr = { 0, 0, (int) linux_le32(*(const int*) optval) };
#ifdef __NR_socketcall
		ret = LINUX_SOCKETCALL(LINUX_SYS_SETSOCKOPT, fd, 0, LINUX_IP_MULTICAST_IF, &mr, sizeof(mr), 0);
#else
		ret = LINUX_SYSCALL(__NR_setsockopt, fd, 0, LINUX_IP_MULTICAST_IF, &mr, sizeof(mr));
#endif
		return ret < 0 ? errno_linux_to_bsd(ret) : 0;
	}
	if (level == 0 && optname == BSD_IP_RECVPKTINFO && optval != NULL && optlen >= (int)sizeof(int))
	{
		// Keep Linux's IP_PKTINFO on while IP_RECVIF/IP_RECVDSTADDR need it, even if the program turned it off.
		int on = *(const int*) optval != 0;
		int v = on || sockopt_extra_recvif(fd) || sockopt_extra_recvdst(fd);
#ifdef __NR_socketcall
		ret = LINUX_SOCKETCALL(LINUX_SYS_SETSOCKOPT, fd, 0, LINUX_IP_PKTINFO, &v, sizeof(v), 0);
#else
		ret = LINUX_SYSCALL(__NR_setsockopt, fd, 0, LINUX_IP_PKTINFO, &v, sizeof(v));
#endif
		if (ret < 0)
			return errno_linux_to_bsd(ret);
		sockopt_extra_note_pktinfo(fd, on);
		return 0;
	}
	int tmp_int = 0;
	long meta_ret = 0;

	if (xsim_sockopt_set_meta(fd, level, optname, optval, optlen, &meta_ret))
		return meta_ret;

	linux_level = level;
	linux_optname = optname;

	ret = sockopt_bsd_to_linux(&linux_level, &linux_optname,
			(void**) &optval, buf);

	if (ret != 0 || !linux_optname)
		return ret;

	if (level == BSD_SOL_SOCKET)
	{
		if (optname == BSD_SO_RCVTIMEO || optname == BSD_SO_SNDTIMEO)
		{
			if (optlen < (int)sizeof(struct bsd_timeval))
				return -EINVAL;
			if (!optval)
				return -EFAULT;
			const struct bsd_timeval* tv = (const struct bsd_timeval*) optval;
			if ((long)tv->tv_sec < 0 || tv->tv_usec < 0 || tv->tv_usec >= 1000000)
				return -EDOM;
			struct linux_timeval* ltv = (struct linux_timeval*) __builtin_alloca(sizeof(struct linux_timeval));

			ltv->tv_sec = tv->tv_sec;
			ltv->tv_usec = tv->tv_usec;

			optval = ltv;
			optlen = (int)sizeof(*ltv);
		}
	}
	else if (level == XNU_IPPROTO_TCP && optname == BSD_TCP_CONNECTIONTIMEOUT)
	{
		int err = xsim_read_opt_int(optval, optlen, &tmp_int);
		if (err < 0)
			return err;
		tmp_int = (tmp_int > 0) ? (tmp_int * 1000) : 0;
		optval = &tmp_int;
		optlen = (int)sizeof(tmp_int);
	}

#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL(LINUX_SYS_SETSOCKOPT, fd, linux_level, linux_optname, optval, optlen, 0);
#else
	ret = LINUX_SYSCALL(__NR_setsockopt, fd, linux_level, linux_optname,
			optval, optlen);
#endif

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
