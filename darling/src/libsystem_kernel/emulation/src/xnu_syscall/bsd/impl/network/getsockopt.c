#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockopt.h>

#include <stddef.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/network/getsockopt.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/impl/time/gettimeofday.h>

long sys_getsockopt(int fd, int level, int optname, void* optval, int* optlen)
{
	int ret, linux_level, linux_optname;
	long meta_ret = 0;

	if (xsim_sockopt_get_meta(fd, level, optname, optval, optlen, &meta_ret))
		return meta_ret;

	linux_level = level;
	linux_optname = optname;

	ret = sockopt_bsd_to_linux(&linux_level, &linux_optname, NULL, optval);

	if (ret != 0 || !linux_optname)
		return ret;

#ifdef __NR_socketcall
	ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_GETSOCKOPT,
			((long[6]) { fd, linux_level, linux_optname, optval, optlen, 0 }));
#else
	ret = LINUX_SYSCALL(__NR_getsockopt, fd, linux_level, linux_optname,
			optval, optlen);
#endif

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else
	{
		if (level == BSD_SOL_SOCKET)
		{
			if (optname == BSD_SO_LINGER_TICKS)
			{
				struct xnu_linger* l = (struct xnu_linger*) optval;
				l->l_linger *= LINGER_TICKS_PER_SEC;
			}
			else if (optname == BSD_SO_ERROR)
			{
				int* err = (int*) optval;
				if (err && *err)
					*err = errno_linux_to_bsd(*err);
			}
			else if ((optname == BSD_SO_RCVTIMEO || optname == BSD_SO_SNDTIMEO) &&
				 optval && optlen && *optlen >= (int)sizeof(struct linux_timeval))
			{
				struct linux_timeval ltv = *((struct linux_timeval*) optval);
				struct bsd_timeval* btv = (struct bsd_timeval*) optval;
				btv->tv_sec = ltv.tv_sec;
				btv->tv_usec = (int32_t)ltv.tv_usec;
			}
		}
		else if (level == XNU_IPPROTO_IP && optname == BSD_IP_DONTFRAG &&
			 optval && optlen && *optlen >= (int)sizeof(int))
		{
			int* v = (int*) optval;
			*v = (*v >= 2) ? 1 : 0;
		}
		else if (level == XNU_IPPROTO_TCP && optname == BSD_TCP_CONNECTIONTIMEOUT &&
			 optval && optlen && *optlen >= (int)sizeof(int))
		{
			int* v = (int*) optval;
			*v = (*v > 0) ? ((*v + 999) / 1000) : 0;
		}
	}

	return ret;
}
