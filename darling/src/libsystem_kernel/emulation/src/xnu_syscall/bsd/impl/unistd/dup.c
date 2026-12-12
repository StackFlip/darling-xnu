extern void kqueue_dup(int, int);
#ifdef VARIANT_DYLD
#define xsim_original_kqueue_dup kqueue_dup
#endif
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_open_np.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/nofile_limit.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bpf/bpf_device.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/nosigpipe.h>

__attribute__((weak))
__attribute__((visibility("default")))
void __attribute__((visibility("default"))) xsim_original_kqueue_dup(int oldfd, int newfd) { }

long __attribute__((visibility("default"))) sys_dup(int fd)
{
	int ret;

	if (xsim_fdguard_has_attr(fd, XSIM_GUARD_DUP))
		return -EPERM;

	ret = LINUX_SYSCALL1(__NR_dup, fd);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else {
		ret = nofile_limit_check_new(ret);
		if (ret >= 0) {
			kqueue_dup(fd, ret);
			bpf_device_dup(fd, ret);
			nosigpipe_dup(fd, ret);
		}
	}

	return ret;
}
