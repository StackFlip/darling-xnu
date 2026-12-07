#include <darling/emulation/xnu_syscall/bsd/impl/mman/madvise.h>

#include <stdint.h>
#include <sys/errno.h>

#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#include "madvise_align.h"

#define MADV_FREE 5
#define MADV_FREE_REUSABLE 7
#define MADV_FREE_REUSE 8

long sys_madvise(void* addr, unsigned long len, int advice)
{
	int ret;
	uintptr_t aligned_addr;
	unsigned long aligned_len;
	int align_rc;

	if (advice < 0)
		return -EINVAL;

	if (advice == MADV_FREE_REUSABLE || advice == MADV_FREE_REUSE)
		advice = MADV_FREE;

	// advice < 0 are identical between OS X and Linux
	// advice >= 5 are specific to OS X/BSD
	if (advice >= 5)
		return 0;

	align_rc = xsim_madvise_align_range((uintptr_t)addr, len, XSIM_MADVISE_PAGE_SIZE, &aligned_addr, &aligned_len);
	if (align_rc == 0)
		return 0;
	if (align_rc < 0)
		return -EINVAL;

	ret = LINUX_SYSCALL(__NR_madvise, (void*)aligned_addr, aligned_len, advice);

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
