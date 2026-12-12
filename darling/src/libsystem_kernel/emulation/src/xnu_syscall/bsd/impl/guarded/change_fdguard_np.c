#include <darling/emulation/xnu_syscall/bsd/impl/guarded/change_fdguard_np.h>
#include <darling/emulation/xnu_syscall/bsd/impl/guarded/guarded_open_np.h>

long sys_change_fdguard_np(int fd, const uint64_t* guard, unsigned int guardflags,
	const uint64_t* nguard, unsigned int nguardflags, int* fdflagsp)
{
	// Guard validation and updates share the descriptor table lock with guarded_open_np.
	return xsim_change_fdguard_np(fd, guard, guardflags, nguard, nguardflags, fdflagsp);
}
