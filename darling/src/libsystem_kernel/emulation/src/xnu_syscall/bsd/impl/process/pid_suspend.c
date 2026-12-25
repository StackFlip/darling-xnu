#include <darling/emulation/xnu_syscall/bsd/impl/process/pid_suspend.h>

#include <darling/emulation/conversion/errno.h>

#include <darlingserver/rpc.h>

#include <stdbool.h>

static long pid_suspension(int pid, bool suspend)
{
	int code = dserver_rpc_pid_suspension(pid, suspend);

	if (code < 0)
		return errno_linux_to_bsd(code);

	return -code;
}

long sys_pid_suspend(int pid)
{
	return pid_suspension(pid, true);
}

long sys_pid_resume(int pid)
{
	return pid_suspension(pid, false);
}
