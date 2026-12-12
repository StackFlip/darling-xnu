// The XSim MIG transport returns the event count separately from the Mach status.
#include <darling/emulation/xnu_syscall/bsd/impl/mach/mach_eventlink.h>
#include "../../../../../xsim/eventlink.h"

static uint64_t eventlink_result(int status, uint64_t count)
{
	return ((uint64_t)status << 56) | (status == 0 ? count : 0);
}

uint64_t sys_mach_eventlink_signal(unsigned int eventlink_port, uint64_t signal_count) {
	return eventlink_result(mach_eventlink_signal(eventlink_port, signal_count), 0);
}

uint64_t sys_mach_eventlink_wait_until(unsigned int eventlink_port, uint64_t wait_count, uint64_t deadline,
		unsigned int clock_id, unsigned int option) {
	int status = mach_eventlink_wait_until(eventlink_port, &wait_count, option, clock_id, deadline);
	return eventlink_result(status, wait_count);
}

uint64_t sys_mach_eventlink_signal_wait_until(unsigned int eventlink_port, uint64_t wait_count, uint64_t signal_count,
		uint64_t deadline, unsigned int clock_id, unsigned int option) {
	int status = mach_eventlink_signal_wait_until(eventlink_port, &wait_count, signal_count, option, clock_id, deadline);
	return eventlink_result(status, wait_count);
}
