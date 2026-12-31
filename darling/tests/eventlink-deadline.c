// Waits on a mach eventlink end at their deadline, not before, and a signal ends them earlier. See eventlink-deadline.md.
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#define CLOCK_ABSOLUTE 1
#define ASSOCIATE_ON_WAIT 1

static int (*link_create)(mach_port_t task, uint32_t options, mach_port_t pair[2]);
static int (*link_associate)(mach_port_t link, mach_port_t thread, uint64_t wait_address, uint64_t wait_mask,
	uint64_t signal_address, uint64_t signal_mask, uint32_t options);
static int (*link_signal)(mach_port_t link, uint64_t count);
static int (*link_wait)(mach_port_t link, uint64_t* count, uint32_t option, uint32_t clock, uint64_t deadline);
static int (*link_signal_wait)(mach_port_t link, uint64_t* count, uint64_t signal, uint32_t option, uint32_t clock, uint64_t deadline);
static mach_timebase_info_data_t base;
static mach_port_t pair[2];
static int failed;

static double ms(uint64_t ticks) { return (double) ticks * base.numer / base.denom / 1e6; }
static uint64_t in_ms(double value) { return mach_absolute_time() + (uint64_t) (value * 1e6 * base.denom / base.numer); }

static void check(const char* what, int result, int expected, double took, double least, double most)
{
	int good = result == expected && took >= least && took <= most;
	printf("%s %s: result %d (expected %d) after %.1f ms (%.0f to %.0f)\n", good ? "ok  " : "FAIL", what, result, expected, took, least, most);
	failed += !good;
}

static void* signal_later(void* unused)
{
	(void) unused;
	usleep(100000);
	int result = link_signal(pair[1], 0);
	if (result) { printf("FAIL signal: %d\n", result); failed++; }
	return NULL;
}

int main(void)
{
	link_create = dlsym(RTLD_DEFAULT, "mach_eventlink_create");
	link_associate = dlsym(RTLD_DEFAULT, "mach_eventlink_associate");
	link_signal = dlsym(RTLD_DEFAULT, "mach_eventlink_signal");
	link_wait = dlsym(RTLD_DEFAULT, "mach_eventlink_wait_until");
	link_signal_wait = dlsym(RTLD_DEFAULT, "mach_eventlink_signal_wait_until");
	if (!link_create || !link_associate || !link_signal || !link_wait || !link_signal_wait) { puts("FAIL functions missing"); return 1; }
	mach_timebase_info(&base);
	printf("timebase %u/%u\n", base.numer, base.denom);
	int result = link_create(mach_task_self(), 1 /* no copyin */, pair);
	// tied to this thread: after a wait that timed out, XNU refuses another one on a link that is associated on wait
	if (!result) result = link_associate(pair[0], mach_thread_self(), 0, 0, 0, 0, 0);
	if (!result) result = link_associate(pair[1], MACH_PORT_NULL, 0, 0, 0, 0, ASSOCIATE_ON_WAIT);
	if (result) { printf("FAIL setup: %d\n", result); return 1; }

	uint64_t count = 0, start = mach_absolute_time();
	result = link_wait(pair[0], &count, 0, CLOCK_ABSOLUTE, in_ms(300));
	check("wait without a signal", result, KERN_OPERATION_TIMED_OUT, ms(mach_absolute_time() - start), 299, 1500);

	start = mach_absolute_time();
	result = link_wait(pair[0], &count, 0, CLOCK_ABSOLUTE, start - 1);
	check("deadline already past", result, KERN_OPERATION_TIMED_OUT, ms(mach_absolute_time() - start), 0, 250);

	start = mach_absolute_time();
	result = link_signal_wait(pair[0], &count, 0, 0, CLOCK_ABSOLUTE, in_ms(300));
	check("signal, then wait", result, KERN_OPERATION_TIMED_OUT, ms(mach_absolute_time() - start), 299, 1500);

	for (int forever = 0; forever < 2; forever++) {
		pthread_t other;
		pthread_create(&other, NULL, signal_later, NULL);
		start = mach_absolute_time();
		result = link_wait(pair[0], &count, 0, CLOCK_ABSOLUTE, forever ? 0 : in_ms(5000));
		check(forever ? "signal ends a wait without deadline" : "signal ends a wait before its deadline", result, KERN_SUCCESS,
			ms(mach_absolute_time() - start), 90, 2000);
		pthread_join(other, NULL);
	}
	printf("%d failures\n", failed);
	return failed != 0;
}
