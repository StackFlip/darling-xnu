// An idle process uses no processor time, also after its dispatch sources have been changed.
//
// Changing a source wakes the thread that waits for the events of its queue. The wake-up has to be
// consumed: when it stays readable, the wait returns at once for ever and the thread uses a whole
// processor without delivering anything.
//
// Cases (each prints one line, exit status is 1 if any fails):
//  timer:   a repeating timer source on a serial queue fires, is rescheduled to the far future, and
//           the process then uses less than a tenth of a second of processor time in one second.
//  workloop: the same with the queue on a dispatch workloop.
#include <dispatch/dispatch.h>
#include <stdio.h>
#include <sys/resource.h>
#include <unistd.h>

#define CHANGES 20
#define IDLE_LIMIT_US 100000

static long cpu_us(void)
{
	struct rusage usage;
	if (getrusage(RUSAGE_SELF, &usage) != 0)
		return -1;
	return (usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) * 1000000L + usage.ru_utime.tv_usec + usage.ru_stime.tv_usec;
}

static int idle_after_changes(const char *name, dispatch_queue_t target)
{
	dispatch_queue_t queue = dispatch_queue_create_with_target("idle-cpu", DISPATCH_QUEUE_SERIAL, target);
	dispatch_semaphore_t fired = dispatch_semaphore_create(0);
	dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
	dispatch_source_set_event_handler_f(timer, (dispatch_function_t)(void *)dispatch_semaphore_signal);
	dispatch_set_context(timer, fired);
	dispatch_source_set_timer(timer, DISPATCH_TIME_NOW, 10 * NSEC_PER_MSEC, 0);
	dispatch_resume(timer);
	int lost = 0;
	for (int i = 0; i < CHANGES; ++i) {
		lost += dispatch_semaphore_wait(fired, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) != 0;
		dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_MSEC), 10 * NSEC_PER_MSEC, 0);
	}
	dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 3600 * NSEC_PER_SEC), DISPATCH_TIME_FOREVER, 0);
	usleep(300000);
	const long before = cpu_us();
	usleep(1000000);
	const long used = cpu_us() - before;
	const int ok = before >= 0 && lost == 0 && used < IDLE_LIMIT_US;
	printf("%s: %s, %ld us used in one idle second, %d events lost\n", name, ok ? "ok" : "FAIL", used, lost);
	fflush(stdout);
	return !ok;
}

int main(void)
{
	int failed = idle_after_changes("timer", NULL);
	failed |= idle_after_changes("workloop", (dispatch_queue_t)dispatch_workloop_create("idle-cpu.workloop"));
	return failed;
}
