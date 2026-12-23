// Every source of a queue that is ready gets its event, also when several become ready together.
//
// Contract: dispatch_source_create(3) and kqueue(2). Sources are independent: that one of them stays
// ready, or is suspended by its handler, does not delay the others.
//
// The queue is kept busy while a first source and two Mach ports become ready, in this order. The
// first source does not register with the queue again after its event.
//
// Cases, each on a serial queue and on one that targets a dispatch workloop. Each prints one line,
// the exit status is 1 if any fails:
//  timer: the first source is the timer of dispatch_after(3), which exists for one event only.
//  pipe:  the first source is a pipe. Its handler suspends it and leaves the byte unread.
//  In all, each source reports within two seconds, in any order, and the first source reports once.
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define PORTS 2

struct port {
	mach_port_t name;
	dispatch_source_t source;
	dispatch_semaphore_t received;
};

struct test {
	dispatch_semaphore_t busy, go, first;
	dispatch_source_t pipe_source;
	int first_events;
	struct port ports[PORTS];
};

static void occupy(void *context)
{
	struct test *test = context;
	dispatch_semaphore_signal(test->busy);
	dispatch_semaphore_wait(test->go, DISPATCH_TIME_FOREVER);
}

static void pipe_ready(void *context)
{
	struct test *test = context;
	++test->first_events;
	dispatch_suspend(test->pipe_source);
	dispatch_semaphore_signal(test->first);
}

static void timer_fired(void *context)
{
	struct test *test = context;
	++test->first_events;
	dispatch_semaphore_signal(test->first);
}

static void port_ready(void *context)
{
	struct port *port = context;
	struct {
		mach_msg_header_t header;
		mach_msg_trailer_t trailer;
	} message = {0};
	if (mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(message), port->name, 0, MACH_PORT_NULL) == KERN_SUCCESS)
		dispatch_semaphore_signal(port->received);
}

static int send_empty(mach_port_t name)
{
	mach_msg_header_t header = {
		.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0),
		.msgh_size = sizeof(header),
		.msgh_remote_port = name,
	};
	return mach_msg(&header, MACH_SEND_MSG, sizeof(header), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL) != KERN_SUCCESS;
}

static dispatch_source_t start(dispatch_source_type_t type, uintptr_t handle, dispatch_queue_t queue, void *context, dispatch_function_t handler)
{
	dispatch_source_t source = dispatch_source_create(type, handle, 0, queue);
	dispatch_set_context(source, context);
	dispatch_source_set_event_handler_f(source, handler);
	dispatch_resume(source);
	return source;
}

static int ready_together(const char *name, dispatch_queue_t target, int use_pipe)
{
	struct test *test = calloc(1, sizeof(*test)); // Sources use it until the process ends.
	dispatch_queue_t queue = dispatch_queue_create_with_target("ready-together", DISPATCH_QUEUE_SERIAL, target);
	int ends[2], failed = pipe(ends) != 0, lost = 0;
	test->busy = dispatch_semaphore_create(0);
	test->go = dispatch_semaphore_create(0);
	test->first = dispatch_semaphore_create(0);
	if (use_pipe)
		test->pipe_source = start(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)ends[0], queue, test, pipe_ready);
	for (int i = 0; i < PORTS; ++i) {
		struct port *port = &test->ports[i];
		port->received = dispatch_semaphore_create(0);
		failed |= mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port->name) != KERN_SUCCESS;
		port->source = start(DISPATCH_SOURCE_TYPE_MACH_RECV, port->name, queue, port, port_ready);
	}
	if (!use_pipe)
		dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, 600 * NSEC_PER_MSEC), queue, test, timer_fired);
	usleep(300000);
	dispatch_async_f(queue, test, occupy);
	dispatch_semaphore_wait(test->busy, DISPATCH_TIME_FOREVER);
	if (use_pipe)
		failed |= write(ends[1], "x", 1) != 1;
	else
		usleep(600000);
	for (int i = 0; i < PORTS; ++i)
		failed |= send_empty(test->ports[i].name);
	usleep(100000);
	dispatch_semaphore_signal(test->go);
	const dispatch_time_t limit = dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC);
	for (int i = 0; i < PORTS; ++i)
		lost += dispatch_semaphore_wait(test->ports[i].received, limit) != 0;
	dispatch_semaphore_wait(test->first, limit);
	usleep(200000); // Time for a second event, which would be wrong.
	const int ok = !failed && lost == 0 && test->first_events == 1;
	printf("%s %s: %s, %d of %d port messages lost, %d events of the first source%s\n", use_pipe ? "pipe" : "timer", name,
		ok ? "ok" : "FAIL", lost, PORTS, test->first_events, failed ? ", setup failed" : "");
	fflush(stdout);
	return !ok;
}

int main(void)
{
	int failed = 0;
	for (int use_pipe = 0; use_pipe < 2; ++use_pipe) {
		failed |= ready_together("queue", NULL, use_pipe);
		failed |= ready_together("workloop", (dispatch_queue_t)dispatch_workloop_create("ready-together.workloop"), use_pipe);
	}
	return failed;
}
