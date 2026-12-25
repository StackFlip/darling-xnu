/*
 * EV_UDATA_SPECIFIC keeps one registration per udata value. A program may
 * watch one descriptor from several dispatch sources, and each gets its own
 * events. See kevent-udata-specific.md for how to build and run this test.
 */
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <unistd.h>

#define SOCK_FILTER (-13)
#define NOTE_READCLOSED_BIT 0x2u
#define CHECK(x)                                                         \
	do {                                                                 \
		if (!(x)) {                                                      \
			fprintf(stderr, "line %d: %s errno=%d\n", __LINE__, #x, errno); \
			return 1;                                                    \
		}                                                                \
	} while (0)

struct kevent_qos_s {
	uint64_t ident;
	int16_t filter;
	uint16_t flags;
	int32_t qos;
	uint64_t udata;
	uint32_t fflags;
	uint32_t xflags;
	int64_t data;
	uint64_t ext[4];
};
extern int kevent_qos(int, const struct kevent_qos_s *, int, struct kevent_qos_s *, int, void *,
	size_t *, unsigned int);

static int change(int kq, int fd, int filter, int flags, uint32_t fflags, uint64_t udata)
{
	struct kevent_qos_s event = {.ident = (uint64_t)fd, .filter = (int16_t)filter,
		.flags = (uint16_t)(flags | EV_UDATA_SPECIFIC), .fflags = fflags, .udata = udata};
	struct kevent_qos_s error = {0};
	int count = kevent_qos(kq, &event, 1, &error, 1, NULL, NULL, 2 /* KEVENT_FLAG_ERROR_EVENTS */);

	return count < 0 ? errno : count ? (int)error.data : 0;
}

/* The udata values that became ready, one bit each */
static unsigned int ready(int kq)
{
	unsigned int seen = 0;
	struct kevent_qos_s events[8];

	usleep(50000);
	int count = kevent_qos(kq, NULL, 0, events, 8, NULL, NULL, 1 /* KEVENT_FLAG_IMMEDIATE */);
	for (int i = 0; i < count; i++)
		seen |= 1u << events[i].udata;
	return seen;
}

static int test_vnode(int file, const char *path)
{
	int kq = kqueue(), watched = open(path, O_EVTONLY);

	CHECK(kq >= 0 && watched >= 0);
	CHECK(change(kq, watched, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE, 1) == 0);
	CHECK(change(kq, watched, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE, 2) == 0);
	CHECK(write(file, "x", 1) == 1);
	CHECK(ready(kq) == (1u << 1 | 1u << 2));

	/* Deleting one registration leaves the other, and an unknown one does not exist */
	CHECK(change(kq, watched, EVFILT_VNODE, EV_DELETE, 0, 1) == 0);
	CHECK(change(kq, watched, EVFILT_VNODE, EV_DELETE, 0, 1) == ENOENT);
	CHECK(write(file, "x", 1) == 1);
	CHECK(ready(kq) == 1u << 2);

	/* Closing the descriptor ends the registrations that are left */
	CHECK(close(watched) == 0);
	CHECK(write(file, "x", 1) == 1);
	CHECK(ready(kq) == 0);
	close(kq);
	return 0;
}

static int test_socket(void)
{
	int kq = kqueue(), pair[2];

	CHECK(kq >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	CHECK(change(kq, pair[0], SOCK_FILTER, EV_ADD | EV_CLEAR, NOTE_READCLOSED_BIT, 1) == 0);
	CHECK(change(kq, pair[0], SOCK_FILTER, EV_ADD | EV_CLEAR, NOTE_READCLOSED_BIT, 2) == 0);
	CHECK(ready(kq) == 0);
	CHECK(close(pair[1]) == 0);
	CHECK(ready(kq) == (1u << 1 | 1u << 2));
	close(pair[0]);
	close(kq);
	return 0;
}

/* Signals, timers and user events have no descriptor, but follow the same rule */
static int test_signal(void)
{
	int kq = kqueue();

	CHECK(kq >= 0 && signal(SIGUSR1, SIG_IGN) != SIG_ERR);
	CHECK(change(kq, SIGUSR1, EVFILT_SIGNAL, EV_ADD, 0, 1) == 0);
	CHECK(change(kq, SIGUSR1, EVFILT_SIGNAL, EV_ADD, 0, 2) == 0);
	CHECK(kill(getpid(), SIGUSR1) == 0);
	CHECK(ready(kq) == (1u << 1 | 1u << 2));
	CHECK(change(kq, SIGUSR1, EVFILT_SIGNAL, EV_DELETE, 0, 1) == 0);
	CHECK(change(kq, SIGUSR1, EVFILT_SIGNAL, EV_DELETE, 0, 1) == ENOENT);
	CHECK(kill(getpid(), SIGUSR1) == 0);
	CHECK(ready(kq) == 1u << 2);
	close(kq);
	return 0;
}

static int test_timer(void)
{
	int kq = kqueue();
	struct kevent_qos_s timers[2] = {
		{.ident = 7, .filter = EVFILT_TIMER, .flags = EV_ADD | EV_ONESHOT | EV_UDATA_SPECIFIC,
			.data = 10, .udata = 1},
		{.ident = 7, .filter = EVFILT_TIMER, .flags = EV_ADD | EV_ONESHOT | EV_UDATA_SPECIFIC,
			.data = 10, .udata = 2},
	};

	CHECK(kq >= 0 && kevent_qos(kq, timers, 2, NULL, 0, NULL, NULL, 0) == 0);
	CHECK(ready(kq) == (1u << 1 | 1u << 2));
	close(kq);
	return 0;
}

static int test_user(void)
{
	int kq = kqueue();

	CHECK(kq >= 0);
	CHECK(change(kq, 7, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 1) == 0);
	CHECK(change(kq, 7, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 2) == 0);
	CHECK(change(kq, 7, EVFILT_USER, 0, NOTE_TRIGGER, 1) == 0);
	CHECK(ready(kq) == 1u << 1);
	CHECK(change(kq, 7, EVFILT_USER, 0, NOTE_TRIGGER, 2) == 0);
	CHECK(ready(kq) == 1u << 2);
	close(kq);
	return 0;
}

static dispatch_source_t watch(int fd, dispatch_queue_t queue, _Atomic int *events)
{
	dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_VNODE, (uintptr_t)fd,
		DISPATCH_VNODE_WRITE, queue);

	dispatch_source_set_event_handler(source, ^{
	  (void)dispatch_source_get_data(source);
	  ++*events;
	});
	dispatch_activate(source);
	return source;
}

/* Sources on serial queues register with a workloop, those on global queues with the workqueue */
static int test_dispatch(int file, const char *path)
{
	enum { SOURCES = 5 };
	static _Atomic int events[SOURCES];
	int watched = open(path, O_EVTONLY);
	dispatch_queue_t serial = dispatch_queue_create("serial", NULL);
	dispatch_queue_t other = dispatch_queue_create("other", NULL);
	dispatch_queue_t global = dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0);
	dispatch_queue_t queues[SOURCES] = {serial, serial, other, global, global};
	dispatch_source_t sources[SOURCES];

	CHECK(watched >= 0);
	for (int i = 0; i < SOURCES; i++)
		sources[i] = watch(watched, queues[i], &events[i]);
	usleep(300000);
	CHECK(write(file, "x", 1) == 1);
	usleep(500000);
	for (int i = 0; i < SOURCES; i++) {
		if (events[i] != 1) {
			fprintf(stderr, "source %d got %d events\n", i, events[i]);
			return 1;
		}
	}

	dispatch_source_cancel(sources[0]);
	usleep(200000);
	CHECK(write(file, "x", 1) == 1);
	usleep(500000);
	CHECK(events[0] == 1 && events[1] == 2);
	return 0;
}

/* Two sources for one signal on one serial queue share a workloop */
static int test_dispatch_signal(void)
{
	static _Atomic int events[2];
	dispatch_queue_t serial = dispatch_queue_create("signals", NULL);
	dispatch_source_t sources[2];

	CHECK(signal(SIGUSR2, SIG_IGN) != SIG_ERR);
	for (int i = 0; i < 2; i++) {
		_Atomic int *count = &events[i];
		sources[i] = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGUSR2, 0, serial);
		dispatch_source_t source = sources[i];
		dispatch_source_set_event_handler(source, ^{
		  *count += (int)dispatch_source_get_data(source);
		});
		dispatch_activate(source);
	}
	usleep(300000);
	CHECK(kill(getpid(), SIGUSR2) == 0);
	usleep(300000);
	CHECK(events[0] == 1 && events[1] == 1);

	dispatch_source_cancel(sources[0]);
	usleep(200000);
	CHECK(kill(getpid(), SIGUSR2) == 0);
	usleep(300000);
	CHECK(events[0] == 1 && events[1] == 2);
	return 0;
}

int main(void)
{
	char path[] = "/tmp/kevent-udata-specific.XXXXXX";
	int file = mkstemp(path);

	CHECK(file >= 0);
	int failed = test_vnode(file, path) + test_socket() + test_signal() + test_timer() +
		test_user() + test_dispatch(file, path) + test_dispatch_signal();
	unlink(path);
	if (failed)
		return 1;
	puts("kevent-udata-specific: ok");
	return 0;
}
