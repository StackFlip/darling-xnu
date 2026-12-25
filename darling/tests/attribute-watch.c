// Dispatch sources that watch only the attributes of a file must not use up the few inotify
// instances of the Linux user, and must still hear of every change.
//
// Cases (each prints PASS or FAIL, exit status is 1 if any failed):
//  shared:   64 sources in this process and one in each of 8 others watch a file for NOTE_ATTRIB
//            without an inotify instance, and one chmod() by another process reaches all of them.
//  repeated: 20 changes, each reported.
//  late:     a source made after a change does not report that change, but does the next.
//  once:     50 sources, each followed at once by a change: none reports its change twice.
//  write:    writing data does not report another flag.
//  other:    another file's change is not reported.
//  truncate: ftruncate() to a smaller size is reported.
//  cancel:   a cancelled source is quiet, and the others go on.
//  busy:     a change made while the handler runs is reported afterwards, for this kind of source and for one
//            that also wants NOTE_WRITE.
//  wider:    a source that also wants NOTE_WRITE and NOTE_DELETE gets those.
//  replaced: the file is removed, and the one made at the same path afterwards is watched.
//  kqueue:   a kqueue of the program reports a change at once, to a kevent() that does not wait.
//  numbers:  a timer and a process source take none of the program's descriptor numbers.
//  close:    dispatch goes on after the program closed every descriptor number up to its limit: a timer and the end of a child
//            are still reported.
#include <dirent.h>
#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define SOURCES 64
#define ONCE 50
#define PROCESSES 8
#define WAIT_MS 3000
#define QUIET_MS 150

struct watch {
	dispatch_source_t source;
	atomic_int events, flags;
	int fd, busy_ms;
};

static int failures;

static int reaches(struct watch *watch, int events, int wait_ms);
static int quiet(struct watch *watch, int events);

static void check(int ok, const char *name, const char *what)
{
	printf("%s: %s: %s\n", ok ? "PASS" : "FAIL", name, what);
	fflush(stdout);
	failures += !ok;
}

static void on_event(void *context)
{
	struct watch *watch = context;

	atomic_fetch_or(&watch->flags, (int)dispatch_source_get_data(watch->source));
	atomic_fetch_add(&watch->events, 1);
	usleep(watch->busy_ms * 1000);
}

// Whether a change that comes while the handler runs is reported afterwards, once.
static int keeps_change(struct watch *watch, int fd)
{
	int before = atomic_load(&watch->events), kept;

	watch->busy_ms = 50;
	fchmod(fd, 0600);
	kept = reaches(watch, before + 1, WAIT_MS);
	usleep(10000);
	fchmod(fd, 0640);
	kept &= reaches(watch, before + 2, WAIT_MS) && quiet(watch, before + 2);
	watch->busy_ms = 0;
	return kept;
}

static dispatch_queue_t queue;

static void start_now(struct watch *watch, const char *path, unsigned long mask)
{
	if (queue == NULL)
		queue = dispatch_queue_create("attribute-watch", NULL);
	watch->fd = open(path, O_EVTONLY);
	watch->busy_ms = 0;
	atomic_store(&watch->events, 0);
	atomic_store(&watch->flags, 0);
	watch->source = dispatch_source_create(DISPATCH_SOURCE_TYPE_VNODE, (uintptr_t)watch->fd, mask, queue);
	dispatch_set_context(watch->source, watch);
	dispatch_source_set_event_handler_f(watch->source, on_event);
	dispatch_resume(watch->source);
	dispatch_sync(queue, ^{}); // Resuming registers the source on its queue,
}

static void start(struct watch *watch, const char *path, unsigned long mask)
{
	start_now(watch, path, mask);
	usleep(20000); // or on the manager's.
}

static int reaches(struct watch *watch, int events, int wait_ms)
{
	for (; atomic_load(&watch->events) < events; wait_ms--) {
		if (wait_ms <= 0)
			return 0;
		usleep(1000);
	}
	return 1;
}

static int quiet(struct watch *watch, int events)
{
	return !reaches(watch, events + 1, QUIET_MS);
}

// Inotify instances of this process, -1 if Linux's /proc is not there.
static int inotify_instances(void)
{
	const char *folder = "/Volumes/SystemRoot/proc/self/fd";
	DIR *list = opendir(folder);
	struct dirent *entry;
	int count = 0;

	if (list == NULL)
		return -1;
	while ((entry = readdir(list)) != NULL) {
		char path[300], target[64] = "";

		snprintf(path, sizeof(path), "%s/%s", folder, entry->d_name);
		if (readlink(path, target, sizeof(target) - 1) > 0 && strstr(target, "inotify") != NULL)
			count++;
	}
	closedir(list);
	return count;
}

// Another process that watches the file: writes a byte when it is ready, exits with 0 after one event.
static int watcher(const char *path)
{
	struct watch watch;

	start(&watch, path, DISPATCH_VNODE_ATTRIB);
	if (write(STDOUT_FILENO, "r", 1) != 1)
		return 2;
	return !(reaches(&watch, 1, WAIT_MS) && atomic_load(&watch.flags) == NOTE_ATTRIB && inotify_instances() <= 0);
}

// Changes the mode from another process.
static void change(const char *path, mode_t mode)
{
	pid_t child = fork();

	if (child == 0)
		_exit(chmod(path, mode) != 0);
	waitpid(child, NULL, 0);
}

// How many of the numbers that a program gets from open() are in use.
static int open_numbers(void)
{
	int count = 0;

	for (int i = 3; i < 256; i++) // the default limit of a macOS process
		count += fcntl(i, F_GETFD) != -1;
	return count;
}

static int timer_fires(dispatch_queue_t queue)
{
	dispatch_semaphore_t done = dispatch_semaphore_create(0);

	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 10 * (int64_t)NSEC_PER_MSEC), queue,
		^{ dispatch_semaphore_signal(done); });
	return dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, WAIT_MS * (int64_t)NSEC_PER_MSEC)) == 0;
}

int main(int argc, char **argv)
{
	static struct watch many[SOURCES], soon[ONCE];
	char path[] = "/tmp/attribute-watch.XXXXXX", other_path[] = "/tmp/attribute-watch.XXXXXX";
	struct watch one, late, wide;
	int fd, other, ready[2], heard = 0, reported = 0, instances, kq, before, fires, twice = 0;
	pid_t children[PROCESSES];
	struct timespec now = {0, 0};
	struct kevent event;
	dispatch_queue_t numbers = dispatch_queue_create("numbers", NULL);
	dispatch_semaphore_t ended = dispatch_semaphore_create(0);
	dispatch_source_t end;
	pid_t child;

	if (argc > 2 && strcmp(argv[1], "watch") == 0)
		return watcher(argv[2]);
	fd = mkstemp(path);
	other = mkstemp(other_path);
	if (fd < 0 || other < 0 || write(fd, "text", 4) != 4 || pipe(ready) != 0) {
		perror("setup");
		return 2;
	}

	child = fork();
	if (child == 0) {
		alarm(60);
		pause();
		_exit(0);
	}
	before = open_numbers();
	end = dispatch_source_create(DISPATCH_SOURCE_TYPE_PROC, (uintptr_t)child, DISPATCH_PROC_EXIT, numbers);
	dispatch_source_set_event_handler(end, ^{ dispatch_semaphore_signal(ended); });
	dispatch_resume(end);
	fires = timer_fires(numbers);
	check(fires && open_numbers() == before, "numbers", "a timer and a process source take no descriptor number");

	for (int i = 0; i < PROCESSES; i++) {
		children[i] = fork();
		if (children[i] == 0) {
			dup2(ready[1], STDOUT_FILENO);
			execl(argv[0], argv[0], "watch", path, (char *)NULL);
			_exit(3);
		}
	}
	for (int i = 0; i < PROCESSES; i++) {
		char byte;

		if (read(ready[0], &byte, 1) != 1)
			perror("read");
	}
	for (int i = 0; i < SOURCES; i++)
		start(&many[i], path, DISPATCH_VNODE_ATTRIB);
	change(path, 0640);
	for (int i = 0; i < SOURCES; i++)
		heard += reaches(&many[i], 1, heard == i ? WAIT_MS : 0) && atomic_load(&many[i].flags) == NOTE_ATTRIB;
	check(heard == SOURCES, "shared", "a change reaches every source");
	heard = 0;
	for (int i = 0; i < PROCESSES; i++) {
		int status;

		heard += waitpid(children[i], &status, 0) == children[i] && status == 0;
	}
	check(heard == PROCESSES, "shared", "it reaches the other processes, without an inotify instance");
	instances = inotify_instances();
	if (instances < 0)
		printf("NOTE: shared: no Linux /proc here to count inotify instances\n");
	check(instances <= 0, "shared", "this process has no inotify instance");
	for (int i = 1; i < SOURCES; i++)
		dispatch_source_cancel(many[i].source);

	start(&one, path, DISPATCH_VNODE_ATTRIB);
	for (int i = 0; i < 20; i++) {
		fchmod(fd, i % 2 ? 0640 : 0600);
		reported += reaches(&one, i + 1, WAIT_MS);
	}
	check(reported == 20 && quiet(&one, 20), "repeated", "each of 20 changes is reported once");

	start(&late, path, DISPATCH_VNODE_ATTRIB);
	check(quiet(&late, 0), "late", "an earlier change is not reported");
	fchmod(fd, 0600);
	check(reaches(&late, 1, WAIT_MS) && reaches(&one, 21, WAIT_MS), "late", "the next change is reported");

	for (int i = 0; i < ONCE; i++) {
		start_now(&soon[i], path, DISPATCH_VNODE_ATTRIB);
		fchmod(fd, i % 2 ? 0640 : 0600);
		usleep(20000);
		twice += atomic_load(&soon[i].events) > 1;
		dispatch_source_cancel(soon[i].source);
	}
	check(twice == 0, "once", "a change right after the start is not reported twice");

	if (write(fd, "more", 4) != 4)
		perror("write");
	usleep(QUIET_MS * 1000);
	check((atomic_load(&one.flags) & ~NOTE_ATTRIB) == 0, "write", "a write reports no other flag");
	before = atomic_load(&one.events);
	fchmod(other, 0640);
	check(quiet(&one, before), "other", "another file's change is not reported");
	ftruncate(fd, 1);
	check(reaches(&one, before + 1, WAIT_MS), "truncate", "a truncation is reported");

	before = atomic_load(&late.events);
	dispatch_source_cancel(late.source);
	usleep(20000);
	fchmod(fd, 0640);
	check(quiet(&late, before), "cancel", "a cancelled source is quiet");
	before = atomic_load(&one.events);
	fchmod(fd, 0600);
	check(reaches(&one, before + 1, WAIT_MS), "cancel", "another source goes on");

	start(&wide, path, DISPATCH_VNODE_ATTRIB | DISPATCH_VNODE_WRITE | DISPATCH_VNODE_DELETE);
	check(keeps_change(&one, fd), "busy", "a change during the handler is kept");
	check(keeps_change(&wide, fd), "busy", "also with more events");
	atomic_store(&wide.events, 0);
	if (write(fd, "x", 1) != 1)
		perror("write");
	check(reaches(&wide, 1, WAIT_MS) && (atomic_load(&wide.flags) & NOTE_WRITE), "wider", "a write is reported");
	unlink(path);
	for (int i = 0; i < WAIT_MS && !(atomic_load(&wide.flags) & NOTE_DELETE); i++)
		usleep(1000);
	check((atomic_load(&wide.flags) & NOTE_DELETE) != 0, "wider", "the removal is reported");

	dispatch_source_cancel(one.source);
	close(fd);
	fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
	start(&one, path, DISPATCH_VNODE_ATTRIB);
	fchmod(fd, 0640);
	check(reaches(&one, 1, WAIT_MS), "replaced", "a new file at the path is watched");

	kq = kqueue();
	EV_SET(&event, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_ATTRIB, 0, NULL);
	kevent(kq, &event, 1, NULL, 0, NULL);
	reported = 0;
	for (int i = 0; i < 50; i++) {
		fchmod(fd, i % 2 ? 0640 : 0600);
		reported += kevent(kq, NULL, 0, &event, 1, &now) == 1 && event.fflags == NOTE_ATTRIB;
	}
	check(reported == 50, "kqueue", "50 changes are there at once");
	unlink(path);
	unlink(other_path);

	// libdispatch ends a program that closes the descriptor of an active source.
	dispatch_source_cancel(many[0].source);
	dispatch_source_cancel(one.source);
	dispatch_source_cancel(wide.source);
	usleep(100000);
	for (int i = 3; i < getdtablesize(); i++)
		close(i);
	check(timer_fires(numbers), "close", "a timer of dispatch still fires");
	kill(child, SIGKILL);
	check(dispatch_semaphore_wait(ended, dispatch_time(DISPATCH_TIME_NOW, WAIT_MS * (int64_t)NSEC_PER_MSEC)) == 0,
		"close", "the end of a child is still reported");
	waitpid(child, NULL, 0);
	printf("%s\n", failures ? "FAIL" : "PASS");
	return failures != 0;
}
