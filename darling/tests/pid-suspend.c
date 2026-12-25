// pid_suspend() and pid_resume() (system calls 433 and 434).
//
// A suspended program runs no code until it is resumed, however it was busy when it was suspended, and then goes on as
// if nothing had happened. The error codes are those of XNU's bsd/vm/vm_unix.c and osfmk/kern/task.c.
// Prints one line for each check and ends with the number of failures. See pid-suspend.md.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern int pid_suspend(int pid);
extern int pid_resume(int pid);

enum { SLOTS = 64 };

struct shared {
	_Atomic int ready;
	_Atomic int go;
	_Atomic int done;
	_Atomic int errors;
	_Atomic int signals;
	_Atomic int result;
	_Atomic long count[SLOTS];
	_Atomic int woken[SLOTS];
	_Atomic int error[SLOTS];
	int pipes[SLOTS][2];
};

static struct shared *shared;
static int failures;

static void check(bool ok, const char *format, ...)
{
	va_list arguments;
	va_start(arguments, format);
	printf(ok ? "PASS: " : "FAIL: ");
	vprintf(format, arguments);
	printf("\n");
	va_end(arguments);
	failures += !ok;
}

static double now(void)
{
	struct timespec time;
	clock_gettime(CLOCK_MONOTONIC, &time);
	return time.tv_sec + time.tv_nsec / 1e9;
}

static void nap(int milliseconds)
{
	struct timespec time = { milliseconds / 1000, milliseconds % 1000 * 1000000L };
	while (nanosleep(&time, &time) != 0 && errno == EINTR)
		;
}

static bool wait_until(_Atomic int *value, int wanted, int milliseconds)
{
	for (double end = now() + milliseconds / 1e3; now() < end; nap(2))
		if (*value >= wanted)
			return true;
	return *value >= wanted;
}

static pid_t start(void (*body)(void))
{
	memset(shared, 0, sizeof(*shared));
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) {
		body();
		_exit(0);
	}
	return pid;
}

// Waits for the end of a child for at most five seconds. Returns its status, or -1.
static int reap(pid_t pid)
{
	int status;
	for (int i = 0; i < 1000; i++, nap(5))
		if (waitpid(pid, &status, WNOHANG) == pid)
			return status;
	return -1;
}

static void finish(pid_t pid)
{
	kill(pid, SIGKILL);
	if (reap(pid) == -1)
		check(false, "a killed program ends");
}

static int suspend_error(pid_t pid)
{
	return pid_suspend(pid) == 0 ? 0 : errno;
}

static int resume_error(pid_t pid)
{
	return pid_resume(pid) == 0 ? 0 : errno;
}

static long total(void)
{
	long sum = 0;
	for (int i = 0; i < SLOTS; i++)
		sum += shared->count[i];
	return sum;
}

// Whether the counters stand still. The threads get 50 ms to stop first.
static bool stands_still(void)
{
	nap(50);
	long before = total();
	nap(300);
	return total() == before;
}

static bool advances(void)
{
	long before = total();
	for (int i = 0; i < 500; i++, nap(5))
		if (total() != before)
			return true;
	return false;
}

static void *spin(void *slot)
{
	shared->ready++;
	for (;;)
		shared->count[(intptr_t)slot]++;
}

static void spinner(void)
{
	pthread_t thread;
	for (intptr_t i = 1; i < 4; i++)
		pthread_create(&thread, NULL, spin, (void *)i);
	spin(NULL);
}

static void idle(void)
{
	shared->ready = 1;
	for (;;)
		pause();
}

static void test_errors(void)
{
	check(suspend_error(0) == EPERM, "pid_suspend(0) fails with EPERM");
	check(resume_error(0) == EPERM, "pid_resume(0) fails with EPERM");
	check(suspend_error(-1) == ESRCH, "pid_suspend(-1) fails with ESRCH");
	check(suspend_error(99998) == ESRCH, "pid_suspend() of an unknown program fails with ESRCH");
	check(resume_error(99998) == ESRCH, "pid_resume() of an unknown program fails with ESRCH");

	pid_t pid = start(idle);
	wait_until(&shared->ready, 1, 5000);
	check(resume_error(pid) == EPERM, "pid_resume() of a program that is not suspended fails with EPERM");
	check(suspend_error(pid) == 0, "pid_suspend() succeeds");
	check(suspend_error(pid) == EPERM, "a second pid_suspend() fails with EPERM");
	check(resume_error(pid) == 0, "pid_resume() succeeds");
	check(resume_error(pid) == EPERM, "a second pid_resume() fails with EPERM");

	kill(pid, SIGKILL);
	siginfo_t info;
	waitid(P_PID, pid, &info, WEXITED | WNOWAIT);
	check(suspend_error(pid) == ESRCH, "pid_suspend() of a zombie fails with ESRCH");
	check(resume_error(pid) == ESRCH, "pid_resume() of a zombie fails with ESRCH");
	reap(pid);
	check(suspend_error(pid) == ESRCH, "pid_suspend() of a reaped program fails with ESRCH");
}

static void test_spinning(void)
{
	pid_t pid = start(spinner);
	wait_until(&shared->ready, 4, 5000);
	for (int i = 0; i < 3; i++) {
		check(suspend_error(pid) == 0 && stands_still(), "spinning threads stop (%d)", i);
		check(resume_error(pid) == 0 && advances(), "spinning threads go on (%d)", i);
	}
	pid_suspend(pid);
	nap(50);
	double begin = now();
	kill(pid, SIGKILL);
	int status = reap(pid);
	check(status != -1 && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL && now() - begin < 1,
	    "SIGKILL ends a suspended program at once");
}

// ---- threads that wait in a system call ----

enum { READ, POLL, SELECT, KEVENT, RECV, ACCEPT, SLEEP, POLL_TIME, CONDITION, CONDITION_TIME, MUTEX, SEMAPHORE,
	SEMAPHORE_TIME, MESSAGE, MESSAGE_TIME, NAMED_SEMAPHORE, WAITERS };
static const char *const waiter_names[WAITERS] = { "read", "poll", "select", "kevent", "recv", "accept", "nanosleep",
	"poll with a timeout", "pthread_cond_wait", "pthread_cond_timedwait", "pthread_mutex_lock", "semaphore_wait",
	"semaphore_timedwait", "mach_msg", "mach_msg with a timeout", "sem_wait" };

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER, held = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
static bool condition_met;
static semaphore_t mach_semaphore;
static mach_port_t message_port;
static sem_t *named_semaphore;

struct message { mach_msg_header_t header; mach_msg_trailer_t trailer; };

static void *waiter(void *argument)
{
	int kind = (int)(intptr_t)argument, fd = shared->pipes[kind][0], error = 0;
	char byte;
	shared->ready++;
	switch (kind) {
	case READ:
		if (read(fd, &byte, 1) != 1) error = errno;
		break;
	case RECV:
		if (recv(fd, &byte, 1, 0) != 1) error = errno;
		break;
	case ACCEPT:
		if (accept(fd, NULL, NULL) < 0) error = errno;
		break;
	case POLL: {
		struct pollfd wanted = { fd, POLLIN };
		if (poll(&wanted, 1, -1) != 1) error = errno;
		break;
	}
	case SELECT: {
		fd_set set;
		FD_ZERO(&set);
		FD_SET(fd, &set);
		if (select(fd + 1, &set, NULL, NULL, NULL) != 1) error = errno;
		break;
	}
	case KEVENT: {
		struct kevent event;
		int queue = kqueue();
		EV_SET(&event, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
		if (kevent(queue, &event, 1, &event, 1, NULL) != 1) error = errno;
		break;
	}
	case SLEEP: {
		struct timespec time = { 1, 0 };
		if (nanosleep(&time, NULL) != 0) error = errno;
		break;
	}
	case POLL_TIME:
		if (poll(NULL, 0, 1000) != 0) error = errno;
		break;
	case CONDITION:
		pthread_mutex_lock(&mutex);
		while (!condition_met)
			if ((error = pthread_cond_wait(&condition, &mutex)) != 0) break;
		pthread_mutex_unlock(&mutex);
		break;
	case CONDITION_TIME: {
		pthread_mutex_t own = PTHREAD_MUTEX_INITIALIZER;
		pthread_cond_t never = PTHREAD_COND_INITIALIZER;
		struct timeval time;
		gettimeofday(&time, NULL);
		struct timespec end = { time.tv_sec + 1, time.tv_usec * 1000 };
		pthread_mutex_lock(&own);
		while ((error = pthread_cond_timedwait(&never, &own, &end)) == 0)
			;
		if (error == ETIMEDOUT) error = 0;
		break;
	}
	case MUTEX:
		error = pthread_mutex_lock(&held);
		break;
	case SEMAPHORE:
		error = semaphore_wait(mach_semaphore);
		break;
	case SEMAPHORE_TIME: {
		semaphore_t never;
		semaphore_create(mach_task_self(), &never, SYNC_POLICY_FIFO, 0);
		error = semaphore_timedwait(never, (mach_timespec_t){ 1, 0 });
		if (error == KERN_OPERATION_TIMED_OUT) error = 0;
		break;
	}
	case MESSAGE: {
		struct message message;
		error = mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_INTERRUPT, 0, sizeof(message), message_port, 0, 0);
		break;
	}
	case MESSAGE_TIME: {
		struct message message;
		mach_port_t never;
		mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &never);
		error = mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_INTERRUPT | MACH_RCV_TIMEOUT, 0, sizeof(message),
		    never, 1000, 0);
		if (error == MACH_RCV_TIMED_OUT) error = 0;
		break;
	}
	case NAMED_SEMAPHORE:
		if (sem_wait(named_semaphore) != 0) error = errno;
		break;
	}
	shared->error[kind] = error;
	shared->count[kind]++;
	shared->woken[kind] = 1;
	shared->done++;
	return NULL;
}

static void waiters(void)
{
	pthread_t thread;
	char byte;
	pthread_mutex_lock(&held);
	semaphore_create(mach_task_self(), &mach_semaphore, SYNC_POLICY_FIFO, 0);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &message_port);
	mach_port_insert_right(mach_task_self(), message_port, message_port, MACH_MSG_TYPE_MAKE_SEND);
	for (intptr_t i = 0; i < WAITERS; i++)
		pthread_create(&thread, NULL, waiter, (void *)i);
	// The parent answers the descriptors, this thread everything that only this program can reach.
	read(shared->pipes[SLOTS - 1][0], &byte, 1);
	pthread_mutex_lock(&mutex);
	condition_met = true;
	pthread_cond_broadcast(&condition);
	pthread_mutex_unlock(&mutex);
	pthread_mutex_unlock(&held);
	semaphore_signal(mach_semaphore);
	struct message message = { { MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof(mach_msg_header_t), message_port } };
	mach_msg(&message.header, MACH_SEND_MSG, sizeof(mach_msg_header_t), 0, 0, 0, 0);
	for (;;)
		pause();
}

// times: how often the waiting program is suspended before its events happen
static void test_waiting(int times)
{
	int pipes[SLOTS][2];
	char name[32];
	memset(pipes, -1, sizeof(pipes));
	for (int i = READ; i <= KEVENT; i++)
		pipe(pipes[i]);
	pipe(pipes[SLOTS - 1]);
	socketpair(AF_UNIX, SOCK_STREAM, 0, pipes[RECV]);
	struct sockaddr_in listener = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t length = sizeof(listener);
	pipes[ACCEPT][0] = socket(AF_INET, SOCK_STREAM, 0);
	bind(pipes[ACCEPT][0], (struct sockaddr *)&listener, length);
	listen(pipes[ACCEPT][0], 1);
	getsockname(pipes[ACCEPT][0], (struct sockaddr *)&listener, &length);
	snprintf(name, sizeof(name), "/pid-suspend-%d", getpid());
	named_semaphore = sem_open(name, O_CREAT, 0600, 0);
	sem_unlink(name);

	memset(shared, 0, sizeof(*shared));
	memcpy(shared->pipes, pipes, sizeof(pipes));
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) {
		waiters();
		_exit(0);
	}
	wait_until(&shared->ready, WAITERS, 5000);
	nap(100);
	int errors = 0;
	for (int i = 1; i < times; i++) {
		errors += suspend_error(pid) != 0;
		errors += resume_error(pid) != 0;
		if (i % 4 == 0) nap(1);
	}
	check(errors == 0, "a waiting program can be suspended and resumed %d times", times - 1);
	check(suspend_error(pid) == 0, "a waiting program can be suspended");
	nap(50);
	int before = shared->done;
	for (int i = READ; i <= KEVENT; i++)
		write(pipes[i][1], "x", 1);
	write(pipes[RECV][1], "x", 1);
	write(pipes[SLOTS - 1][1], "x", 1);
	int client = socket(AF_INET, SOCK_STREAM, 0);
	connect(client, (struct sockaddr *)&listener, sizeof(listener));
	sem_post(named_semaphore);
	nap(1300);
	check(shared->done == before, "no wait of a suspended program ends (%d did)", shared->done - before);
	check(resume_error(pid) == 0, "a waiting program can be resumed");
	wait_until(&shared->done, WAITERS, 4000);
	for (int i = 0; i < WAITERS; i++)
		check(shared->woken[i] && shared->error[i] == 0, "%s goes on after the suspension%s (error %d)", waiter_names[i],
		    shared->woken[i] ? "" : ", but it still waits", shared->error[i]);
	finish(pid);
	close(client);
	for (int i = 0; i < SLOTS; i++)
		for (int j = 0; j < 2; j++)
			if (pipes[i][j] >= 0) close(pipes[i][j]);
	sem_close(named_semaphore);
}

// ---- threads that come and go ----

static void *count_once(void *slot)
{
	shared->count[(intptr_t)slot]++;
	return NULL;
}

static void *creator(void *slot)
{
	for (;;) {
		pthread_t thread;
		if (pthread_create(&thread, NULL, count_once, slot) != 0) {
			shared->errors++;
			continue;
		}
		pthread_join(thread, NULL);
	}
}

static void creators(void)
{
	pthread_t thread;
	for (intptr_t i = 1; i < 4; i++)
		pthread_create(&thread, NULL, creator, (void *)i);
	shared->ready = 1;
	creator(NULL);
}

static void test_thread_creation(void)
{
	pid_t pid = start(creators);
	wait_until(&shared->ready, 1, 5000);
	int moved = 0, stuck = 0;
	for (int i = 0; i < 40; i++) {
		usleep(1000 + i * 137);
		if (suspend_error(pid) != 0) { moved = -1; break; }
		nap(30);
		long before = total();
		nap(30);
		moved += total() != before;
		if (resume_error(pid) != 0) { moved = -1; break; }
		stuck += !advances();
	}
	check(moved == 0, "threads created during the suspension do not run (%d of 40 times they did)", moved);
	check(stuck == 0, "a program that creates threads goes on (%d of 40 times it did not)", stuck);
	check(shared->errors == 0, "pthread_create() never fails (%d)", shared->errors);
	finish(pid);
}

// ---- signals ----

static void count_signal(int signal)
{
	(void)signal;
	shared->signals++;
}

static void signalled(void)
{
	signal(SIGUSR1, count_signal);
	signal(SIGCONT, count_signal);
	spinner();
}

static void test_signals(void)
{
	int status;
	pid_t pid = start(signalled);
	wait_until(&shared->ready, 4, 5000);
	pid_suspend(pid);
	nap(50);
	kill(pid, SIGUSR1);
	check(stands_still(), "a signal does not make a suspended program run");
	check(shared->signals == 0, "a suspended program does not run its signal handler");
	check(resume_error(pid) == 0 && wait_until(&shared->signals, 1, 2000), "the handler runs after pid_resume()");
	check(advances(), "the program goes on after the handler");

	pid_suspend(pid);
	kill(pid, SIGCONT);
	check(stands_still(), "SIGCONT does not resume a suspended program");
	check(resume_error(pid) == 0 && advances(), "pid_resume() does");

	kill(pid, SIGSTOP);
	check(waitpid(pid, &status, WUNTRACED) == pid && WIFSTOPPED(status), "SIGSTOP stops the program");
	double begin = now();
	check(suspend_error(pid) == 0 && now() - begin < 1, "a stopped program can be suspended");
	kill(pid, SIGCONT);
	check(stands_still(), "it does not run after SIGCONT, because it is still suspended");
	check(resume_error(pid) == 0 && advances(), "it runs after both");

	pid_suspend(pid);
	kill(pid, SIGSTOP);
	nap(50);
	check(resume_error(pid) == 0 && stands_still(), "a suspended program that got SIGSTOP stays stopped after pid_resume()");
	kill(pid, SIGCONT);
	check(advances(), "it runs after SIGCONT");

	pid_suspend(pid);
	kill(pid, SIGTERM);
	nap(200);
	check(waitpid(pid, &status, WNOHANG) == 0, "SIGTERM waits for the end of the suspension");
	pid_resume(pid);
	status = reap(pid);
	check(status != -1 && WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM, "it then ends the program");
}

// ---- Mach suspensions and other tasks ----

static int suspend_count(task_t task)
{
	struct mach_task_basic_info info;
	mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
	return task_info(task, MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) == KERN_SUCCESS ? info.suspend_count : -1;
}

static void test_task(void)
{
	task_t task;
	pid_t pid = start(spinner);
	wait_until(&shared->ready, 4, 5000);
	if (task_for_pid(mach_task_self(), pid, &task) != KERN_SUCCESS) {
		printf("SKIP: the checks with task_suspend() need task_for_pid()\n");
		finish(pid);
		return;
	}
	pid_suspend(pid);
	check(suspend_count(task) == 1, "task_info() counts pid_suspend()");
	check(task_resume(task) == KERN_FAILURE, "task_resume() does not undo pid_suspend()");
	check(stands_still(), "the program is still suspended");
	check(task_suspend(task) == KERN_SUCCESS && suspend_count(task) == 2, "task_suspend() adds to pid_suspend()");
	check(resume_error(pid) == 0 && stands_still(), "pid_resume() does not undo task_suspend()");
	check(task_resume(task) == KERN_SUCCESS && advances(), "the program runs after both");
	check(resume_error(pid) == EPERM, "pid_resume() after task_suspend() alone fails");

	pid_suspend(pid);
	nap(50);
	double begin = now();
	vm_address_t address = 0;
	int value = 42, copy = 0;
	vm_size_t size = 0;
	kern_return_t error = vm_allocate(task, &address, 65536, VM_FLAGS_ANYWHERE);
	check(error == KERN_SUCCESS, "vm_allocate() works in a suspended program (%d)", error);
	error = vm_write(task, address, (vm_offset_t)&value, sizeof(value));
	if (error == KERN_SUCCESS)
		error = vm_read_overwrite(task, address, sizeof(copy), (vm_address_t)&copy, &size);
	check(error == KERN_SUCCESS && copy == 42, "its memory can be written and read (%d)", error);
	check(vm_deallocate(task, address, 65536) == KERN_SUCCESS && now() - begin < 2, "its memory can be released");
	thread_act_array_t threads;
	mach_msg_type_number_t count = 0;
	check(task_threads(task, &threads, &count) == KERN_SUCCESS && count == 4, "its threads can be listed (%d)", count);
	int stopped = 0;
	for (unsigned i = 0; i < count; i++) {
		struct thread_basic_info info;
		mach_msg_type_number_t length = THREAD_BASIC_INFO_COUNT;
		if (thread_info(threads[i], THREAD_BASIC_INFO, (thread_info_t)&info, &length) == KERN_SUCCESS)
			stopped += info.run_state == TH_STATE_STOPPED;
	}
	check(stopped == 4, "its threads are reported as stopped (%d of 4)", stopped);
	check(stands_still(), "none of this made it run");
	check(resume_error(pid) == 0 && advances(), "it goes on afterwards");
	finish(pid);
}

static mach_port_t service;

static void *serve(void *unused)
{
	(void)unused;
	for (;;) {
		struct { mach_msg_header_t header; char space[256]; } message;
		if (mach_msg(&message.header, MACH_RCV_MSG, 0, sizeof(message), service, 0, 0) != KERN_SUCCESS)
			continue;
		message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(message.header.msgh_bits), 0);
		message.header.msgh_local_port = 0;
		message.header.msgh_size = sizeof(mach_msg_header_t);
		if (mach_msg(&message.header, MACH_SEND_MSG, sizeof(mach_msg_header_t), 0, 0, 0, 0) != KERN_SUCCESS)
			shared->errors++;
		shared->count[8]++;
	}
}

static kern_return_t ask(mach_port_t to, mach_port_t reply, int milliseconds)
{
	struct message message = { { MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
		sizeof(mach_msg_header_t), to, reply } };
	return mach_msg(&message.header, MACH_SEND_MSG | MACH_RCV_MSG | (milliseconds ? MACH_RCV_TIMEOUT : 0),
	    sizeof(mach_msg_header_t), sizeof(message), reply, milliseconds, 0);
}

// Every thread is nearly always in the middle of a call to the kernel.
static void *busy(void *slot)
{
	intptr_t kind = (intptr_t)slot;
	mach_port_t reply;
	semaphore_t semaphore;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply);
	semaphore_create(mach_task_self(), &semaphore, SYNC_POLICY_FIFO, 0);
	shared->ready++;
	for (;; shared->count[kind]++) {
		int error = 0;
		switch (kind % 4) {
		case 0: error = ask(service, reply, 0); break;
		case 1: error = semaphore_timedwait(semaphore, (mach_timespec_t){ 0, 200000 }) != KERN_OPERATION_TIMED_OUT; break;
		case 2: {
			vm_address_t address = 0;
			error = vm_allocate(mach_task_self(), &address, 16384, VM_FLAGS_ANYWHERE);
			if (!error) { *(char *)address = 1; error = vm_deallocate(mach_task_self(), address, 16384); }
			break;
		}
		case 3: {
			struct timespec time = { 0, 100000 };
			error = nanosleep(&time, NULL) != 0;
			break;
		}
		}
		if (error) {
			shared->errors++;
			shared->error[kind] = error;
		}
	}
}

static void busy_program(void)
{
	pthread_t thread;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &service);
	mach_port_insert_right(mach_task_self(), service, service, MACH_MSG_TYPE_MAKE_SEND);
	pthread_create(&thread, NULL, serve, NULL);
	for (intptr_t i = 1; i < 8; i++)
		pthread_create(&thread, NULL, busy, (void *)i);
	busy(NULL);
}

static void test_busy(void)
{
	pid_t pid = start(busy_program);
	wait_until(&shared->ready, 8, 5000);
	int errors = 0, ran = 0;
	for (int i = 0; i < 400; i++) {
		errors += suspend_error(pid) != 0;
		if (i % 20 == 0) {
			nap(30);
			long before = total();
			nap(30);
			ran += total() != before;
		} else if (i % 3 == 0) {
			usleep(i * 10);
		}
		errors += resume_error(pid) != 0;
		usleep(i % 7 * 300);
	}
	check(errors == 0, "a busy program can be suspended and resumed 400 times (%d errors)", errors);
	check(ran == 0, "it never runs while it is suspended (%d of 20)", ran);
	int still = 0;
	for (int i = 0; i < 9; i++) {
		long before = shared->count[i];
		for (int j = 0; j < 400 && shared->count[i] == before; j++)
			nap(5);
		still += shared->count[i] == before;
	}
	check(still == 0, "all its threads go on (%d do not)", still);
	check(shared->errors == 0, "none of its calls fails (%d; by kind %d %d %d %d)", shared->errors, shared->error[0],
	    shared->error[1], shared->error[2], shared->error[3]);
	finish(pid);
}

// A program that waits for the answer of a suspended one gets it later, and nobody else is held up.
static void test_client(void)
{
	mach_port_t old = MACH_PORT_NULL, meeting, reply;
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &meeting);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply);
	mach_port_insert_right(mach_task_self(), meeting, meeting, MACH_MSG_TYPE_MAKE_SEND);
	task_get_bootstrap_port(mach_task_self(), &old);
	task_set_bootstrap_port(mach_task_self(), meeting);
	memset(shared, 0, sizeof(*shared));
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) {
		mach_port_t parent;
		task_get_bootstrap_port(mach_task_self(), &parent);
		mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &service);
		struct message hello = { { MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND),
			sizeof(mach_msg_header_t), parent, service } };
		mach_msg(&hello.header, MACH_SEND_MSG, sizeof(mach_msg_header_t), 0, 0, 0, 0);
		serve(NULL);
	}
	task_set_bootstrap_port(mach_task_self(), old);
	struct message hello = { 0 };
	kern_return_t error = mach_msg(&hello.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(hello), meeting, 5000, 0);
	mach_port_t child = hello.header.msgh_remote_port;
	check(error == KERN_SUCCESS && ask(child, reply, 2000) == KERN_SUCCESS, "a program answers messages");
	pid_suspend(pid);
	nap(50);
	check(ask(child, reply, 300) == MACH_RCV_TIMED_OUT, "a suspended one does not");
	pid_t other = fork();
	if (other == 0) {
		double begin = now();
		for (int i = 0; i < 200; i++) {
			vm_address_t address = 0;
			vm_allocate(mach_task_self(), &address, 16384, VM_FLAGS_ANYWHERE);
			vm_deallocate(mach_task_self(), address, 16384);
		}
		_exit(now() - begin < 2 ? 0 : 1);
	}
	check(reap(other) == 0, "other programs are not held up");
	pid_resume(pid);
	check(ask(child, reply, 2000) == KERN_SUCCESS, "it answers after pid_resume()");
	finish(pid);
}

static void suspend_itself(void)
{
	pthread_t thread;
	pthread_create(&thread, NULL, spin, NULL);
	wait_until(&shared->ready, 1, 5000);
	shared->go = 1;
	shared->result = pid_suspend(getpid()) == 0 ? 1 : -errno;
	shared->done = 1;
	for (;;)
		pause();
}

static pid_t victim;

static void suspend_victim(void)
{
	shared->result = pid_suspend(victim) == 0 ? 1 : -errno;
}

static void test_suspender(void)
{
	pid_t pid = start(suspend_itself);
	wait_until(&shared->go, 1, 5000);
	check(stands_still(), "a program can suspend itself");
	check(resume_error(pid) == 0 && wait_until(&shared->done, 1, 2000) && shared->result == 1, "its call then succeeds (%d)",
	    shared->result);
	finish(pid);

	victim = start(spinner);
	wait_until(&shared->ready, 4, 5000);
	fflush(stdout);
	pid = fork();
	if (pid == 0) {
		suspend_victim();
		_exit(0);
	}
	reap(pid);
	check(shared->result == 1 && stands_still(), "a program stays suspended after its suspender has ended");
	check(resume_error(victim) == 0 && advances(), "any other program may resume it");
	finish(victim);
}

static void test_permission(void)
{
	if (geteuid() != 0) {
		printf("SKIP: the checks with other users need root\n");
		return;
	}
	pid_t pid = start(spinner);
	wait_until(&shared->ready, 4, 5000);
	fflush(stdout);
	pid_t other = fork();
	if (other == 0) {
		setgid(20);
		setuid(501);
		shared->result = suspend_error(pid);
		shared->done = resume_error(pid);
		_exit(0);
	}
	reap(other);
	check(shared->result == EPERM, "another user may not suspend a program (%d)", shared->result);
	check(shared->done == EPERM, "nor resume it (%d)", shared->done);
	check(advances(), "it still runs");
	finish(pid);

	// Both have the identity of the user, but the target changed its own on the way there.
	fflush(stdout);
	memset(shared, 0, sizeof(*shared));
	pid = fork();
	if (pid == 0) {
		setgid(20);
		setuid(501);
		spinner();
	}
	wait_until(&shared->ready, 4, 5000);
	other = fork();
	if (other == 0) {
		setgid(20);
		setuid(501);
		shared->result = suspend_error(pid);
		_exit(0);
	}
	reap(other);
	check(shared->result == EPERM, "a program that changed its user may only be suspended by root (%d)", shared->result);
	check(suspend_error(pid) == 0 && stands_still(), "root may suspend it");
	pid_resume(pid);
	finish(pid);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0);
	struct { const char *name; void (*run)(void); } tests[] = {
		{ "errors", test_errors }, { "spinning", test_spinning }, { "creation", test_thread_creation },
		{ "signals", test_signals }, { "task", test_task }, { "busy", test_busy }, { "client", test_client },
		{ "suspender", test_suspender }, { "permission", test_permission },
	};
	for (unsigned i = 0; i < sizeof(tests) / sizeof(*tests); i++)
		if (argc < 2 || strcmp(argv[1], tests[i].name) == 0)
			tests[i].run();
	if (argc < 2 || strcmp(argv[1], "waiting") == 0) {
		test_waiting(1);
		test_waiting(100);
	}
	printf("failures %d\n", failures);
	return failures != 0;
}
