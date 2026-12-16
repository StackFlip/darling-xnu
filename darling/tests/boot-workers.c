// Native driver for the production scheduler and packed message adapter.
#ifdef NATIVE_DRIVER
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <stdatomic.h>
#include <unistd.h>

static _Atomic int denied, wrong_creator;
static int check_creator, initial_nice;
long linux_syscall(long a,long b,long c,long d,long e,long f,int nr)
{
	long rc = syscall(nr,a,b,c,d,e,f);
	if (nr == SYS_setpriority && rc == -1 && errno == EACCES) ++denied;
	return rc == -1 ? -errno : rc;
}
int __darling_fast_getpid(void) { return getpid(); }
int xsim_workqueue_pthread_create(void *t,void *(*start)(void *),void *arg)
{
	// In the mixed test every new thread, including the stall check,
	// must be created at base nice. Catch a misplaced stall check even
	// if its own attempts to spawn workers would be delegated again.
	if (check_creator && getpriority(PRIO_PROCESS,0) != initial_nice) ++wrong_creator;
	return pthread_create(t,NULL,start,arg);
}
void _simple_dprintf(int fd,const char *fmt,...) { fputs(fmt,stderr); }
void _pthread_setspecific_static(unsigned long key,const void *value) {}
unsigned _pthread_qos_class_decode(unsigned long priority,int *relative,unsigned long *flags)
{
	*flags = priority & 0xff000000;
	*relative = 0;
	return priority & 255;
}
extern int test_workers(void);
extern int test_admission(void);
int main(void)
{
	pid_t child = fork();
	if (!child) {
		alarm(5);
		if (!geteuid() && setuid(1000)) _exit(1);
		initial_nice = getpriority(PRIO_PROCESS,0);
		check_creator = 1;
		int line = test_admission();
		if (line || denied || wrong_creator)
			fprintf(stderr,"admission failure at line %d, EACCES %d, wrong creator %d\n",line,denied,wrong_creator);
		_exit(line || denied || wrong_creator);
	}
	int status;
	if (child < 0 || waitpid(child,&status,0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
	alarm(10);
	int line = test_workers();
	if (line) fprintf(stderr,"boot-workers.c failure at line %d\n",line);
	return !!line;
}
#else
#include "../src/libsystem_kernel/emulation/xsim/workqueue.c"
#include "../src/libsystem_kernel/emulation/xsim/mach_msg2.c"
#define CHECK(c) do { if (!(c)) return __LINE__; } while (0)

static _Atomic int entered, release, urgent, finished;
static void callback(unsigned long priority)
{
	if (priority & 0x80000000UL || priority == 0x02000000UL) ++urgent;
	else ++entered;
	while (!release) {
		struct timespec delay={0,100000};
		xsim_sys_linux_nanosleep(&delay,0);
	}
	++finished;
}

static void idle(void)
{
	for (;;) {
		lock();
		int done = !constrained_busy && !constrained_waking && !checking_stall;
		unlock();
		if (done) return;
	}
}

static _Atomic int admission_error;
static struct xsim_local_sem started, completed;

static void mixed_callback(unsigned long priority)
{
	int nice = 20 - (int)xsim_syscall(__NR_getpriority,0,0,0,0,0,0);
	if (priority == 5) {
		if (nice != 19) admission_error = __LINE__;
		// The first request needs a fresh worker. The second needs a stall
		// check because both constrained slots are still held.
		for (int i=0; i<2; ++i) {
			if (xsim_pthread_workqueue_addthreads(1,0x15) || xsim_local_sem_wait(&started,1)) {
				admission_error = __LINE__;
				break;
			}
		}
		release = 1;
	} else {
		if (priority != 0x15 || nice != base_nice) admission_error = __LINE__;
		xsim_local_sem_post(&started);
		while (!release) {
			struct timespec delay={0,100000};
			xsim_sys_linux_nanosleep(&delay,0);
		}
		++finished;
	}
	xsim_local_sem_post(&completed);
}

int test_admission(void)
{
	base_nice = 20 - (int)xsim_syscall(__NR_getpriority,0,0,0,0,0,0);
	CHECK(base_nice >= 0 && base_nice < 19);
	cpu_target = 2;
	configuration.worker_callback = mixed_callback;
	CHECK(!start_admission_helper());
	ready = 1;
	CHECK(!xsim_pthread_workqueue_addthreads(1,5));
	for (int i=0; i<3; ++i) {
		CHECK(!xsim_local_sem_wait(&completed,2));
		if (admission_error) return admission_error;
	}
	idle();
	CHECK(finished == 2);
	return 0;
}

static unsigned calls;
int mach_msg_overwrite_trap(void *p,uint32_t flags,uint32_t size,uint32_t rsize,
                            uint32_t port,uint32_t timeout,uint32_t priority,void *dst,uint32_t limit)
{
	struct xsim_mach_header *h=p;
	++calls;
	return h->id!=42 || h->remote!=11 || h->size!=size ||
		((h->bits&COMPLEX) && *(uint32_t*)(h+1)!=7);
}
int xsim_mach_msg_aux_transport(void *p,uint32_t a,uint32_t b,uint32_t c,uint32_t d,
	uint32_t e,uint32_t f,void *g,void *h,uint32_t i,void *j,uint32_t k) { return -1; }

int test_workers(void)
{
	uint32_t msg[28]={0};
	CHECK(!mach_msg2_internal(msg,1,24ULL<<32,11,42ULL<<32,0,0,0));
	CHECK(!mach_msg2_internal(msg,1,(112ULL<<32)|COMPLEX,11,42ULL<<32,7,0,0));
	CHECK(mach_msg2_internal((void*)1,1,32ULL<<32,11,0,0,0,0)==INVALID_SEND_DATA);
	CHECK(mach_msg2_internal((void*)1,1,(40ULL<<32)|COMPLEX,11,0,1,0,0)==INVALID_SEND_DATA);
	CHECK(calls==2);
	cpu_target=1;
	configuration.worker_callback=callback;
	ready=1;
	release=1;
	CHECK(!xsim_pthread_workqueue_addthreads(1,0x15));
	idle();
	CHECK(!xsim_pthread_workqueue_add_cooperativethreads(1,0x19));
	idle();
	CHECK(active_workers==1 && finished==2);
	entered=finished=release=0;
	CHECK(!xsim_pthread_workqueue_addthreads(65,0x15));
	CHECK(!xsim_pthread_workqueue_addthreads(1,0x80000021UL));
	CHECK(!xsim_pthread_workqueue_addthreads(1,0x02000000UL));
	while (urgent!=2 || entered<64) {}
	lock();
	int bounded=constrained_busy==64 && !constrained_waking && buckets[0].pending==1;
	unlock();
	CHECK(bounded);
	release=1;
	while (finished!=67) {}
	idle();
	CHECK(entered==65);
	return 0;
}
#endif
