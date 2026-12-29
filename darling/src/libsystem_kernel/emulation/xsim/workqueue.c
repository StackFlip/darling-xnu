/* Linux worker scheduling and a default workqueue kqueue over Darling's real
 * kevent64 backend. Ordinary Darwin pthreads retain their actual Mach identity;
 * Linux nice levels apply maintenance/background CPU scheduling. The optional
 * named-workloop module owns its callback engine; cooperative requests
 * (WQOPS_QUEUE_REQTHREADS2 / _pthread_workqueue_add_cooperativethreads) dispatch
 * through constrained worker buckets preserving _PTHREAD_PRIORITY_COOPERATIVE_FLAG
 * (0x08000000UL), per XNU bsd/pthread/priority_private.h:160 and
 * bsd/pthread/pthread_workqueue.c:2914-2954,3744-3750. */
#include "workqueue.h"
#include "local_mutex.h"
#include "workloop_event_wait.h"
#include "worker_signals.h"
#include "xsim-credentials.h"
#include "xsim_linux_compat.h"
#ifdef XSIM_WORKLOOP_ENABLE_FEATURES
#include "workloop.h"
#endif
#include <stdatomic.h>
extern int *__error(void);
extern void *malloc(size_t);
extern void free(void *);
extern uint32_t mach_task_self_;
extern int semaphore_create(uint32_t,uint32_t *,int,int);
extern int semaphore_wait(uint32_t);
extern int semaphore_signal(uint32_t);
extern int semaphore_destroy(uint32_t,uint32_t);
#ifndef _PTHREAD_T
typedef struct _opaque_pthread_t *pthread_t;
#endif
extern int pthread_create(pthread_t *,const void *,void *(*)(void *),void *);
extern int pthread_detach(pthread_t);
extern void _pthread_setspecific_static(unsigned long,const void *);
extern unsigned int _pthread_qos_class_decode(unsigned long,int *,unsigned long *);
struct timespec { long sec,nsec; };
struct event64 { uint64_t ident;int16_t filter;uint16_t flags;uint32_t fflags;int64_t data;uint64_t udata,ext[2]; };
extern int __darling_kqueue_internal(void);
extern int kevent64_impl(int,const struct event64 *,int,struct event64 *,int,unsigned int,const struct timespec *);
/* The event detail carries the note's QoS and, for a received Mach message, its
 * QoS and auxiliary length, which event64 cannot represent. Messages are
 * received into the data area, whose remaining size is updated. */
extern int kevent64_qos_data_impl(int,const struct event64 *,int,struct event64 *,int,unsigned int,
                                  const struct timespec *,const struct xsim_kevent_qos *,
                                  struct xsim_kevent_qos *,void *,size_t *);
extern int kqueue_close(int);
extern void kqueue_closed_fd(int);
extern int xsim_kqueue_owns_fd(int);
extern int kevent64(int,const struct event64 *,int,struct event64 *,int,unsigned int,const struct timespec *);
static int descriptor_kevent64(int fd,const struct event64 *changes,int nchanges,
                              struct event64 *events,int nevents,unsigned int flags,
                              const struct timespec *timeout)
{
    return kevent64(fd,changes,nchanges,events,nevents,flags,timeout);
}
#define kevent64 kevent64_impl
#define close kqueue_close
extern void _simple_dprintf(int,const char *,...);
extern char *getenv(const char *);
static int trace_enabled(void)
{
    const char *value=getenv("XSIM_WORKQUEUE_TRACE");
    return value && value[0]=='1' && !value[1];
}
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
static int event_wait_log_enabled(void)
{
    const char *counter_dir=getenv("XSIM_WORKLOOP_COUNTER_DIR");
    if(counter_dir && counter_dir[0])return 1;
    const char *workloop_trace=getenv("XSIM_WORKLOOP_TRACE");
    if(workloop_trace && workloop_trace[0]=='1' && !workloop_trace[1])return 1;
    return trace_enabled();
}
#endif
enum { MAX_WORKERS=512,MAX_CONSTRAINED=64,BUCKETS=32,EVENTS=32,WORKQ=0x20,IMMEDIATE=1,ERROR_EVENTS=2,UDATA_SPECIFIC=0x100,EVENT_DATA=32768 };
struct xsim_local_sem {
    _Atomic uint32_t count;
    _Atomic uint32_t waiters;
};
static uint64_t local_mono_ns(void) {
    struct timespec t = {0, 0};
    xsim_syscall(__NR_clock_gettime, 1, &t, 0, 0, 0, 0);
    return (uint64_t)t.sec * 1000000000ULL + (uint64_t)t.nsec;
}
static void xsim_local_sem_post(struct xsim_local_sem *s) {
    atomic_fetch_add_explicit(&s->count, 1u, memory_order_seq_cst);
    if (atomic_load_explicit(&s->waiters, memory_order_seq_cst) > 0u) {
        int r = (int)xsim_syscall(__NR_futex, &s->count, 129, 1, 0, 0, 0);
        if (r < 0) __builtin_trap();
    }
}
static int xsim_local_sem_wait(struct xsim_local_sem *s, uint64_t timeout_secs) {
    uint32_t c = atomic_load_explicit(&s->count, memory_order_acquire);
    while (c > 0u) {
        if (atomic_compare_exchange_weak_explicit(&s->count, &c, c - 1u,
                memory_order_acquire, memory_order_relaxed))
            return 0;
    }
    uint64_t deadline_ns = timeout_secs ? (local_mono_ns() + timeout_secs * 1000000000ULL) : 0ULL;
    atomic_fetch_add_explicit(&s->waiters, 1u, memory_order_seq_cst);
    int rc = 0;
    for (;;) {
        c = atomic_load_explicit(&s->count, memory_order_seq_cst);
        if (c > 0u) {
            if (atomic_compare_exchange_weak_explicit(&s->count, &c, c - 1u,
                    memory_order_acquire, memory_order_relaxed)) {
                rc = 0;
                break;
            }
            continue;
        }
        struct timespec ts;
        struct timespec *tsp = 0;
        if (timeout_secs) {
            uint64_t now_ns = local_mono_ns();
            if (now_ns >= deadline_ns) { rc = 49; break; }
            uint64_t rem = deadline_ns - now_ns;
            ts.sec = (long)(rem / 1000000000ULL);
            ts.nsec = (long)(rem % 1000000000ULL);
            tsp = &ts;
        }
        uint64_t wait_start_ns = timeout_secs ? local_mono_ns() : 0ULL;
        int r = (int)xsim_syscall(__NR_futex, &s->count, 128, 0, tsp, 0, 0);
        if (r == -110) {
            if (timeout_secs) {
                uint64_t elapsed_ns = local_mono_ns() - wait_start_ns;
                if (elapsed_ns > timeout_secs * 1000000000ULL + 500000000ULL) {
                    deadline_ns = local_mono_ns() + timeout_secs * 1000000000ULL;
                    continue;
                }
            }
            c = atomic_load_explicit(&s->count, memory_order_acquire);
            while (c > 0u) {
                if (atomic_compare_exchange_weak_explicit(&s->count, &c, c - 1u,
                        memory_order_acquire, memory_order_relaxed)) {
                    atomic_fetch_sub_explicit(&s->waiters, 1u, memory_order_relaxed);
                    return 0;
                }
            }
            rc = 49;
            break;
        }
        if (r != 0 && r != -4 && r != -11) __builtin_trap();
    }
    atomic_fetch_sub_explicit(&s->waiters, 1u, memory_order_relaxed);
    return rc;
}
// Priorities with the same Linux nice level share sleepers. Moving a worker
// to a lower nice value later would require privileges, so keep pools separate.
struct bucket {
    unsigned long priority;
    int active,nice;
    unsigned int pending,waking,manager_target;
    struct bucket *pool;
    struct xsim_local_sem wake;
    unsigned int workers,busy,reserved,cursor;
    uint64_t last_retire_ns;
};
struct worker_start { struct bucket *bucket;struct xsim_local_sem ready;_Atomic int error; };
static struct bucket buckets[BUCKETS];
static struct xsim_workqueue_config configuration;
static xsim_local_mutex state_lock=XSIM_LOCAL_MUTEX_INIT;
static _Atomic int ready;
static int default_queue=-1;
static unsigned int active_workers;
static unsigned int constrained_busy,constrained_waking;
static unsigned int cpu_target=MAX_CONSTRAINED;
static uint64_t completions;
static int checking_stall,stalled;
static _Atomic int spawn_needed;
static struct xsim_local_sem admission_wake;

static int constrained_priority(unsigned long priority)
{
    return !(priority&0x80000000UL) && priority!=0x02000000UL;
}

static unsigned int cpu_count(void)
{
    unsigned char mask[1024]={0};
    long bytes=xsim_syscall(__NR_sched_getaffinity,0,sizeof(mask),mask,0,0,0);
    unsigned int count=0;
    for(long i=0;i<bytes && i<(long)sizeof(mask);i++)
        for(unsigned int bits=mask[i];bits;bits&=bits-1)++count;
    return count && count<MAX_CONSTRAINED ? count : MAX_CONSTRAINED;
}
static int schedule_pending(void);
static int base_nice;
/* The event64 engine owns readiness. This list retains the QoS field that
 * event64 cannot represent, only after a successful backend change. */
struct event_request { struct event_request *next;uint64_t ident,udata;int16_t filter;uint16_t specific;int qos; uint16_t last_flags; uint64_t changed_ns; };
static struct event_request *event_requests;
/* Experimental: round-10 original launchd bootstrap did not reach the UI.
 * Leave this build switch disabled pending spawn-path and fairness qualification.
 * Private serialization: this object is never returned to Apple code or IPC.
 * Register after named-loop handlers, so prepare takes event before loop locks.
 * Parent keeps its lock; child drops the copied lock (no other threads survive).
 * Inherited default-queue descriptors still follow the engine's fork policy. */
#if defined(XSIM_WORKQUEUE_LOCAL_EVENT_LOCK) || defined(XSIM_WORKQUEUE_EVENT_WAIT)
static xsim_local_mutex event_mutex=XSIM_LOCAL_MUTEX_INIT;
static int event_lock;
static void event_enter(void) { xsim_local_lock(&event_mutex); }
static void event_leave(void) { xsim_local_unlock(&event_mutex); }
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
static struct xsim_event_wait event_wait={-1,-1};
static unsigned long unannounced_work,identical_deliveries;
static uint64_t event_now(void) {
    struct timespec t={0};
    xsim_syscall(__NR_clock_gettime,1,&t,0,0,0,0);
    return (uint64_t)t.sec*1000000000ULL+t.nsec;
}
static void event_wake(void) { if(event_lock && xsim_event_post(&event_wait))__builtin_trap(); }
#else
/* XNU sync_sema.c returns KERN_ABORTED (14) when a signal interrupts a wait;
 * retry just like workloop_handoff.h:xsim_handoff_wait. */
static int wait_semaphore(uint32_t sem)
{
    int kr;
    do { kr = semaphore_wait(sem); } while (kr == 14);
    return kr;
}
static void event_wake(void) {}
#endif
void xsim_workqueue_fork_prepare(void) { if(event_lock)event_enter(); }
void xsim_workqueue_fork_parent(void) { if(event_lock)event_leave(); }
void xsim_workqueue_fork_child(void) {
    xsim_local_reset(&event_mutex);
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
    /* The engine invalidates inherited queues. No manager survives fork.
     * Keep inherited setup published (EBUSY), reject WORKQ use with EBADF;
     * exec creates the child's new queue. Do not destroy parent semaphores. */
    xsim_event_wait_close(&event_wait);default_queue=-1;event_lock=0;
#endif
}
extern int pthread_atfork(void (*)(void),void (*)(void),void (*)(void));
static int event_fork_registered;
static int event_init(void) {
    if(!event_fork_registered) {
        int error=pthread_atfork(xsim_workqueue_fork_prepare,xsim_workqueue_fork_parent,xsim_workqueue_fork_child);
        if(error)return error;
        event_fork_registered=1;
    }
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
    int error=xsim_event_wait_init(&event_wait,default_queue);if(error)return error;
    if(event_wait_log_enabled())
        _simple_dprintf(2,"xsim_workqueue_unannounced_work count=0 initialized=1\n");
#endif
    event_lock=1;return 0;
}
static void event_destroy(void) { event_lock=0;xsim_local_reset(&event_mutex);
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
    xsim_event_wait_close(&event_wait);
#endif
}
#else
/* XNU sync_sema.c returns KERN_ABORTED (14) when a signal interrupts a wait;
 * retry just like workloop_handoff.h:xsim_handoff_wait. */
static int wait_semaphore(uint32_t sem)
{
    int kr;
    do { kr = semaphore_wait(sem); } while (kr == 14);
    return kr;
}
static void event_wake(void) {}
static uint32_t event_lock;
static void event_enter(void) { if(wait_semaphore(event_lock))__builtin_trap(); }
static void event_leave(void) { if(semaphore_signal(event_lock))__builtin_trap(); }
static int event_init(void) { return semaphore_create(mach_task_self_,&event_lock,0,1)?12:0; }
static void event_destroy(void) { if(event_lock)semaphore_destroy(mach_task_self_,event_lock);event_lock=0; }
#endif
/* As in the engine, EV_UDATA_SPECIFIC registrations of one ident are distinct
 * from each other and from a plain one. */
static struct event_request **event_find(uint64_t ident,int16_t filter,uint16_t flags,uint64_t udata)
{
    struct event_request **entry=&event_requests;
    uint16_t specific=flags&UDATA_SPECIFIC;
    while(*entry && ((*entry)->ident!=ident || (*entry)->filter!=filter ||
          (*entry)->specific!=specific || (specific && (*entry)->udata!=udata)))entry=&(*entry)->next;
    return entry;
}
static void lock(void) { xsim_local_lock(&state_lock); }
static void unlock(void) { xsim_local_unlock(&state_lock); }
/* The libkernel close callback removes the descriptor's backend registrations.
 * Serialize that implicit deletion with delivery and the QoS sidecar too. */
void xsim_workqueue_closed_fd(int fd)
{
    /* Legacy libkernel calls this export directly. Backend deletion checks
     * are bookkeeping and must not replace the caller's errno. */
    int *error=__error();
    int saved_error=*error;
    int published=atomic_load_explicit(&ready,memory_order_acquire);
    if(published && event_lock)event_enter();
#ifdef XSIM_WORKLOOP_ENABLE_FEATURES
    xsim_workloop_closed_fd(fd);
#else
    kqueue_closed_fd(fd);
#endif
    if(published && event_lock) {
        for(struct event_request **entry=&event_requests;*entry;) {
            struct event_request *old=*entry;
            if(old->ident==(uint64_t)fd && (old->filter==-1 || old->filter==-2 || old->filter==-4 || old->filter==-13)) {
                *entry=old->next;free(old);
            }else entry=&old->next;
        }
        event_leave();event_wake();
    }
    *error=saved_error;
}
static int priority_nice_mode(unsigned long priority,int cooperative,int *err_out)
{
    /* EVENT_MANAGER selects libdispatch's dedicated manager callback route,
     * without requesting a QoS class. Run a real worker at the process's
     * actual base nice level and preserve this exact priority in TSD/callback.
     * Mixed manager/QoS modes and cooperative event managers remain unsupported. */
    if (priority==0x02000000UL) {
        if (cooperative) { *err_out=45; return -1; }
        *err_out=0; return base_nice;
    }
    unsigned long flags=0;int relative=0;
    unsigned int qos=_pthread_qos_class_decode(priority,&relative,&flags);
    if (cooperative) {
        /* XNU bsd/pthread/pthread_workqueue.c:2952-2954: a request cannot be
         * both overcommit (0x80000000) and cooperative (0x08000000). */
        if (flags&0x80000000UL) { *err_out=22; return -1; }
        if (flags&~(0x08000000UL|0x04000000UL)) { *err_out=45; return -1; }
    } else {
        /* FALLBACK marks libdispatch's default root queue; its encoded QoS is
         * still the actual requested class. Keep that marker in callback/TSD. */
        if (flags&~(0x80000000UL|0x04000000UL)) { *err_out=45; return -1; }
    }
    if (relative>0 || relative < -15) { *err_out=45; return -1; }
    switch(qos) { case 0:case 0x15:case 0x19:case 0x21:*err_out=0;return base_nice;
                 case 0x11:*err_out=0;return base_nice>=18?base_nice:base_nice<17?base_nice+2:18;
                 case 9:*err_out=0;return base_nice>=18?base_nice:base_nice<15?base_nice+4:18;
                 case 5:*err_out=0;return 19;default:*err_out=45;return -1; }
}
static int priority_nice(unsigned long priority)
{
    int err=45;
    return priority_nice_mode(priority,0,&err);
}
// Called under state_lock only when a new thread is needed. Linux children
// inherit the caller's nice value, including calls made inside a callback.
// Return 1 to spawn here, 0 for deferred admission, or a negative errno.
static int can_spawn(int target_nice)
{
    int biased=(int)xsim_syscall(__NR_getpriority,0,0,0,0,0,0);
    if(biased<0)return biased;
    if(20-biased<=target_nice)return 1;
    if(!atomic_exchange_explicit(&spawn_needed,1,memory_order_release)) {
        if(configuration.kevent_callback)event_wake();
        else xsim_local_sem_post(&admission_wake);
    }
    return 0;
}

// Never hold the event lock while taking state_lock or starting workers.
static void admit_deferred(void)
{
    if(!atomic_load_explicit(&spawn_needed,memory_order_acquire))return;
    lock();
    atomic_store_explicit(&spawn_needed,0,memory_order_relaxed);
    int error=schedule_pending();
    unlock();
    if(error)_simple_dprintf(2,"xsim: deferred workqueue admission failed (%d)\n",error);
}

static void *admission_helper(void *unused)
{
    (void)unused;
    set_worker_signal_mask();
    for(;;) {
        if(xsim_local_sem_wait(&admission_wake,0))__builtin_trap();
        admit_deferred();
    }
}

// Without a kevent manager, inherit base_nice from the setup thread.
static int start_admission_helper(void)
{
    pthread_t thread;
    int error=xsim_workqueue_pthread_create(&thread,admission_helper,0);
    if(!error)pthread_detach(thread);
    return error;
}

static void *worker(void *context)
{
    const uint64_t baseline=set_worker_signal_mask();
    struct worker_start *start=context;
    struct bucket *bucket=start->bucket;
    int result=(int)xsim_syscall(__NR_setpriority,0,0,bucket->nice,0,0,0);
    /* Linux setpriority returns EPERM/EACCES/EINVAL/ESRCH with the same
     * numbers in Darwin. Propagate startup failure before accepting work. */
    int error=result<0?-result:0;
    if(error && error!=1 && error!=13 && error!=22 && error!=3)error=45;
    atomic_store_explicit(&start->error,error,memory_order_release);
    xsim_local_sem_post(&start->ready);
    if(error)return 0;
    for (;;) {
        lock();
        int use_timeout = (bucket->priority != 0x02000000UL && bucket->workers > 1);
        uint64_t idle_secs = bucket->workers > 8 ? 1ULL : 3ULL;
        unlock();
        int kr = xsim_local_sem_wait(&bucket->wake, use_timeout ? idle_secs : 0ULL);
        if (kr == 49) {
            uint64_t now_ns = local_mono_ns();
            lock();
            if (!bucket->reserved && bucket->priority != 0x02000000UL &&
                bucket->workers > 1 && bucket->workers > bucket->busy + bucket->reserved &&
                (bucket->last_retire_ns == 0 || now_ns < bucket->last_retire_ns ||
                 (now_ns - bucket->last_retire_ns) >= 100000000ULL)) {
                bucket->last_retire_ns = now_ns;
                --bucket->workers;
                --active_workers;
                // A different nice pool may have been waiting at the global cap.
                int error=schedule_pending();
                unlock();
                if(error)_simple_dprintf(2,"xsim: worker retirement admission failed (%d)\n",error);
                return 0;
            }
            unlock();
            continue;
        }
        if (kr) { _simple_dprintf(2,"xsim: real workqueue semaphore failed\n");__builtin_trap(); }
        lock();
        // Consume exactly one reservation from this pool. Give urgent
        // requests first choice even when all existing workers were asleep.
        struct bucket *job=0;
        for(unsigned i=0;i<BUCKETS;i++) {
            struct bucket *candidate=&buckets[(bucket->cursor+i)%BUCKETS];
            if(candidate->pool!=bucket || !candidate->waking)continue;
            if(!job || !constrained_priority(candidate->priority))job=candidate;
            if(!constrained_priority(job->priority))break;
        }
        if(!job)__builtin_trap();
        bucket->cursor=(unsigned)(job-buckets+1)%BUCKETS;
        --bucket->reserved;
        --job->waking;
        --job->pending;
        ++bucket->busy;
        unsigned long priority=job->priority;
        int constrained=constrained_priority(priority);
        if(constrained) {--constrained_waking;++constrained_busy;}
        unlock();
        _pthread_setspecific_static(4,(const void *)priority);
        if(trace_enabled())_simple_dprintf(2,"xsim_workqueue worker priority=0x%lx callback=%p\n",priority,configuration.worker_callback);
        configuration.worker_callback(priority);
        if(xsim_syscall(__NR_rt_sigprocmask,2,&baseline,0,sizeof(baseline),0,0))__builtin_trap();
        lock();
        --bucket->busy;
        if(constrained) {--constrained_busy;++completions;stalled=0;}
        /* A returned callback makes allowance available to every priority. */
        int error=schedule_pending();
        unlock();
        if(error)_simple_dprintf(2,"xsim: worker callback admission failed (%d)\n",error);
    }
}
static void from64(struct xsim_kevent_qos *out,const struct event64 *in,const struct xsim_kevent_qos *detail)
{
    *out=(struct xsim_kevent_qos){.ident=in->ident,.filter=in->filter,.flags=in->flags,
       .udata=in->udata,.fflags=in->fflags,.data=in->data,.qos=detail->qos,
       .ext={in->ext[0],in->ext[1],detail->ext[2],detail->ext[3]}};
}
static void to64(struct event64 *out,const struct xsim_kevent_qos *in)
{
    *out=(struct event64){.ident=in->ident,.filter=in->filter,.flags=in->flags,
       .udata=in->udata,.fflags=in->fflags,.data=in->data,.ext={in->ext[0],in->ext[1]}};
}
static void *event_manager(void *unused)
{
    const uint64_t signals=set_worker_signal_mask();
    struct worker_start *start=unused;
    int scheduling=(int)xsim_syscall(__NR_setpriority,0,0,base_nice,0,0,0);
    atomic_store_explicit(&start->error,scheduling<0?-scheduling:0,memory_order_release);
    xsim_local_sem_post(&start->ready);
    if(scheduling<0)return 0;
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
    int drain=0;struct event64 previous={0};int have_previous=0;
#endif
    /* Holds the messages of one delivery. The callback has taken them when it
     * returns, and there is one manager. */
    static _Alignas(uint64_t) unsigned char data[EVENT_DATA];
    for (;;) {
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
        int wait=drain?0:xsim_event_wait(&event_wait,1000);
        if(wait && wait!=49)__builtin_trap();
#endif
        admit_deferred();
        struct event64 events[EVENTS];struct xsim_kevent_qos delivered[EVENTS],details[EVENTS]={0};
        size_t available=sizeof(data);
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
        struct timespec interval={0,0};
#else
        struct timespec interval={0,1000000};
#endif
        event_enter();
        int count=kevent64_qos_data_impl(default_queue,0,0,events,EVENTS,0,&interval,0,details,data,&available);
        unsigned long service_priority=0;
        for(struct event_request *request=event_requests;request;request=request->next)
            if(request->qos==0x02000000)service_priority=0x02000000;
        for(int index=0;index<count;index++) {
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
            if(wait==49) {
                ++unannounced_work;
                if(event_wait_log_enabled()) {
                    struct event_request *r=*event_find(events[index].ident,events[index].filter,events[index].flags,events[index].udata);
                    _simple_dprintf(2,"xsim_workqueue_unannounced_work count=%lu filter=%d ident=%llu flags=0x%x last_flags=0x%x age_ns=%llu\n",
                        unannounced_work,events[index].filter,(unsigned long long)events[index].ident,
                        events[index].flags,r?r->last_flags:0,
                        (unsigned long long)(r && r->changed_ns?event_now()-r->changed_ns:0));
                }
            }
#endif
            from64(&delivered[index],&events[index],&details[index]);
            struct event_request **entry=event_find(events[index].ident,events[index].filter,events[index].flags,events[index].udata);
            if(*entry) {
                delivered[index].qos=(*entry)->qos;
                if(events[index].flags&0x10) {struct event_request *old=*entry;*entry=old->next;free(old);}
            }
        }
        event_leave();
        if (count<0) {
            if (*__error()==4) continue;
            _simple_dprintf(2,"xsim: real workqueue event delivery failed (%d)\n",*__error());__builtin_trap();
        }
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
        drain=count>0;
        for(int i=0;i<count;i++) {
            if(!(events[i].flags&(0x20|0x100|0x10)) && have_previous &&
               previous.ident==events[i].ident && previous.filter==events[i].filter &&
               previous.udata==events[i].udata && previous.data==events[i].data) {
                ++identical_deliveries;
                if(event_wait_log_enabled())
                    _simple_dprintf(2,"xsim_workqueue_identical_deliveries count=%lu\n",identical_deliveries);
            }
            previous=events[i];have_previous=1;
        }
#endif
        if (!count) continue;
        _pthread_setspecific_static(4,(const void *)service_priority);
        void *list=delivered;
        configuration.kevent_callback(&list,&count);
        if(xsim_syscall(__NR_rt_sigprocmask,2,&signals,0,sizeof(signals),0,0))__builtin_trap();
        /* libdispatch returns changes to rearm/disable sources after delivery. */
        if (count<0 || count>EVENTS || (count && !list)) __builtin_trap();
        if (count) {
            struct xsim_kevent_qos receipts[EVENTS];
            long result=xsim_sys_kevent_qos(-1,list,count,receipts,EVENTS,0,0,WORKQ|ERROR_EVENTS|IMMEDIATE);
            if (result<0) { _simple_dprintf(2,"xsim: workqueue rearm failed (%ld)\n",result);__builtin_trap(); }
            if (result) { void *errors=receipts;int errors_count=(int)result;configuration.kevent_callback(&errors,&errors_count); }
        }
    }
}
int xsim_pthread_workqueue_setup(const struct xsim_workqueue_config *candidate,size_t size)
{
    if(trace_enabled())_simple_dprintf(2,"xsim_workqueue setup candidate=%p size=%lu flags=0x%x version=%u kevent=%p workloop=%p worker=%p\n",
        candidate,(unsigned long)size,candidate&&size>=8?candidate->flags:0,candidate&&size>=8?candidate->version:0,
        candidate&&size>=16?candidate->kevent_callback:0,candidate&&size>=24?candidate->workloop_callback:0,candidate&&size>=32?candidate->worker_callback:0);
    if (!candidate || size<8) return 22;
    size_t required=candidate->version==1?40:candidate->version==2?48:0;
    if (!required || size<required || !candidate->worker_callback) return 22;
    if (candidate->flags) return 45;
#ifndef XSIM_WORKLOOP_ENABLE_FEATURES
    if (candidate->workloop_callback) return 45;
#endif
    lock();
    if (atomic_load_explicit(&ready,memory_order_relaxed)) { unlock();return 16; }
    configuration=(struct xsim_workqueue_config){.flags=candidate->flags,.version=candidate->version,
        .kevent_callback=candidate->kevent_callback,.workloop_callback=candidate->workloop_callback,
        .worker_callback=candidate->worker_callback,.queue_serial_offset=candidate->queue_serial_offset,
        .queue_label_offset=candidate->version==2?candidate->queue_label_offset:0};
    int biased_nice=(int)xsim_syscall(__NR_getpriority,0,0,0,0,0,0);
    if (biased_nice<0) {unlock();return 13;}
    base_nice=20-biased_nice;
    cpu_target=cpu_count();
#ifdef XSIM_WORKLOOP_ENABLE_FEATURES
    if(configuration.workloop_callback) {
        int result=xsim_workloop_setup(configuration.workloop_callback,base_nice);
        if(result) {unlock();return result;}
    }
#endif
    if (configuration.kevent_callback) {
        default_queue=__darling_kqueue_internal(); /* no number of the program: it may close all of those */
        if(default_queue<0) { int error=*__error();unlock();return error; }
    }
    if (configuration.kevent_callback) {
        struct worker_start start={0};
        int result=event_init();
        pthread_t thread;
        if(!result)result=xsim_workqueue_pthread_create(&thread,event_manager,&start);
        if(!result) {
            pthread_detach(thread);
            if(xsim_local_sem_wait(&start.ready,0ULL))__builtin_trap();
            result=atomic_load_explicit(&start.error,memory_order_acquire);
        }
        if(result) {
            event_destroy();
            atomic_store(&ready,0);close(default_queue);default_queue=-1;unlock();return result;
        }
    } else {
        int result=start_admission_helper();
        if(result) {unlock();return result;}
    }
    atomic_store_explicit(&ready,1,memory_order_release);
    unlock();
    if(trace_enabled())_simple_dprintf(2,"xsim_workqueue setup_ready queue=%d base_nice=%d\n",default_queue,base_nice);
    return 0;
}
static int addthreads_internal(int count,unsigned long priority,int cooperative)
{
    if(trace_enabled())_simple_dprintf(2,"xsim_workqueue %s count=%d priority=0x%lx ready=%d\n",
        cooperative?"add_cooperativethreads":"addthreads",count,priority,atomic_load(&ready));
    if(count<0 || count>MAX_WORKERS) return 22;
    int err=45;
    int nice=priority_nice_mode(priority,cooperative,&err);if(nice<0)return err;
    if(!atomic_load_explicit(&ready,memory_order_acquire))return 1;
    if(!count)return 0;
    if(cooperative)priority|=0x08000000UL;
    lock();
    struct bucket *bucket=0,*empty=0;
    for(unsigned int index=0;index<BUCKETS;index++) {
        if(buckets[index].active && buckets[index].priority==priority) {bucket=&buckets[index];break;}
        if(!buckets[index].active && !empty)empty=&buckets[index];
    }
    if(!bucket) {
        if(!empty) {unlock();return 35;}
        bucket=empty;
        bucket->active=1;
        bucket->priority=priority;bucket->nice=nice;
        bucket->pool=bucket;
        if(priority!=0x02000000UL) {
            for(unsigned i=0;i<BUCKETS;i++) {
                struct bucket *other=&buckets[i];
                if(other->active && other->nice==nice && other->priority!=0x02000000UL) {
                    bucket->pool=other->pool;
                    break;
                }
            }
        }
    }
    if(bucket->pending>4096-(unsigned int)count) {unlock();return 35;}
    if(priority==0x02000000UL && bucket->manager_target<(unsigned int)count)
        bucket->manager_target=(unsigned int)count;
    bucket->pending+=(unsigned int)count;
    int result=schedule_pending();
    unlock();return result;
}
int xsim_pthread_workqueue_addthreads(int count,unsigned long priority)
{
    return addthreads_internal(count,priority,0);
}
int xsim_pthread_workqueue_add_cooperativethreads(int count,unsigned long priority)
{
    return addthreads_internal(count,priority,1);
}
// No periodic polling. Arm a single one-shot check only while constrained
// requests are waiting for progress. A blocked callback may need another
// worker to finish, even if no further requests arrive.
static uint64_t observed_completions;
static void *stall_check(void *unused)
{
    (void)unused;
    struct timespec delay={0,2000000};
    xsim_sys_linux_nanosleep(&delay,0);
    lock();
    checking_stall=0;
    stalled=observed_completions==completions && constrained_busy+constrained_waking>=cpu_target;
    int error=schedule_pending();
    unlock();
    if(error)_simple_dprintf(2,"xsim: workqueue stall admission failed (%d)\n",error);
    return 0;
}

static int reserve_workers(struct bucket *job,unsigned int count)
{
    struct bucket *pool=job->pool;
    while(count) {
        if(pool->workers==pool->busy+pool->reserved) {
            if(active_workers>=MAX_WORKERS)break;
            if(job->priority==0x02000000UL && pool->workers>=job->manager_target)break;
            int allowed=can_spawn(pool->nice);
            if(allowed<=0)return -allowed;
            struct worker_start start={.bucket=pool};
            pthread_t thread;
            int result=xsim_workqueue_pthread_create(&thread,worker,&start);
            if(result)return result;
            pthread_detach(thread);
            if(xsim_local_sem_wait(&start.ready,0ULL))__builtin_trap();
            result=atomic_load_explicit(&start.error,memory_order_acquire);
            if(result)return result;
            ++pool->workers;
            ++active_workers;
        }
        ++pool->reserved;
        ++job->waking;
        if(constrained_priority(job->priority))++constrained_waking;
        xsim_local_sem_post(&pool->wake);
        --count;
    }
    return 0;
}

// Caller holds state_lock. Count posted wakes as well as running callbacks.
static int schedule_pending(void)
{
    int blocked=0;
    for(int constrained=0;constrained<=1;constrained++) {
        for(unsigned i=0;i<BUCKETS;i++) {
            struct bucket *job=&buckets[i];
            if(job->pending==job->waking || constrained_priority(job->priority)!=constrained)continue;
            unsigned count=job->pending-job->waking;
            if(constrained) {
                unsigned target=stalled?MAX_CONSTRAINED:cpu_target;
                unsigned used=constrained_busy+constrained_waking;
                unsigned available=used<target?target-used:0;
                if(count>available) {
                    count=available;
                    if(target<MAX_CONSTRAINED)blocked=1;
                }
            }
            int error=reserve_workers(job,count);
            if(error)return error;
        }
    }
    if(blocked && !checking_stall) {
        // A stall check can admit any pool, so it must start at base nice.
        int allowed=can_spawn(base_nice);
        if(allowed<=0)return -allowed;
        pthread_t thread;
        observed_completions=completions;
        checking_stall=1;
        if(xsim_workqueue_pthread_create(&thread,stall_check,0)) {
            checking_stall=0;
            stalled=1;
            return schedule_pending();
        }
        pthread_detach(thread);
    }
    return 0;
}

int xsim_pthread_workqueue_supported(void)
{
#ifdef XSIM_WORKQUEUE_ENABLE_FEATURES
    return 0x10|0x40
#ifdef XSIM_WORKLOOP_ENABLE_FEATURES
        |0x80
#endif
        ; /* each advertised engine is linked and has a real callback backend */
#else
    return 0; /* standalone backend probes run before features are installed */
#endif
}
int xsim_pthread_workqueue_set_event_manager_priority(unsigned long priority)
{
    int nice=priority_nice(priority);
    if(trace_enabled())_simple_dprintf(2,"xsim_workqueue manager_priority priority=0x%lx nice=%d base_nice=%d\n",priority,nice,base_nice);
    if(nice<0 || nice!=base_nice)return 45;
    return 0;
}
long xsim_sys_kevent_qos(int descriptor,const struct xsim_kevent_qos *changes,int nchanges,
                       struct xsim_kevent_qos *events,int nevents,void *data,
                       unsigned long *available,unsigned int flags)
{
    if(trace_enabled())_simple_dprintf(2,"xsim_workqueue kevent_qos fd=%d changes=%d events=%d flags=0x%x\n",descriptor,nchanges,nevents,flags);
    if(nchanges<0 || nevents<0 || nchanges>EVENTS || nevents>EVENTS)return -22;
    if((nchanges && !changes) || (nevents && !events))return -14;
    if(flags&~(WORKQ|IMMEDIATE|ERROR_EVENTS|8U))return -45;
    if(flags&WORKQ) {
        if(!atomic_load_explicit(&ready,memory_order_acquire))return -22;
        if(descriptor!=-1 || default_queue<0 || !configuration.kevent_callback)return -22;
        descriptor=default_queue;
    }else if(descriptor<0)return -9;
    struct event64 changes64[EVENTS],events64[EVENTS];
    for(int index=0;index<nchanges;index++) {
        if(trace_enabled() && changes[index].filter==-5)
            _simple_dprintf(2,"xsim_proc_workq ident=%llu flags=0x%x fflags=0x%x xflags=0x%x ext0=%llu ext1=%llu\n",
                (unsigned long long)changes[index].ident,changes[index].flags,changes[index].fflags,
                changes[index].xflags,(unsigned long long)changes[index].ext[0],(unsigned long long)changes[index].ext[1]);
        if(changes[index].xflags || changes[index].ext[2] || changes[index].ext[3])return -45;
        if(changes[index].filter==-5 && (changes[index].fflags&~0xe0000000U || changes[index].ext[0] || changes[index].ext[1]))return -45;
        to64(&changes64[index],&changes[index]);
    }
    if(flags&WORKQ) {
        int count=0;
        event_enter();
        for(int index=0;index<nchanges;index++) {
            const struct xsim_kevent_qos *change=&changes[index];
            struct event_request **entry=event_find(change->ident,change->filter,change->flags,change->udata),*allocated=0;
            int error=0;
            if(!*entry && (change->flags&1) && !(change->flags&2)) {
                allocated=malloc(sizeof(*allocated));
                if(!allocated)error=12;
            }
            struct event64 receipt={0};
            if(!error) {
                int result=kevent64(descriptor,&changes64[index],1,&receipt,1,ERROR_EVENTS|IMMEDIATE,0);
                error=result<0?*__error():result && (receipt.flags&0x4000)?(int)receipt.data:0;
            }
            if(!error) {
                if(change->flags&2) {
                    if(*entry) {struct event_request *old=*entry;*entry=old->next;free(old);}
                } else if(*entry || allocated) {
                    if(allocated) {
                        *allocated=(struct event_request){.ident=change->ident,.udata=change->udata,
                            .filter=change->filter,.specific=change->flags&UDATA_SPECIFIC,.qos=change->qos};
                        *entry=allocated;allocated=0;
                    } else if(change->qos) (*entry)->qos=change->qos;
                }
            }
#ifdef XSIM_WORKQUEUE_EVENT_WAIT
            if(!error && *entry && !(change->flags&2)) {
                (*entry)->last_flags=change->flags;(*entry)->changed_ns=event_now();
            }
#endif
            free(allocated);
            if(error || (change->flags&0x40)) {
                if(count==nevents) {event_leave();event_wake();return error?-error:-22;}
                events[count]=*change;events[count].flags|=0x4000;events[count++].data=error;
            }
        }
        event_leave();event_wake();return count;
    }
    /* Public descriptor queues retain their original engine. Named/default
     * queues belong to our registry. A numeric fd alone cannot select one. */
    struct xsim_kevent_qos details[EVENTS]={0};
    int result=xsim_kqueue_owns_fd(descriptor)?
        kevent64_qos_data_impl(descriptor,changes64,nchanges,events64,nevents,flags,0,
                               changes,details,data,data?available:0):
        descriptor_kevent64(descriptor,changes64,nchanges,events64,nevents,flags&~8U,0);
    if(result<0)return -*__error();
    for(int index=0;index<result;index++)from64(&events[index],&events64[index],&details[index]);
    return result;
}
long sys_kevent_qos(int descriptor,const struct xsim_kevent_qos *changes,int nchanges,
                    struct xsim_kevent_qos *events,int nevents,void *data,
                    unsigned long *available,unsigned int flags)
{
    return xsim_sys_kevent_qos(descriptor,changes,nchanges,events,nevents,data,available,flags);
}
