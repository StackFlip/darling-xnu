#ifndef XSIM_WORKLOOP_EVENT_WAIT_H
#define XSIM_WORKLOOP_EVENT_WAIT_H
#include "xsim_linux_compat.h"
#include <darling/emulation/common/internal_fd.h>
/* Linux readiness wait shared by the default queue and named work loops.
 * Collection stays in the owning engine; local wakes cover registry changes. */
/* Linux packs struct epoll_event on x86_64 only (include/uapi/linux/eventpoll.h). */
struct xsim_epoll_event {uint32_t events;uint64_t data;}
#if defined(__x86_64__)
__attribute__((packed))
#endif
;
#if defined(__x86_64__)
_Static_assert(sizeof(struct xsim_epoll_event)==12,"x86_64 epoll_event");
#elif defined(__arm64__) || defined(__aarch64__)
_Static_assert(sizeof(struct xsim_epoll_event)==16,"arm64 epoll_event");
#endif
struct xsim_event_wait {int poll,wake;};
static inline void xsim_event_wait_close(struct xsim_event_wait *w)
{
    if(w->poll>=0)xsim_syscall(__NR_close,w->poll,0,0,0,0,0);
    if(w->wake>=0)xsim_syscall(__NR_close,w->wake,0,0,0,0,0);
    w->poll=w->wake=-1;
}
static inline int xsim_event_wait_init(struct xsim_event_wait *w,int queue)
{
    /* Neither is a number of the program: it may close all of those. */
    w->poll=darling_internal_fd((int)xsim_syscall(__NR_epoll_create1,0x80000,0,0,0,0,0));
    w->wake=darling_internal_fd((int)xsim_syscall(__NR_eventfd2,0,0x80800,0,0,0,0));
    struct xsim_epoll_event ev={1U<<31|1,1};
    if(w->poll<0 || w->wake<0 || xsim_syscall(__NR_epoll_ctl,w->poll,1,queue,&ev,0,0)<0)goto fail;
    ev.events=1;ev.data=2;
    if(xsim_syscall(__NR_epoll_ctl,w->poll,1,w->wake,&ev,0,0)<0)goto fail;
    return 0;
fail:xsim_event_wait_close(w);return 12;
}
static inline int xsim_event_post(struct xsim_event_wait *w)
{
    uint64_t one=1;int r;
    do r=(int)xsim_syscall(__NR_write,w->wake,&one,8,0,0,0);while(r==-4);
    return r==8 || r==-11?0:5;
}
/* Returns 49 for the diagnostic timeout. Owner mode consumes readiness
 * edges but does not collect the queue; the owner-ending local wake always
 * requests collection, including readiness that stayed level throughout. */
static inline int xsim_event_wait(struct xsim_event_wait *w,int timeout_ms)
{
    struct xsim_epoll_event ev[2];int r;
    do r=(int)xsim_sys_linux_epoll_wait(w->poll,ev,2,timeout_ms);while(r==-4);
    if(r<=0)return r==0?49:5;
    for(int i=0;i<r;i++)if(ev[i].data==2) {
        uint64_t value;int n;
        do n=(int)xsim_syscall(__NR_read,w->wake,&value,8,0,0,0);while(n==-4);
        if(n!=8 && n!=-11)return 5;
    }
    return 0;
}
/* A no-progress wait ignores queue readiness, but a registration/rearm/stop
 * wake interrupts it. Match the polling adapter's 20 ms cadence. */
static inline int xsim_event_backoff(struct xsim_event_wait *w,int timeout_ms)
{
    struct {int fd;short events,revents;} fd={w->wake,1,0};
    int r;
    do r=(int)xsim_sys_linux_poll(&fd,1,timeout_ms);while(r==-4);
    if(r<0)return 5;
    if(!r)return 49;
    uint64_t value;int n;
    do n=(int)xsim_syscall(__NR_read,w->wake,&value,8,0,0,0);while(n==-4);
    return n==8 || n==-11?0:5;
}
#endif
