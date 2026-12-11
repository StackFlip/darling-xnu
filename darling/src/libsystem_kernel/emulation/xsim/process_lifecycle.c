/* Narrow front end over the existing proc_info provider; no Apple edits. */
#include "xsim_linux_compat.h"
#include <stdint.h>
#include "process_signal_numbers.h"
extern uint32_t mach_task_self_, mig_get_reply_port(void);
extern void mig_put_reply_port(uint32_t), mig_dealloc_reply_port(uint32_t);
extern int mach_msg(void *,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
extern void mach_msg_destroy(void *);
extern long xsim_proc_info_continuation(uint32_t,int32_t,uint32_t,uint64_t,void *,int32_t);
extern int errno_linux_to_bsd(int);
#pragma pack(push,4)
struct lifecycle_header { uint32_t bits,size,remote,local,voucher; int32_t id; };
struct lifecycle_request {
    struct lifecycle_header header; unsigned char ndr[8];
    int32_t pid; uint32_t operation; uint64_t argument;
};
struct lifecycle_reply {
    struct lifecycle_header header; unsigned char ndr[8]; int32_t code,result;
};
#pragma pack(pop)
_Static_assert(sizeof(struct lifecycle_request)==48,"process lifecycle MIG request");
_Static_assert(sizeof(struct lifecycle_reply)==40,"process lifecycle MIG reply");
static long lifecycle(int32_t pid,uint32_t operation,uint64_t arg) {
    union { struct lifecycle_request request; struct lifecycle_reply reply; unsigned char bytes[128]; } m={0};
    uint32_t reply=mig_get_reply_port();
    m.request.header=(struct lifecycle_header){19|(21<<8),48,mach_task_self_,reply,0,716212};
    m.request.ndr[4]=1; m.request.pid=pid; m.request.operation=operation; m.request.argument=arg;
    int error=mach_msg(&m,3,48,sizeof(m),reply,0,0);
    if(error) {
        if(error==0x10000002||error==0x10000003||error==0x10000010) mig_put_reply_port(reply);
        else mig_dealloc_reply_port(reply);
        return -5;
    }
    if(m.reply.header.id!=716312||m.reply.header.remote||
        (m.reply.header.bits&0x80000000U)||m.reply.header.size!=40||m.reply.ndr[4]!=1||m.reply.code) {
        mach_msg_destroy(&m); return -5;
    }
    return m.reply.result;
}
long xsim_process_info(uint32_t call,int32_t pid,uint32_t flavor,uint64_t arg,void *buffer,int32_t size) {
    if(call==8) return flavor>=1 && flavor<=4 ? lifecycle(pid,flavor,arg) : -45;
    return xsim_proc_info_continuation(call,pid,flavor,arg,buffer,size);
}
long xsim_process_kill(int32_t pid,int signal,int posix) {
    (void)posix;
    if(signal<0||signal>31||(signal && !xsim_linux_signal(signal))) return -22;
    if(pid>0) return lifecycle(pid,0x100,(uint32_t)signal);
    /* Preserve existing group/broadcast delivery. Its knotes are still observed
     * at handler time; positive registered PID sends use the generation path. */
    long r=xsim_syscall(__NR_kill,pid,xsim_linux_signal(signal),0,0,0,0);
    if(r>=0) return r;
    return errno_linux_to_bsd((int)r);
}
long sys_kill(int32_t pid,int signal,int posix) {
    return xsim_process_kill(pid,signal,posix);
}
