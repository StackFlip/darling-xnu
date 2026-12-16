/* The server owns actual root/no-profile state and delegated fork state.
 * Unsupported requests keep their negative Darwin errno. No profile installs
 * or policy grants are manufactured in the client. */
#include "sandbox.h"
#include "xsim_linux_compat.h"
enum { SOCK_SEQPACKET=5,SOCK_CLOEXEC=02000000,MSG_NOSIGNAL=0x4000 };
static long call(long n,long a,long b,long c,long d,long e,long f)
{return xsim_syscall(n,a,b,c,d,e,f);}
static int rpc(unsigned operation,uint64_t policy,int request,uint64_t address,uint64_t token,int pid,uint64_t *value)
{
    int result=xsim_sandbox_rpc(operation,policy,request,address,token,pid,value);
    return result==-32 || result==-70 || result==-74 || result>0 || result < -1000 ? -5:result;
}
#if defined(__x86_64__) && !defined(VARIANT_DYLD)
#include "local_mutex.h"
#include <darling/emulation/xnu_syscall/mach/impl/mach_sq.h>

struct sandbox_query { uint64_t result,pid,operation,filter,argument,control; };
struct sandbox_answer {
    int pid;
    uint32_t generation;
    uint64_t filter;
    char op[64];
};
enum { SANDBOX_SETS = 8, SANDBOX_WAYS = 4 };
struct sandbox_set {
    struct sandbox_answer ways[SANDBOX_WAYS];
    unsigned next;
};
static struct sandbox_set answers[SANDBOX_SETS];
static xsim_local_mutex answers_lock=XSIM_LOCAL_MUTEX_INIT;

void xsim_sandbox_postfork_child(void)
{
    xsim_local_reset(&answers_lock);
    __builtin_memset(answers,0,sizeof(answers));
}

static bool sandbox_copy(int pid,void *local,uint64_t remote,size_t size,bool write)
{
    struct {void *base;size_t size;} here={local,size},there={(void *)remote,size};
    return xsim_syscall(write?__NR_process_vm_writev:__NR_process_vm_readv,
                        pid,&here,1,&there,1,0)==(long)size;
}

static bool sandbox_string(int pid,uint64_t address,char *out,size_t limit)
{
    if(!address || address>UINT64_MAX-limit)return false;
    for(size_t offset=0;offset<limit;) {
        size_t n=4096-((address+offset)&4095);
        if(n>limit-offset)n=limit-offset;
        if(!sandbox_copy(pid,out+offset,address+offset,n,false))return false;
        for(size_t i=0;i<n;i++)
            if(!out[offset+i])return offset+i!=0;
        offset+=n;
    }
    return false;
}

// Called under answers_lock. Recheck on fill in case another RPC
// populated this key while the lock was dropped.
static struct sandbox_answer *sandbox_find(struct sandbox_set *set, int pid,
        uint32_t generation, uint64_t filter, const char *op)
{
    for (unsigned i = 0; i < SANDBOX_WAYS; ++i) {
        struct sandbox_answer *entry = &set->ways[i];
        if (entry->pid == pid && entry->generation == generation &&
            entry->filter == filter && !__builtin_strcmp(entry->op, op))
            return entry;
    }
    return NULL;
}

static bool sandbox_cached(const char *policy,void *argument,int *status)
{
    uint32_t generation=mach_sq_sandbox_gen();
    if(!generation)return false;
    int pid=__darling_fast_getpid();
    struct sandbox_query q;
    char name[8],op[64]={0},path[4096];
    if(pid<=0 || !sandbox_copy(pid,&q,(uintptr_t)argument,sizeof(q),false) ||
       q.pid!=(uint64_t)pid || q.control>31 || !q.result || (q.result&7) ||
       !sandbox_copy(pid,name,(uintptr_t)policy,sizeof(name),false) ||
       __builtin_memcmp(name,"Sandbox",8) || !sandbox_string(pid,q.operation,op,sizeof(op)))return false;

    // Match the server's string bounds. Unknown and numeric filters stay remote.
    size_t limit;
    switch(q.filter) {
        case 0: if(q.argument)return false; limit=0;break;
        case 1: case 0x1c: case 0x2d: limit=4096;break;
        case 6: case 7: limit=1024;break;
        case 5: case 0x13: case 0x19: case 0x1b: case 0x21: case 0x22: case 0x32: case 0x45:
            limit=256;break;
        default:return false;
    }
    if(limit && !sandbox_string(pid,q.argument,path,limit))return false;
    unsigned hash=(unsigned)q.filter;
    for(unsigned i=0;op[i];i++)hash=hash*33u+(unsigned char)op[i];
    struct sandbox_set *set=&answers[hash%SANDBOX_SETS];
    int unlocked=0;
    if(!atomic_compare_exchange_strong(&answers_lock,&unlocked,1))return false;
    bool hit=sandbox_find(set,pid,generation,q.filter,op)!=NULL;
    xsim_local_unlock(&answers_lock);
    uint64_t value=0;
    if(hit) {
        if(mach_sq_sandbox_gen()!=generation || !sandbox_copy(pid,&value,q.result,8,true))return false;
        *status=0;
        return true;
    }
    // Have the server authorize the exact key we will remember.
    q.operation=(uintptr_t)op;
    if(limit)q.argument=(uintptr_t)path;
    *status=rpc(0,(uintptr_t)name,2,(uintptr_t)&q,0,0,&value);
    if(!*status && value==1 && mach_sq_sandbox_gen()==generation &&
       atomic_compare_exchange_strong(&answers_lock,&unlocked,1)) {
        if(!sandbox_find(set,pid,generation,q.filter,op)) {
            struct sandbox_answer *entry=&set->ways[set->next];
            set->next=(set->next+1)%SANDBOX_WAYS;
            *entry=(struct sandbox_answer){pid,generation,q.filter,{0}};
            __builtin_memcpy(entry->op,op,sizeof(op));
        }
        xsim_local_unlock(&answers_lock);
    }
    return true;
}
#endif

long xsim_sys_sandbox_ms(const char *policy,int request,void *argument)
{
    uint64_t value=0;
#if defined(__x86_64__) && !defined(VARIANT_DYLD)
    int status;
    if(request==2 && sandbox_cached(policy,argument,&status))return status;
#endif
    return rpc(0,(uintptr_t)policy,request,(uintptr_t)argument,0,0,&value);
}
static struct {int read,write,active;} gates[32];
void xsim_sandbox_fork_prepare(struct xsim_sandbox_fork *state)
{
    *state=(struct xsim_sandbox_fork){.gate={-1,-1},.slot=-1};
    if(rpc(1,0,0,0,0,0,&state->token))state->token=0;
}
void xsim_sandbox_fork_arm(struct xsim_sandbox_fork *state)
{
    if(!state->token)return;
    for(unsigned i=0;i<32;i++)if(!gates[i].active) {
        if(call(__NR_socketpair,1,SOCK_SEQPACKET|SOCK_CLOEXEC,0,(uintptr_t)state->gate,0,0)<0)return;
        gates[i].read=state->gate[0];gates[i].write=state->gate[1];gates[i].active=1;state->slot=(int)i;return;
    }
}
void xsim_sandbox_fork_after(struct xsim_sandbox_fork *state,long result)
{
    if(!result)for(int i=0;i<32;i++)if(gates[i].active && i!=state->slot) {
        if(gates[i].read>=0)call(__NR_close,gates[i].read,0,0,0,0,0);
        if(gates[i].write>=0)call(__NR_close,gates[i].write,0,0,0,0,0);
        gates[i].active=0;
    }
    if(state->slot<0)return;
    int end=result>0?0:result==0?1:-1;
    if(end>=0) {
        call(__NR_close,state->gate[end],0,0,0,0,0);state->gate[end]=-1;
        if(end==0)gates[state->slot].read=-1;else gates[state->slot].write=-1;
    }
}
void xsim_sandbox_fork_retire(struct xsim_sandbox_fork *state)
{
    if(state->slot<0)return;
    if(state->gate[0]>=0)call(__NR_close,state->gate[0],0,0,0,0,0);
    if(state->gate[1]>=0)call(__NR_close,state->gate[1],0,0,0,0,0);
    gates[state->slot].active=0;
}
void xsim_sandbox_fork_finish(struct xsim_sandbox_fork *state,long fork_result)
{
    if(!state->token)return;
    uint64_t ignored=0;
    if(fork_result<0 || state->slot<0) {
        rpc(4,0,0,0,state->token,0,&ignored);return;
    }
    if(fork_result>0) {
        int status=-3;
        /* Original child checkin happens before its raw fork returns. Preserve
         * libc's later fork_wait semaphore; do not consume it here. */
        for(unsigned attempt=0;attempt<1000;attempt++) {
            status=rpc(2,0,0,0,state->token,(int)fork_result,&ignored);
            if(status!=-3)break;
            struct {long seconds,nanoseconds;} delay={0,1000000};
            xsim_sys_linux_nanosleep(&delay,0);
        }
        long sent=call(__NR_sendto,state->gate[1],(uintptr_t)&status,sizeof(status),MSG_NOSIGNAL,0,0);
        if(status || sent!=(long)sizeof(status))rpc(4,0,0,0,state->token,0,&ignored);
    } else {
        struct {int fd;short events,revents;} pollfd={state->gate[0],1,0};
        long ready=xsim_sys_linux_poll(&pollfd,1,3000);
        int status=-5;
        long received=ready>0?call(__NR_recvfrom,state->gate[0],(uintptr_t)&status,sizeof(status),0,0,0):-1;
        if(received==(long)sizeof(status) && !status)rpc(3,0,0,0,state->token,0,&ignored);
        /* EOF, timeout and refused admission preserve UNKNOWN. Fork's actual
         * return is untouched; later unsupported queries report the boundary. */
    }
}
