/* posix_spawn for the simulator. Special and registered port actions belong to
 * the spawn backend, which hands them to darlingserver. This layer checks the
 * attributes and adds PSPA_IMP_WATCHPORTS: the parent registers the ports, the
 * backend binds the set to the child, and the child claims it before it runs. */
#include "spawn_ports.h"
#include "spawnattr.h"
#include "xsim_linux_compat.h"
#ifdef XSIM_WATCHPORTS_ENABLED
#include "watchports.h"
extern long xsim_watchports_raw_spawn(int *,const char *,const void *,char **,char **,uint64_t);
#endif
#include <stdint.h>
#include <sys/errno.h>
#include <sys/spawn.h>
#include <sys/spawn_internal.h>
static int copyin(void *out,const void *in,size_t size)
{
    struct {void *base;size_t size;} local={out,size},remote={(void *)in,size};
    long pid=xsim_syscall(__NR_getpid,0,0,0,0,0,0);
    return xsim_syscall(__NR_process_vm_readv,pid,&local,1,&remote,1,0)==(long)size?0:EFAULT;
}
#ifdef XSIM_WATCHPORTS_ENABLED
/* App and the measured stored daemon policies are supported. Reject the policy
 * and extension fields that the backend does not handle, rather than starting
 * a watched process without them. */
static int watchable(const struct _posix_spawnattr *attr)
{
    switch(attr->psa_apptype) {
    case 0x100:case 0x200:case 0x400:case 0x600:break;
    default:return 0;
    }
    return !(((uint16_t)attr->psa_flags&~0x400cu)||attr->psa_pcontrol||
        attr->psa_cpumonitor_percent||attr->psa_cpumonitor_interval||
        attr->psa_reserved>1||attr->psa_jetsam_flags||attr->psa_priority!=-1||
        attr->psa_memlimit_active!=-1||attr->psa_memlimit_inactive!=-1||
        attr->psa_thread_limit||attr->psa_max_addr||attr->psa_no_smt||
        attr->psa_tecs||attr->psa_platform||attr->psa_sec_flags||
        (attr->psa_options&~PSA_OPTION_DATALESS_IOPOLICY)||
        attr->psa_mac_extensions||attr->psa_coalition_info||attr->psa_persona_info||
        attr->psa_posix_cred_info||attr->psa_subsystem_root_path);
}
#endif
long xsim_spawn_ports_invoke(xsim_spawn_backend original,int *pid,const char *path,
                              const void *input,char **arguments,char **environment)
{
    if(!input)return original(pid,path,input,arguments,environment);
    /* The backend gets private copies: a caller that changes its SETEXEC flag
     * concurrently cannot turn a child spawn into a replacement. */
    struct _posix_spawn_args_desc desc;
    if(copyin(&desc,input,sizeof(desc)))return -EFAULT;
    struct _posix_spawnattr attr;
    if(desc.attr_size) {
        if(!desc.attrp)return -EFAULT;
        if(desc.attr_size!=sizeof(attr))return -ENOTSUP;
        if(copyin(&attr,desc.attrp,sizeof(attr)))return -EFAULT;
        desc.attrp=&attr;
    }
    int error=xsim_spawnattr_check_description(&desc);
    if(error)return -error;
    if(!desc.port_actions_size&&!desc.port_actions)
        return original(pid,path,&desc,arguments,environment);
    enum {MAX_ACTIONS=128};
    struct {
        struct _posix_spawn_port_actions actions;
        _ps_port_action_t more[MAX_ACTIONS-1];
    } copy;
    if(!desc.port_actions)return -EFAULT;
    if(desc.port_actions_size<sizeof(copy.actions)||desc.port_actions_size>sizeof(copy))return -EINVAL;
    if(copyin(&copy,desc.port_actions,desc.port_actions_size))return -EFAULT;
    if(copy.actions.pspa_count<0||
       desc.port_actions_size!=PS_PORT_ACTIONS_SIZE((size_t)copy.actions.pspa_count))return -EINVAL;
    desc.port_actions=&copy.actions;
    uint32_t names[MAX_ACTIONS],count=0;
    for(int i=0;i<copy.actions.pspa_count;i++) {
        const _ps_port_action_t *action=&copy.actions.pspa_actions[i];
        if(action->port_type==PSPA_IMP_WATCHPORTS)names[count++]=action->new_port;
    }
    if(!count)return original(pid,path,&desc,arguments,environment);
#ifdef XSIM_WATCHPORTS_ENABLED
    if(!desc.attr_size||!watchable(&attr))return -ENOTSUP;
    uint64_t token=0,ignored=0;
    long result=xsim_watchports_rpc(1,0,names,count,0,&token);
    if(result)return result;
    result=xsim_watchports_raw_spawn(pid,path,&desc,arguments,environment,token);
    int cleanup=xsim_watchports_rpc(4,token,0,0,0,&ignored);
    /* EINVAL means claim or child death consumed this single-use set. */
    if(cleanup&&cleanup!=-EINVAL)result=cleanup;
    return result;
#else
    return -ENOTSUP;
#endif
}
