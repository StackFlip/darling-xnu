/* Register the same truthful bootargs value for Apple's genuine libc, whose
 * sysctlbyname calls name2oid then numeric sysctl instead of syscall274.
 * The emulation owns this new OID and both operations; every other lookup
 * uses the untouched original numeric sysctl backend. */
#include "bootargs.h"
#include "bootargs_sysctl.h"
#include "xsim_linux_compat.h"
#include <stdint.h>
extern long xsim_original_sys_sysctl(const int *, unsigned int, void *, size_t *, void *, size_t);
static int copy_memory(void *destination,const void *source,size_t bytes,int write_remote)
{
    if(!bytes)return 0;
    struct {void *base;size_t length;} local={write_remote?(void *)source:destination,bytes},
        remote={write_remote?destination:(void *)source,bytes};
    long pid=xsim_syscall(__NR_getpid,0,0,0,0,0,0);
    long result=xsim_syscall(write_remote?__NR_process_vm_writev:__NR_process_vm_readv,pid,&local,1,&remote,1,0);
    return result==(long)bytes?0:14;
}
long xsim_sysctl_bootargs(const int *name,unsigned int count,void *old,size_t *old_length,
                         void *new_value,size_t new_length)
{
    static const char arguments[]="kern.bootargs",uuid[]="kern.bootsessionuuid";
    const char *targets[]={arguments,uuid};
    const size_t lengths[]={sizeof(arguments)-1,sizeof(uuid)-1};
    const int ids[]={XSIM_BOOTARGS_OID,XSIM_BOOTSESSIONUUID_OID};
    int mib[2];
    if(count==2) {
        if(copy_memory(mib,name,sizeof(mib),0))return -14;
        for(unsigned property=0;property<2;property++) {
            if(mib[0]==1 && mib[1]==ids[property])
                return xsim_sysctlbyname_bootargs(targets[property],lengths[property],old,old_length,new_value,new_length);
            if(mib[0]!=0 || mib[1]!=3 || new_length!=lengths[property])continue;
            char text[sizeof(uuid)-1];
            if(copy_memory(text,new_value,new_length,0))return -14;
            int match=1;
            for(size_t i=0;i<new_length;i++)if(text[i]!=targets[property][i])match=0;
            if(!match)continue;
            if(!old_length)return old?-14:0;
            size_t size=sizeof(mib);
            if(!old)return copy_memory(old_length,&size,sizeof(size),1)?-14:0;
            size_t capacity=0;
            if(copy_memory(&capacity,old_length,sizeof(capacity),0))return -14;
            size_t copied=capacity<size?capacity:size;
            /* The new registry node follows XNU's atomic SYSCTL_OUT.
             * Preserve the previously accepted bootargs registry behavior. */
            if(property==1 && capacity<size)copied=0;
            const int registered[2]={1,ids[property]};
            if(copy_memory(old,registered,copied,1) ||
               copy_memory(old_length,&copied,sizeof(copied),1))return -14;
            return capacity<size?-12:0;
        }
    }
    return xsim_original_sys_sysctl(name,count,old,old_length,new_value,new_length);
}
__attribute__((visibility("default")))
long sys_sysctl(int *name,unsigned int nlen,void *old,unsigned long *oldlen,
                void *_new,unsigned long newlen)
{
    return xsim_sysctl_bootargs(name,nlen,old,(size_t *)oldlen,_new,(size_t)newlen);
}
