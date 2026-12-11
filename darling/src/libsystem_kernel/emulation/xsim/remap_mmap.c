#include "xsim_linux_compat.h"
#include <stdint.h>
#include "remap_mmap.h"
long xsim_s2c_remap_mmap(long address,long size,long prot,long flags,long fd,long offset)
{
    return xsim_remap_mmap(address,size,prot,flags,fd,offset);
}
long xsim_s2c_mmap(long address,long size,long prot,long flags,long fd,long offset)
{
    return xsim_s2c_remap_mmap(address,size,prot,flags,fd,offset);
}
