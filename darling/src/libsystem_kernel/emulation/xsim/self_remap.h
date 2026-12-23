/* vm_remap and vm_inherit within the calling task. Included by anonymous_vm.c.
 * XNU xnu-12377.1.9: vm_map.c:19484-19916 (vm_map_remap), 13943-13957
 * (vm_map_fork). Linux duplicates any shared mapping with mremap(old_size=0),
 * so memory that is still private becomes shared first (share_convert). That
 * covers ring buffers whose second half shows the first, which programs map
 * with VM_INHERIT_DEFAULT: a snapshot at fork gives a child its own copy.
 * Everything else (other tasks, copies, code pages) stays with the server.
 */
#ifndef XSIM_SELF_REMAP_H
#define XSIM_SELF_REMAP_H

enum { REMAP_LIMIT=1024*1024*1024,LINUX_MADV_DOFORK=11,LINUX_FIXED_NOREPLACE=0x100000,LINUX_EEXIST=17 };

extern int xsim_original_mach_vm_remap(uint32_t,uint64_t *,uint64_t,uint64_t,int,uint32_t,uint64_t,int,int *,int *,int);
extern int xsim_original_mach_vm_inherit(uint32_t,uint64_t,uint64_t,int);

/* Address space for the target, replaced by the mremap that follows. */
static int remap_reserve(uint64_t *target,uint64_t span,uint64_t mask,int flags)
{
    if(!(flags&VM_FLAGS_ANYWHERE)){
        if(*target&mask)return K_NO_SPACE;
        if(flags&VM_FLAGS_OVERWRITE)return 0;
        long at=xsim_linux_mmap((long)*target,(long)span,0,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE|LINUX_FIXED_NOREPLACE,-1,0);
        if(share_error(at))return at==-LINUX_EEXIST?K_NO_SPACE:K_INVALID_ADDRESS;
        if((uint64_t)at==*target)return 0;
        xsim_syscall(SYS_MUNMAP,at,(long)span,0,0,0,0);
        return K_NO_SPACE;
    }
    uint64_t extra=mask>=PAGE?mask+1:0;
    long at=xsim_linux_mmap((long)*target,(long)(span+extra),0,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    if(share_error(at))return K_NO_SPACE;
    *target=((uint64_t)at+mask)&~mask;
    if(!extra){*target=(uint64_t)at;return 0;}
    uint64_t before=*target-(uint64_t)at,after=extra-before;
    if(before)xsim_syscall(SYS_MUNMAP,at,(long)before,0,0,0,0);
    if(after)xsim_syscall(SYS_MUNMAP,(long)(*target+span),(long)after,0,0,0,0);
    return 0;
}
static int range_has_named(uint64_t address,uint64_t size)
{
    for(int i=0;i<max_used_slot;i++)if(objects[i].named&&overlaps(address,size,&objects[i]))return 1;
    return 0;
}
/* The highest protection that every record in the range allows. */
static int range_maximum(uint64_t address,uint64_t size)
{
    int maximum=7;
    for(int i=0;i<max_used_slot;i++)if(overlaps(address,size,&objects[i]))maximum&=objects[i].maximum;
    return maximum;
}
/* Returns -1 for what the server has to do. */
static int remap_shared(uint64_t *address,uint64_t span,uint64_t mask,int flags,uint64_t start,uint64_t offset,
    int *current,int *maximum,int inheritance)
{
    struct share_region region;
    uint64_t target=0;
    if(!share_region_at(start,&region)||region.end-start<span)return -1;
    if(!copy_memory(&target,(uintptr_t)address,sizeof(target),0))return K_INVALID_ADDRESS;
    target&=~(uint64_t)(PAGE-1);
    if(!(flags&VM_FLAGS_ANYWHERE)&&(target>UINT64_MAX-span||range_has_named(target,span)))return -1;
    if(!region.shared){
        long kept=-1;
        int result=share_convert(start,span,&kept);
        if(!result&&kept>=0)xsim_register_backing_fd((int)kept,start,span);
        share_close(kept);
        if(result==K_NOT_SUPPORTED)return -1;
        if(result)return result;
    }
    if(obj_alloc_slot()<0)return K_RESOURCE_SHORTAGE;
    int result=remap_reserve(&target,span,mask,flags);
    if(result)return result;
    int allowed=range_maximum(start,span);
    uint64_t reply=target+((flags&VM_FLAGS_RETURN_DATA_ADDR)?offset:0);
    if(xsim_syscall(__NR_mremap,(long)start,0,(long)span,3,(long)target,0)!=(long)target||
       xsim_syscall(SYS_MADVISE,(long)target,(long)span,inheritance==VM_INHERIT_NONE?MADV_DONTFORK:LINUX_MADV_DOFORK,0,0,0)||
       !copy_memory(&reply,(uintptr_t)address,sizeof(reply),1)||
       !copy_memory(&region.protection,(uintptr_t)current,sizeof(int),1)||
       !copy_memory(&allowed,(uintptr_t)maximum,sizeof(int),1)){
        xsim_syscall(SYS_MUNMAP,(long)target,(long)span,0,0,0,0);
        forget(target,span);
        return K_INVALID_ADDRESS;
    }
    if(allowed!=7||inheritance==VM_INHERIT_COPY)obj_record((struct object){target,span,(int)xsim_fast_pid(),0,
        allowed,0,inheritance==VM_INHERIT_COPY,region.protection,0});
    else forget(target,span);
    return 0;
}
int xsim_mach_vm_remap(uint32_t target,uint64_t *address,uint64_t size,uint64_t mask,int flags,uint32_t source,
    uint64_t source_address,int copy,int *current,int *maximum,int inheritance)
{
    const uint32_t known=VM_FLAGS_ANYWHERE|VM_FLAGS_OVERWRITE|VM_FLAGS_RETURN_DATA_ADDR|VM_FLAGS_ALIAS_MASK;
    uint64_t start=source_address&~(uint64_t)(PAGE-1),offset=source_address-start;
    if(target==mach_task_self_&&source==mach_task_self_&&!copy&&size&&size<=REMAP_LIMIT&&!((uint32_t)flags&~known)&&
       mask<=REMAP_LIMIT&&!(mask&(mask+1))&&inheritance>=VM_INHERIT_SHARE&&inheritance<=VM_INHERIT_NONE){
        uint64_t span=(size+((flags&VM_FLAGS_RETURN_DATA_ADDR)?offset:0)+PAGE-1)&~(uint64_t)(PAGE-1);
        struct lock_token token=lock();
        int result=remap_shared(address,span,mask,flags,start,offset,current,maximum,inheritance);
        struct share_region region;
        /* Nothing writes to pages like code, so a child can share them. */
        if(result<0&&inheritance==VM_INHERIT_COPY&&share_region_at(start,&region)&&!(region.protection&2))
            inheritance=VM_INHERIT_SHARE;
        unlock(token);
        if(result>=0)return result;
        flags&=(int)~VM_FLAGS_ALIAS_MASK;
    }
    return xsim_original_mach_vm_remap(target,address,size,mask,flags,source,source_address,copy,current,maximum,inheritance);
}
static int inherit_region(uint64_t start,uint64_t size,struct share_region *region,int inheritance)
{
    int shared=region->shared;
    if(inheritance==VM_INHERIT_SHARE&&!shared){
        int result=share_convert(start,size,0);
        if(result)return result;
        shared=1;
    }
    int covered=0;
    for(int i=0;i<max_used_slot;i++)if(objects[i].size&&overlaps(start,size,&objects[i])){
        if(objects[i].named&&(objects[i].address<start||objects[i].address+objects[i].size>start+size))return K_NOT_SUPPORTED;
        covered+=objects[i].size==size;
        objects[i].converted=shared&&inheritance==VM_INHERIT_COPY;
    }
    if(shared&&inheritance==VM_INHERIT_COPY&&!covered){
        if(obj_alloc_slot()<0)return K_RESOURCE_SHORTAGE;
        obj_record((struct object){start,size,(int)xsim_fast_pid(),0,range_maximum(start,size),0,1,region->protection,0});
    }
    return xsim_syscall(SYS_MADVISE,(long)start,(long)size,inheritance==VM_INHERIT_NONE?MADV_DONTFORK:LINUX_MADV_DOFORK,0,0,0)?
        K_INVALID_ADDRESS:0;
}
int xsim_mach_vm_inherit(uint32_t task,uint64_t address,uint64_t size,int inheritance)
{
    if(task!=mach_task_self_)return xsim_original_mach_vm_inherit(task,address,size,inheritance);
    uint64_t base=0,rounded=0;
    if(inheritance<VM_INHERIT_SHARE||inheritance>VM_INHERIT_NONE)return K_INVALID_ARGUMENT;
    if(!size)return 0;
    if(!page_range_exact(address,size,&base,&rounded))return K_INVALID_ARGUMENT;
    struct lock_token token=lock();
    obj_split(base);obj_split(base+rounded);
    int result=0;
    for(uint64_t at=base,end=base+rounded;!result&&at<end;){
        struct share_region region;
        if(!share_region_at(at,&region)){result=K_INVALID_ADDRESS;break;}
        uint64_t part=(region.end<end?region.end:end)-at;
        result=inherit_region(at,part,&region,inheritance);
        at+=part;
    }
    unlock(token);return result;
}
#endif
