/* The server owns current-main policy and audit validation. Only successful
 * self queries can be reused within a published signing generation.
 */
#include "xsim_linux_compat.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
extern int xsim_csops_status_rpc(int32_t,uint32_t,uint64_t,uint64_t,uint64_t,bool);
#if defined(__x86_64__) && !defined(VARIANT_DYLD)
#include "local_mutex.h"
#include <darling/emulation/xnu_syscall/mach/impl/mach_sq.h>

// Never fill from a caller-owned buffer. The server writes the private
// storage, then process_vm_writev performs the same fault-checked copyout.
static xsim_local_mutex cache_lock = XSIM_LOCAL_MUTEX_INIT;
static _Atomic uint32_t write_epoch;
static struct {
    int32_t pid;
    uint32_t generation, epoch, flags, blob_size[2];
    bool have_flags;
    unsigned char blob[2][131072];
} cache;

void xsim_csops_postfork_child(void)
{
    cache.pid = 0;
    xsim_local_reset(&cache_lock);
}

static bool copy_answer(void *output, const void *bytes, size_t length)
{
    struct { void *base; size_t size; } local = {(void *)bytes, length}, remote = {output, length};
    return xsim_syscall(__NR_process_vm_writev, cache.pid, &local, 1, &remote, 1, 0) == (long)length;
}

static bool cached_self(int32_t pid, uint32_t op, void *output, size_t size, int *result)
{
    if ((op != 0 && op != 7 && op != 16) || !output || (op && size < 8))
        return false;
    int32_t self = __darling_fast_getpid();
    if (self <= 0 || (pid && pid != self))
        return false;

    // A signal may interrupt an RPC on this same thread. Never block it.
    int unlocked = 0;
    if (!atomic_compare_exchange_strong_explicit(&cache_lock, &unlocked, 1,
            memory_order_acquire, memory_order_relaxed))
        return false;
    bool handled = false;
    uint32_t generation;
    if (!mach_sq_cs_state_gen(&generation))
        goto done;
    uint32_t epoch = atomic_load_explicit(&write_epoch, memory_order_acquire);
    if (cache.pid != self || cache.generation != generation || cache.epoch != epoch) {
        cache.pid = self;
        cache.generation = generation;
        cache.epoch = epoch;
        cache.have_flags = false;
        cache.blob_size[0] = cache.blob_size[1] = 0;
    }

    unsigned slot = op == 16;
    uint32_t *length_out = &cache.blob_size[slot];
    void *data = op ? (void *)cache.blob[slot] : (void *)&cache.flags;
    if (op ? !*length_out : !cache.have_flags) {
        size_t capacity = op && size > sizeof(cache.blob[slot]) ? sizeof(cache.blob[slot]) : size;
        *result = xsim_csops_status_rpc(pid, op, (uintptr_t)data, capacity, 0, false);
        if (*result) {
            // An undersized blob request needs the server's length header.
            if (*result == -34 && op && capacity == size)
                handled = copy_answer(output, data, 8);
            else if (*result != -34)
                handled = true;
            goto done;
        }
        uint32_t current;
        if (!mach_sq_cs_state_gen(&current) || current != generation ||
                atomic_load_explicit(&write_epoch, memory_order_acquire) != epoch)
            goto done;
        if (!op) {
            cache.have_flags = true;
        } else {
            uint32_t length;
            __builtin_memcpy(&length, cache.blob[slot] + 4, sizeof(length));
            length = __builtin_bswap32(length);
            if (!length) length = 8; // no entitlements: eight zero bytes
            if (length < 8 || length > capacity)
                goto done;
            *length_out = length;
        }
    }
    if (op && size < *length_out) {
        uint32_t header[2] = {0, __builtin_bswap32(*length_out)};
        handled = copy_answer(output, header, sizeof(header));
        *result = -34;
    } else {
        handled = copy_answer(output, data, op ? *length_out : sizeof(cache.flags));
        *result = 0;
    }
done:
    xsim_local_unlock(&cache_lock);
    return handled;
}
#endif

/* Internal authenticated self-invalidation request, before a new writable
 * transition. It grants no status and uses the existing frozen RPC envelope. */
long xsim_signing_prepare_write(uint64_t address,uint64_t size)
{
#if defined(__x86_64__) && !defined(VARIANT_DYLD)
    atomic_fetch_add_explicit(&write_epoch, 1, memory_order_release);
#endif
    return xsim_csops_status_rpc(0,0x58535752U,address,size,0,false);
}
static long status(int32_t pid,uint32_t operation,void *output,size_t size,const void *audit,bool with_audit)
{
    // STATUS always copies a full flags word, including on a cold RPC.
    if (!operation && size < sizeof(uint32_t))
        return -22; // EINVAL
    int result;
#if defined(__x86_64__) && !defined(VARIANT_DYLD)
    if (with_audit || !cached_self(pid, operation, output, size, &result))
#endif
        result=xsim_csops_status_rpc(pid,operation,(uintptr_t)output,size,(uintptr_t)audit,with_audit);
    return result>0 || result < -1000 || result==-32 || result==-70 || result==-74 ? -5:result;
}
long xsim_sys_csops(int32_t pid,uint32_t operation,void *output,size_t size)
{return status(pid,operation,output,size,NULL,false);}
long xsim_sys_csops_audittoken(int32_t pid,uint32_t operation,void *output,size_t size,const void *audit)
{return status(pid,operation,output,size,audit,true);}
long sys_csops(int32_t pid,uint32_t operation,void *output,size_t size)
{return xsim_sys_csops(pid,operation,output,size);}
long sys_csops_audittoken(int32_t pid,uint32_t operation,void *output,size_t size,const void *audit)
{return xsim_sys_csops_audittoken(pid,operation,output,size,audit);}
