#include <stdint.h>
#include "mach_msg2.h"

extern int xsim_original_mkfifoat(int, const char *, unsigned short);
extern int xsim_original_mknodat(int, const char *, unsigned short, int);

__attribute__((visibility("default")))
int mkfifoat(int directory, const char *path, unsigned short mode)
{
    return xsim_original_mkfifoat(directory, path, mode);
}

__attribute__((visibility("default")))
int mknodat(int directory, const char *path, unsigned short mode, int device)
{
    return xsim_original_mknodat(directory, path, mode, device);
}

extern __typeof__(mach_msg2_internal) xsim_original_mach_msg2_internal;

__attribute__((visibility("default")))
int mach_msg2_internal(void *data, uint64_t options, uint64_t bits_and_send_size,
                       uint64_t remote_and_local, uint64_t voucher_and_id,
                       uint64_t descriptors_and_receive_port,
                       uint64_t receive_size_and_priority, uint64_t timeout)
{
    return xsim_original_mach_msg2_internal(data, options, bits_and_send_size,
        remote_and_local, voucher_and_id, descriptors_and_receive_port,
        receive_size_and_priority, timeout);
}

extern int xsim_original_mach_vm_map(uint32_t, uint64_t *, uint64_t, uint64_t, int,
                                      uint32_t, uint64_t, int, int, int, int);
extern int xsim_original_mach_vm_protect(uint32_t, uint64_t, uint64_t, int, int);
extern int xsim_original_mach_vm_deallocate(uint32_t, uint64_t, uint64_t);
extern int xsim_original_mach_vm_purgable_control(uint32_t, uint64_t, int, int *);
extern int xsim_original_mach_make_memory_entry_64(uint32_t, uint64_t *, uint64_t, int,
                                                   uint32_t *, uint32_t);
extern int xsim_original___ulock_wait(uint32_t, void *, uint64_t, uint32_t);
extern int xsim_original___ulock_wait2(uint32_t, void *, uint64_t, uint64_t, uint64_t);
extern int xsim_original___ulock_wake(uint32_t, void *, uint64_t);
extern uint64_t xsim_original_mach_generate_activity_id(uint32_t, int, uint64_t *);
extern int xsim_original_host_create_mach_voucher_trap(uint32_t, void *, int, uint32_t *);
extern int xsim_original_getiopolicy_np(int, int);

__attribute__((visibility("default")))
int mach_vm_map(uint32_t target, uint64_t *address, uint64_t size, uint64_t mask,
                int flags, uint32_t object, uint64_t offset, int copy,
                int cur_prot, int max_prot, int inherit)
{
    return xsim_original_mach_vm_map(target, address, size, mask, flags, object,
                                     offset, copy, cur_prot, max_prot, inherit);
}

__attribute__((visibility("default")))
int mach_vm_protect(uint32_t target, uint64_t address, uint64_t size, int set_maximum,
                    int new_protection)
{
    return xsim_original_mach_vm_protect(target, address, size, set_maximum, new_protection);
}

__attribute__((visibility("default")))
int mach_vm_deallocate(uint32_t target, uint64_t address, uint64_t size)
{
    return xsim_original_mach_vm_deallocate(target, address, size);
}

__attribute__((visibility("default")))
int mach_vm_purgable_control(uint32_t target, uint64_t address, int control, int *state)
{
    return xsim_original_mach_vm_purgable_control(target, address, control, state);
}

__attribute__((visibility("default")))
int mach_make_memory_entry_64(uint32_t target, uint64_t *size, uint64_t offset,
                              int permission, uint32_t *object_handle, uint32_t parent_entry)
{
    return xsim_original_mach_make_memory_entry_64(target, size, offset, permission,
                                                   object_handle, parent_entry);
}

__attribute__((visibility("default")))
int __ulock_wait(uint32_t operation, void *addr, uint64_t value, uint32_t timeout)
{
    return xsim_original___ulock_wait(operation, addr, value, timeout);
}

__attribute__((visibility("default")))
int __ulock_wait2(uint32_t operation, void *addr, uint64_t value, uint64_t timeout, uint64_t value2)
{
    return xsim_original___ulock_wait2(operation, addr, value, timeout, value2);
}

__attribute__((visibility("default")))
int __ulock_wake(uint32_t operation, void *addr, uint64_t wake_value)
{
    return xsim_original___ulock_wake(operation, addr, wake_value);
}

__attribute__((visibility("default")))
uint64_t mach_generate_activity_id(uint32_t task, int count, uint64_t *activity_id)
{
    return xsim_original_mach_generate_activity_id(task, count, activity_id);
}

__attribute__((visibility("default")))
int host_create_mach_voucher_trap(uint32_t host, void *recipes, int recipes_size,
                                  uint32_t *voucher)
{
    return xsim_original_host_create_mach_voucher_trap(host, recipes, recipes_size, voucher);
}

__attribute__((visibility("default")))
int getiopolicy_np(int iotype, int scope)
{
    return xsim_original_getiopolicy_np(iotype, scope);
}

/* dyld does not change inheritance. */
__attribute__((visibility("default")))
long sys_minherit(void *address, unsigned long size, int inheritance)
{
    return -78; /* ENOSYS */
}
