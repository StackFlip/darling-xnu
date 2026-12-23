#include "spawnattr.h"
#include <stddef.h>
#include <sys/errno.h>
#include <sys/spawn.h>
#include <sys/spawn_internal.h>

int xsim_spawnattr_check_description(const void *description)
{
    const struct _posix_spawn_args_desc *desc=description;
    if (!desc) return 0;
    if (!desc->attr_size) return desc->attrp ? EINVAL : 0;
    if (!desc->attrp) return EFAULT;
    /* Reject unrecognized allocation layouts before reading an attribute.
     * The public wrapper describes the whole structure. */
    if (desc->attr_size != sizeof(struct _posix_spawnattr)) return ENOTSUP;
    const struct _posix_spawnattr *attr=desc->attrp;
    /* The stored Darwin roles 1..4 have exact category/role answers.
     * Current scheduler-policy queries remain explicitly unsupported.
     * Scheduling stays at the accepted uniform model (promotion: none). */
    switch (attr->psa_apptype) {
    case 0: case 0x100: case 0x200: case 0x300: case 0x400: case 0x600: break;
    default: return ENOTSUP;
    }
    if ((int)attr->psa_darwin_role < 0 || (int)attr->psa_darwin_role > 4) return ENOTSUP;
    /* XNU kern_exec.c:2621-2641/task_policy.c:2175-2176: a clamp
     * needs a separate backend; reject before any port or file effect. */
    if (attr->psa_qos_clamp) return ENOTSUP;
    return 0;
}

extern int __iopolicysys(int, void *);
extern int *__error(void);

/* The host GET wrapper overwrites errno with -1 after the standard syscall
 * stub has already converted a negative kernel error. Keep that conversion
 * intact; only a successful call may supply a policy value. */
int xsim_getiopolicy_np(int type, int scope)
{
    struct { int scope, type, policy; } request = {scope, type, 0};
    int result = __iopolicysys(1, &request);
    if (result == -1) return -1;
    if (result != 0) { *__error() = result; return -1; }
    return request.policy;
}
int getiopolicy_np(int type, int scope)
{
    return xsim_getiopolicy_np(type, scope);
}
