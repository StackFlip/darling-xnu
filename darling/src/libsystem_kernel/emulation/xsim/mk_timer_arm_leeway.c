/* Match the public trap ABI; preserve all flags for the XNU implementation. */
#include "xsim_linux_compat.h"
#include <stdint.h>
int xsim_mk_timer_arm_leeway(uint32_t name, uint64_t flags,
                            uint64_t expire_time, uint64_t leeway)
{
    return dserver_rpc_mk_timer_arm_leeway(name, expire_time, leeway, flags);
}
