#include <darling/emulation/xnu_syscall/bsd/impl/xattr/getattrlistat.h>

#define HAS_PATH 1
#ifdef VARIANT_DYLD
#define FUNC_NAME sys_getattrlistat
#else
#define FUNC_NAME xsim_original_sys_getattrlistat
#endif

#include <darling/emulation/xnu_syscall/bsd/helper/xattr/getattrlist_generic.c>
