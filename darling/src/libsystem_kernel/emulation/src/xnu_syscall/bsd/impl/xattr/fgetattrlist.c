#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fgetattrlist.h>

#define HAS_PATH 0
#ifdef VARIANT_DYLD
#define FUNC_NAME sys_fgetattrlist
#else
#define FUNC_NAME xsim_original_sys_fgetattrlist
#endif

#include <darling/emulation/xnu_syscall/bsd/helper/xattr/getattrlist_generic.c>
