/* Prototype adapter for Darling's statically linked dyld syscall wrapper.
 * Only file-signature commands are changed. Other operations call the original
 * wrapper through a checked trampoline. See tools/patch_darling_dyld.py.
 */
#include "codesign.h"

typedef long (*darling_pread)(int, void *, int, int64_t);
typedef long (*darling_fcntl)(int, int, long);


long xsim_fcntl(int fd, int cmd, long argument);

extern long sys_pread_nocancel(int, void *, int, int64_t);
extern long xsim_dyld_fcntl_original(int, int, long);

static long read_from_darling(void *context, void *buffer, int length, int64_t offset) {
    darling_pread read_at = sys_pread_nocancel;
    return read_at((int)(intptr_t)context, buffer, length, offset);
}

long xsim_fcntl(int fd, int cmd, long argument) {
    if (cmd == 83 || cmd == 97) {
        return xsim_register_file_signature(read_from_darling, (void *)(intptr_t)fd,
                                            (struct xsim_file_signature *)argument);
    }
    darling_fcntl original = xsim_dyld_fcntl_original;
    return original(fd, cmd, argument);
}
