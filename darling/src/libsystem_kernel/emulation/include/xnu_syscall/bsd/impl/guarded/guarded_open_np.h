#ifndef LINUX_GUARDED_OPEN_H
#define LINUX_GUARDED_OPEN_H

#include <stdint.h>

struct iovec;

#define XSIM_GUARD_CLOSE      (1u << 0)
#define XSIM_GUARD_DUP        (1u << 1)
#define XSIM_GUARD_SOCKET_IPC (1u << 2)
#define XSIM_GUARD_FILEPORT   (1u << 3)
#define XSIM_GUARD_WRITE      (1u << 4)
#define XSIM_GUARD_REQUIRED   (XSIM_GUARD_DUP)
#define XSIM_GUARD_ALL        (XSIM_GUARD_CLOSE | XSIM_GUARD_DUP | \
                               XSIM_GUARD_SOCKET_IPC | XSIM_GUARD_FILEPORT | \
                               XSIM_GUARD_WRITE)

#define XSIM_FD_CLOFORK 2

#define XSIM_O_DP_GETRAWENCRYPTED   0x0001
#define XSIM_O_DP_GETRAWUNENCRYPTED 0x0002

long sys_guarded_open_np(const char* filename, const uint64_t* guardid, unsigned int guardflags, int flags, unsigned int mode);
long sys_guarded_open_dprotected_np(const char* filename, const uint64_t* guardid, unsigned int guardflags, int flags, int dpclass, int dpflags, unsigned int mode);
long xsim_change_fdguard_np(int fd, const uint64_t* guard, unsigned int guardflags, const uint64_t* nguard, unsigned int nguardflags, int* fdflagsp);
long sys_guarded_write_np(int fd, const uint64_t* guard, const void* cbuf, unsigned long nbyte);
long sys_guarded_pwrite_np(int fd, const uint64_t* guard, const void* buf, unsigned long nbyte, long long offset);
long sys_guarded_writev_np(int fd, const uint64_t* guard, struct iovec* iovp, int iovcnt);

int xsim_fdguard_has_attr(int fd, unsigned int attr);
int xsim_fdguard_is_guarded(int fd);
long xsim_fdguard_install(int fd, uint64_t guard, unsigned int attrs, int clofork);
long xsim_fdguard_remove_guarded(int fd, uint64_t guard);
void xsim_fdguard_remove_on_close(int fd);
void xsim_fdguard_postfork_child(void);
long xsim_fd_is_open(int fd);

#endif // LINUX_GUARDED_OPEN_H
