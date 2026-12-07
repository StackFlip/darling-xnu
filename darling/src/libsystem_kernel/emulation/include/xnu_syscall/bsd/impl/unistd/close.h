#ifndef LINUX_CLOSE_H
#define LINUX_CLOSE_H

long sys_close(int fd);
long sys_close_nocancel(int fd);

long close_internal(int fd);
long xsim_close_fd_bypass_user_guard(int fd);

#endif // LINUX_CLOSE_H
