#ifndef XSIM_SPAWNATTR_H
#define XSIM_SPAWNATTR_H

/* Checks the attributes in a struct _posix_spawn_args_desc and returns a
 * positive Darwin errno, to be negated at the syscall boundary. No child or
 * SETEXEC side effect occurs here. */
int xsim_spawnattr_check_description(const void *);

#endif
