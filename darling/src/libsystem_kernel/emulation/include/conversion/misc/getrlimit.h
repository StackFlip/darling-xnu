#ifndef DARLING_CONVERSION_MISC_GETRLIMIT
#define DARLING_CONVERSION_MISC_GETRLIMIT

struct xnu_rlimit
{
	unsigned long long rlim_cur;
	unsigned long long rlim_max;
	long _dummy[20];
};

enum {
	LINUX_RLIMIT_CPU = 0,
	LINUX_RLIMIT_FSIZE,
	LINUX_RLIMIT_DATA,
	LINUX_RLIMIT_STACK,
	LINUX_RLIMIT_CORE,
	LINUX_RLIMIT_RSS,
	LINUX_RLIMIT_NPROC,
	LINUX_RLIMIT_NOFILE,
	LINUX_RLIMIT_MEMLOCK,
	LINUX_RLIMIT_AS,
	LINUX_RLIMIT_LOCKS,
	LINUX_RLIMIT_SIGPENDING,
	LINUX_RLIMIT_MSGQUEUE,
	LINUX_RLIMIT_NICE,
	LINUX_RLIMIT_RTPRIO,
	LINUX_RLIMIT_RTTIME,
};

enum {
	BSD_RLIMIT_CPU = 0,
	BSD_RLIMIT_FSIZE,
	BSD_RLIMIT_DATA,
	BSD_RLIMIT_STACK,
	BSD_RLIMIT_CORE,
	BSD_RLIMIT_AS,
	BSD_RLIMIT_MEMLOCK,
	BSD_RLIMIT_NPROC,
	BSD_RLIMIT_NOFILE,
	BSD_RLIMIT_POSIX = 0x1000
};

// Darwin's RLIM_INFINITY is 2^63 - 1 (xnu bsd/sys/resource.h); Linux uses ~0.
#define XNU_RLIM_INFINITY 0x7fffffffffffffffULL
#define LINUX_RLIM_INFINITY (~0ULL)

// Darwin's OPEN_MAX (sys/syslimits.h). getrlimit and getdtablesize never
// report an RLIMIT_NOFILE value above it.
#define DARWIN_OPEN_MAX 10240

unsigned int rlimit_bsd_to_linux(unsigned int which);

static inline unsigned long long rlim_linux_to_bsd(unsigned long long value)
{
	return value > XNU_RLIM_INFINITY ? XNU_RLIM_INFINITY : value;
}

static inline unsigned long long rlim_bsd_to_linux(unsigned long long value)
{
	return value == XNU_RLIM_INFINITY ? LINUX_RLIM_INFINITY : value;
}

// "No core file" is a limit of 0 on Darwin. With 0, Linux still starts the crash handler that core_pattern names,
// and the dead process waits for it. With 1 it does not (do_coredump() in fs/coredump.c), so 0 is stored as 1.
static inline unsigned long long core_limit_linux_to_bsd(unsigned long long value)
{
	return value == 1 ? 0 : value;
}

static inline unsigned long long core_limit_bsd_to_linux(unsigned long long value)
{
	return value == 0 ? 1 : value;
}

#endif // DARLING_CONVERSION_MISC_GETRLIMIT
