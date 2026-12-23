#ifndef LINUX_GETRUSAGE_H
#define LINUX_GETRUSAGE_H

long sys_getrusage(int who, void* rusage);

// The structures are the same, but ru_maxrss, after the two times, counts kilobytes on Linux and bytes on Darwin.
static inline void rusage_linux_to_bsd(void* rusage)
{
	((long*) rusage)[4] *= 1024;
}

#endif // LINUX_GETRUSAGE_H
