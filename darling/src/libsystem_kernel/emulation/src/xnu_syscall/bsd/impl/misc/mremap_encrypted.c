#include <darling/emulation/xnu_syscall/bsd/impl/misc/mremap_encrypted.h>

#include <sys/errno.h>

/*
 * BSD syscall 489: mremap_encrypted (FairPlay decryption registration).
 *
 * On real iOS/macOS this asks the kernel to set up on-the-fly decryption for an
 * encrypted segment of a Mach-O. dyld also calls it for a load command with
 * cryptid 0, which means "not encrypted": there is nothing to do then.
 *
 * Anything else needs Apple's decryption module. Without it XNU answers
 * ENOTSUP, and dyld reports that it cannot load the program.
 */
long sys_mremap_encrypted(void* addr, unsigned long len, unsigned int cryptid, unsigned int cputype, unsigned int cpusubtype)
{
	(void)addr;
	(void)len;
	(void)cputype;
	(void)cpusubtype;
	return cryptid == 0 ? 0 : -ENOTSUP;
}
