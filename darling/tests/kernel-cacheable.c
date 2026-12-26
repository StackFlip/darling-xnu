/*
 * The kernel library must be acceptable for Apple's builder of a simulator's shared cache.
 *
 * See kernel-cacheable.md.
 */
#include <dlfcn.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
	Dl_info info;
	if (dladdr((const void *)&getppid, &info) == 0) {
		printf("FAIL no library holds getppid\n");
		return 1;
	}
	const struct mach_header_64 *kernel = info.dli_fbase;
	unsigned long size = 0;
	int failures = 0;
	printf("library: %s\n", info.dli_fname);

	const int interposes = getsectiondata(kernel, "__DATA", "__interpose", &size) != NULL;
	printf("%s the library interposes nothing\n", interposes ? "FAIL" : "PASS");
	failures += interposes;

	size = 0;
	const int recorded = getsectiondata(kernel, "__DATA", "__libc_record", &size) != NULL && size == 2 * sizeof(void *);
	printf("%s it keeps the record for older simulator runtimes\n", recorded ? "PASS" : "FAIL");
	failures += !recorded;

	printf("RESULT: %s\n", failures ? "FAIL" : "PASS");
	return failures != 0;
}
