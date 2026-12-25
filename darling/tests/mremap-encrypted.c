/*
 * mremap_encrypted() accepts a program that is not encrypted and refuses one
 * that is. See mremap-encrypted.md for how to build and run this test.
 */
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(x)                                                         \
	do {                                                                 \
		if (!(x)) {                                                      \
			fprintf(stderr, "line %d: %s errno=%d\n", __LINE__, #x, errno); \
			return 1;                                                    \
		}                                                                \
	} while (0)

int main(void)
{
	CHECK(syscall(SYS_mremap_encrypted, NULL, 0, 0, 0, 0) == 0);
	errno = 0;
	CHECK(syscall(SYS_mremap_encrypted, NULL, 0, 1, 0, 0) == -1 && errno == ENOTSUP);
	puts("mremap-encrypted: ok");
	return 0;
}
