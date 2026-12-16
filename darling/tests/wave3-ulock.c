#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define ULF_NO_ERRNO 0x01000000U
#define UL_UNFAIR_LOCK 2U

extern int xsim_ulock_wait(uint32_t, void*, uint64_t, uint32_t);
extern int xsim_ulock_wake(uint32_t, void*, uint64_t);

static int word, raw, error, calls, allow_error;

int* __error(void)
{
	if (!allow_error)
		abort();
	++calls;
	return &error;
}

int xsim_original___ulock_wait(uint32_t op, void* addr, uint64_t value, uint32_t timeout)
{
	assert(op == (UL_UNFAIR_LOCK | ULF_NO_ERRNO));
	assert(addr == &word && value == 17 && timeout == 23);
	return raw;
}

int xsim_original___ulock_wake(uint32_t op, void* addr, uint64_t value)
{
	assert(op == (UL_UNFAIR_LOCK | ULF_NO_ERRNO));
	assert(addr == &word && !value);
	return raw;
}

static void check(uint32_t op, int wait)
{
	error = 97;
	calls = 0;
	allow_error = !(op & ULF_NO_ERRNO) && raw < 0;
	int result = wait ? xsim_ulock_wait(op, &word, 17, 23) : xsim_ulock_wake(op, &word, 0);
	// The wait stub's 1 denotes success with no other waiters here.
	int success = wait && raw == 1 ? 0 : raw;
	assert(result == (allow_error ? -1 : success));
	assert(calls == allow_error && error == (allow_error ? -raw : 97));
}

int main(void)
{
	const int results[] = { -2, -35, 0, 1, 7 };
	for (unsigned i = 0; i < sizeof(results) / sizeof(*results); ++i) {
		raw = results[i];
		for (int wait = 0; wait <= 1; ++wait) {
			check(UL_UNFAIR_LOCK | ULF_NO_ERRNO, wait);
			check(UL_UNFAIR_LOCK, wait);
		}
	}
	puts("ulock: wait and wake raw returns and errno access passed");
}
