#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define ULF_NO_ERRNO 0x01000000U
#define ULF_DEADLINE 0x02000000U
#define UL_COMPARE_AND_WAIT 1U
#define UL_UNFAIR_LOCK 2U
#define UL_COMPARE_AND_WAIT_SHARED 3U

extern int xsim_ulock_wait(uint32_t, void*, uint64_t, uint32_t);
extern int __ulock_wait2(uint32_t, void*, uint64_t, uint64_t, uint64_t);
extern int xsim_ulock_wake(uint32_t, void*, uint64_t);

static int word, raw, error, calls, allow_error;
static int overflow_mode, overflow_depth;
static int overflow_addrs[260];

int* __error(void)
{
	if (!allow_error)
		abort();
	++calls;
	return &error;
}

int xsim_original___ulock_wait(uint32_t op, void* addr, uint64_t value, uint32_t timeout)
{
	if (overflow_mode) {
		assert(op == (UL_UNFAIR_LOCK | ULF_NO_ERRNO));
		int d = overflow_depth++;
		if (d < 256) {
			int r = xsim_ulock_wait(UL_UNFAIR_LOCK | ULF_NO_ERRNO, &overflow_addrs[d], 0, 0);
			assert(r == (d == 255 ? 1 : 0));
		} else if (d == 256) {
			/* Table is full (256 slotted active, 1 overflow active):
			 * - New distinct-address wait & wait2 overflow cleanly and return 1.
			 * - Existing slotted address (&overflow_addrs[0]) returns active (1) + overflow (1) == 2. */
			assert(xsim_ulock_wait(UL_UNFAIR_LOCK | ULF_NO_ERRNO, &overflow_addrs[257], 0, 0) == 1);
			assert(__ulock_wait2(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &overflow_addrs[258], 0, 0, 0) == 1);
			assert(xsim_ulock_wait(UL_UNFAIR_LOCK | ULF_NO_ERRNO, &overflow_addrs[0], 0, 0) == 2);
		}
		return 1;
	}
	assert(op == (UL_UNFAIR_LOCK | ULF_NO_ERRNO));
	assert(addr == &word && value == 17 && timeout == 23);
	return raw;
}

int xsim_original___ulock_wait2(uint32_t op, void* addr, uint64_t value, uint64_t timeout, uint64_t value2)
{
	if (overflow_mode) {
		assert(op == (UL_COMPARE_AND_WAIT | ULF_NO_ERRNO));
		assert(addr == &overflow_addrs[258] && !value && !timeout && !value2);
		return 1;
	}
	assert(addr == &word && value == 17);
	if (op == (UL_COMPARE_AND_WAIT_SHARED | ULF_NO_ERRNO)) {
		assert(!timeout && !value2);
	} else if (!timeout) {
		// libplatform's untimed path. Nest a legacy wait while this one is active.
		assert(op == (UL_COMPARE_AND_WAIT | ULF_NO_ERRNO) && !value2);
		assert(xsim_ulock_wait(UL_UNFAIR_LOCK | ULF_NO_ERRNO, addr, 17, 23) == 1);
	} else {
		assert(op == (UL_UNFAIR_LOCK | ULF_NO_ERRNO | ULF_DEADLINE));
		assert(timeout == (1ULL << 40) && value2 == (1ULL << 41));
	}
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
	int result;
	if (wait == 2)
		result = __ulock_wait2(op | ULF_DEADLINE, &word, 17, 1ULL << 40, 1ULL << 41);
	else if (wait)
		result = xsim_ulock_wait(op, &word, 17, 23);
	else
		result = xsim_ulock_wake(op, &word, 0);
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
		for (int wait = 0; wait <= 2; ++wait) {
			check(UL_UNFAIR_LOCK | ULF_NO_ERRNO, wait);
			check(UL_UNFAIR_LOCK, wait);
		}
	}
	raw = 1;
	assert(__ulock_wait2(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &word, 17, 0, 0) == 0);
	assert(__ulock_wait2(UL_COMPARE_AND_WAIT_SHARED, &word, 17, 0, 0) == 1);

	/* Fill all 256 slots and confirm overflow waits return 1 (not -EAGAIN), then recover to exact 0. */
	overflow_mode = 1;
	overflow_depth = 0;
	assert(xsim_ulock_wait(UL_UNFAIR_LOCK | ULF_NO_ERRNO, &overflow_addrs[259], 0, 0) == 0);
	overflow_mode = 0;
	assert(overflow_depth == 259);

	/* Verify normal waits return exact 0 once overflow drains. */
	raw = 1;
	assert(__ulock_wait2(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &word, 17, 0, 0) == 0);
	assert(xsim_ulock_wait(UL_UNFAIR_LOCK | ULF_NO_ERRNO, &word, 17, 23) == 0);
	puts("ulock: mixed wait counts, overflow safety, deadlines, raw returns and errno access passed");
}
