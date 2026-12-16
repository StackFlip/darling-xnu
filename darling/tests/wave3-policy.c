#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

// Keep the production copyin/copyout and try locks. Only the transport
// and published server generation are supplied by the fixture.
#define _XSIM_LINUX_COMPAT_H_
#define _DARLING_EMULATION_MACH_SQ_H_
#define xsim_syscall(n,a,b,c,d,e,f) syscall(n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),(long)(f))
#define __darling_fast_getpid getpid
static uint32_t generation = 1;
static int status_calls, sandbox_calls, authorize = 1, invalidate;

static bool mach_sq_cs_state_gen(uint32_t* value)
{
	*value = generation;
	return true;
}
static uint32_t mach_sq_sandbox_gen(void) { return generation; }
int xsim_csops_status_rpc(int32_t pid, uint32_t op, uint64_t data, uint64_t size, uint64_t audit, bool with_audit)
{
	assert(pid == 0 && !op && size >= 4 && !audit && !with_audit);
	++status_calls;
	*(uint32_t*)data = generation;
	return 0;
}
static int xsim_sandbox_rpc(unsigned operation, uint64_t policy, int request, uint64_t address,
		uint64_t token, int pid, uint64_t* value)
{
	assert(!operation && policy && request == 2 && address && !token && !pid);
	++sandbox_calls;
	if (invalidate) ++generation;
	*value = authorize;
	return 0;
}
#include "csops_status.c"
#include "sandbox.inc"

static void status_sizes(void)
{
	uint32_t out[2] = {0, 99};
	for (int warm = 0; warm < 2; ++warm) {
		for (unsigned n = 0; n < 4; ++n) {
			out[0] = 42;
			assert(xsim_sys_csops(0, 0, out, n) == -22 && out[0] == 42);
		}
		assert(!xsim_sys_csops(0, 0, out, 4) && out[0] == generation && out[1] == 99);
		assert(status_calls == 1);
	}
	++generation;
	assert(!xsim_sys_csops(0, 0, out, 4) && out[0] == generation && status_calls == 2);
}

static void query(const char* key)
{
	char op[64] = {key[0], key[1]};
	uint64_t result = 0;
	struct sandbox_query q = {.pid = getpid(), .result = (uintptr_t)&result, .operation = (uintptr_t)op};
	assert(!xsim_sys_sandbox_ms("Sandbox", 2, &q));
}

static void collisions(void)
{
	// Each pair has the same byte sum. Since 33 == 1 modulo 32,
	// even the old direct-mapped table put all five in one slot.
	const char* keys[] = {"az", "by", "cx", "dw", "ev"};
	for (int pass = 0; pass < 2; ++pass)
		for (unsigned i = 0; i < 4; ++i) query(keys[i]);
	assert(sandbox_calls == 4);
	query(keys[4]);
	query(keys[3]);
	assert(sandbox_calls == 5);
	query(keys[0]);
	assert(sandbox_calls == 6);
	++generation;
	query(keys[0]);
	assert(sandbox_calls == 7);
	xsim_sandbox_postfork_child();
	query(keys[0]);
	assert(sandbox_calls == 8);
	authorize = 0;
	query("bb"); query("bb");
	assert(sandbox_calls == 10);
	authorize = 1;
	invalidate = 1;
	query("cc");
	invalidate = 0;
	query("cc");
	assert(sandbox_calls == 12);
	generation = 0;
	query("cc"); query("cc");
	assert(sandbox_calls == 14);
}

int main(void)
{
	status_sizes();
	collisions();
	puts("policy: status sizes and sandbox collisions passed");
}
