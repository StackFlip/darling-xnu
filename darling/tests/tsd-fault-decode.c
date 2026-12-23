/*
 * Host test of darling_tpidrro_sigsegv_decode(): the loads that Darwin arm64 code does right after reading
 * TPIDRRO_EL0, and look-alikes that must stay ordinary faults.
 *
 *   cc -Wall -Wextra -o tsd-fault-decode darling/tests/tsd-fault-decode.c && ./tsd-fault-decode
 */
#include "../src/libsystem_kernel/emulation/include/linux_premigration/signal/tsd_trap.h"
#include <stdio.h>

#define MRS(t) (0xD53BD060u | (t))
#define AND_LOW3(d, n) (0x927DF000u | (n) << 5 | (d))
#define LDR_X_IMM(t, n, imm) (0xF9400000u | (imm) / 8 << 10 | (n) << 5 | (t))
#define LDR_REG(w_or_x, t, n, m, option, s) \
	((w_or_x) | (m) << 16 | (option) << 13 | (s) << 12 | (n) << 5 | (t))
#define LDR_W 0xB8600800u
#define LDR_X 0xF8600800u
enum { UXTW = 2, LSL = 3, SXTW = 6, SXTX = 7 };

static int failures;

struct result { bool ok; uint32_t rt, rn; uint64_t offset; bool is_64; };

static struct result decode(const uint32_t* insns, uint32_t count, const uint64_t* regs, uint64_t addr)
{
	struct result r = {0};
	r.ok = darling_tpidrro_sigsegv_decode(insns, count, regs, addr, &r.rt, &r.rn, &r.offset, &r.is_64);
	return r;
}

static void expect(const char* name, struct result r, bool ok, uint32_t rt, uint32_t rn, uint64_t offset, bool is_64)
{
	bool good = r.ok == ok && (!ok || (r.rt == rt && r.rn == rn && r.offset == offset && r.is_64 == is_64));
	printf("%s %s\n", good ? "PASS" : "FAIL", name);
	failures += !good;
}

/* `mrs x17; and x17, x17, #~7; <load>` with x16 = index and x17 = 0. */
static struct result tlv(uint32_t load, uint64_t index, uint64_t addr)
{
	uint64_t regs[31] = {0};
	regs[16] = index;
	const uint32_t code[] = { 0xB9400810u, MRS(17), AND_LOW3(17, 17), load };
	return decode(code, 4, regs, addr);
}

int main(void)
{
	uint64_t regs[31] = {0};

	/* dyld_sim: mrs x8; and x8, x8, #0xfffffffffff8; ldr w8, [x8, #0x18] */
	const uint32_t dyld_sim[] = { MRS(8), 0x927DB108u, 0xB9401908u };
	expect("dyld_sim", decode(dyld_sim, 3, regs, 0x18), true, 8, 8, 0x18, false);

	/* libdyld's __tlv_get_addr: ldr w16, [x0, #8]; mrs x17; and x17, x17, #~7; ldr x17, [x17, x16, lsl #3] */
	expect("__tlv_get_addr", tlv(0xF8707A31u, 0x102, 0x810), true, 17, 17, 0x810, true);
	expect("last thread key, register", tlv(0xF8707A31u, 767, 767 * 8), true, 17, 17, 767 * 8, true);
	expect("offset not scaled", tlv(LDR_REG(LDR_X, 17, 17, 16, LSL, 0), 0x18, 0x18), true, 17, 17, 0x18, true);
	expect("32-bit load scales by 4", tlv(LDR_REG(LDR_W, 17, 17, 16, LSL, 1), 6, 0x18), true, 17, 17, 0x18, false);
	expect("uxtw ignores the upper half", tlv(LDR_REG(LDR_X, 17, 17, 16, UXTW, 1), 0xFFFFFFFF00000003, 0x18), true, 17, 17, 0x18, true);
	expect("sxtx", tlv(LDR_REG(LDR_X, 17, 17, 16, SXTX, 1), 3, 0x18), true, 17, 17, 0x18, true);
	expect("xzr as index", tlv(LDR_REG(LDR_X, 17, 17, 31, LSL, 1), 5, 0), true, 17, 17, 0, true);
	expect("index that wraps, as in the CPU", tlv(0xF8707A31u, 0x2000000000000003, 0x18), true, 17, 17, 0x18, true);
	const uint32_t last_imm[] = { MRS(9), AND_LOW3(9, 9), LDR_X_IMM(10u, 9u, 767u * 8) };
	expect("last thread key, immediate", decode(last_imm, 3, regs, 767 * 8), true, 10, 9, 767 * 8, true);

	/* Ordinary faults. */
	expect("index past the thread keys", tlv(0xF8707A31u, 768, 768 * 8), false, 0, 0, 0, false);
	expect("negative sxtw index", tlv(LDR_REG(LDR_X, 17, 17, 16, SXTW, 1), 0xFFFFFFFF, (uint64_t)-8), false, 0, 0, 0, false);
	expect("other fault address", tlv(0xF8707A31u, 0x102, 0x818), false, 0, 0, 0, false);
	expect("reserved extend option", tlv(LDR_REG(LDR_X, 17, 17, 16, 0u, 1), 3, 0x18), false, 0, 0, 0, false);
	expect("store", tlv(0xF8307A31u, 0x102, 0x810), false, 0, 0, 0, false);
	expect("sign-extending load", tlv(0xB8B07A31u, 3, 0xC), false, 0, 0, 0, false);
	expect("vector load", tlv(0xFC707A31u, 3, 0x18), false, 0, 0, 0, false);
	expect("prefetch", tlv(0xF8B07A31u, 3, 0x18), false, 0, 0, 0, false);
	const uint32_t no_mrs[] = { 0xB9400810u, 0xD503201Fu, AND_LOW3(17, 17), 0xF8707A31u };
	regs[16] = 3;
	expect("null pointer without a TSD read", decode(no_mrs, 4, regs, 0x18), false, 0, 0, 0, false);
	const uint32_t rewritten[] = { MRS(17), 0xD2800011u /* mov x17, #0 */, 0xF8707A31u };
	expect("base overwritten since the TSD read", decode(rewritten, 3, regs, 0x18), false, 0, 0, 0, false);
	const uint32_t good[] = { MRS(17), AND_LOW3(17, 17), 0xF8707A31u };
	regs[17] = 0x10000;
	expect("base is not zero", decode(good, 3, regs, 0x10018), false, 0, 0, 0, false);

	return failures != 0;
}
