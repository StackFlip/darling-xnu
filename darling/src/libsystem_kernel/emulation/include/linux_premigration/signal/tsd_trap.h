/*
This file is part of Darling.

Copyright (C) 2026 Lubos Dolezel

Darling is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

Darling is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Darling.  If not, see <http://www.gnu.org/licenses/>.
*/

#ifndef _DARLING_TSD_TRAP_H_
#define _DARLING_TSD_TRAP_H_

#include <stdbool.h>
#include <stdint.h>

// Darling-private ARM64 encoding: dyld replaces a Darwin `mrs Xd, TPIDRRO_EL0`
// that it cannot rewrite in place by `udf #(0xda00 + d)`. UDF (Arm
// Architecture Reference Manual, DDI 0487) is permanently undefined, so the
// encoding space cannot hold real code. The SIGILL handler recognizes the word,
// writes the Darwin TSD base into Xd, and skips the instruction.
#define DARLING_TSD_TRAP_BASE 0x0000DA00u
#define DARLING_TSD_TRAP_MASK 0xFFFFFFE0u

// Builds the trapping instruction for destination register `reg` (0-31).
static inline uint32_t darling_tsd_trap_encode(uint32_t reg)
{
	return DARLING_TSD_TRAP_BASE | (reg & 0x1F);
}

// True if `insn` is a TSD trap; stores the destination register (31 is XZR,
// whose write is discarded) in `*reg`.
static inline bool darling_tsd_trap_decode(uint32_t insn, uint32_t* reg)
{
	if ((insn & DARLING_TSD_TRAP_MASK) != DARLING_TSD_TRAP_BASE)
		return false;
	*reg = insn & 0x1F;
	return true;
}

// Size of a thread's TSD array on ARM64: 512 external and 256 internal keys (libpthread's types_internal.h).
// Linux never maps an address this low for a program that did not ask for it.
#define DARLING_TSD_SIZE (768ULL * 8)

// Decodes unmodified Darwin ARM64 TSD access sequences that fault with
// SIGSEGV near NULL on Linux/aarch64 because hardware TPIDRRO_EL0 reads as 0:
//   mrs xN, TPIDRRO_EL0
//   [optional: and xN, xN, #~7 (0x927DF000) / #0xfffffffffff8 (0x927DB000) / mov xM, xN]
//   ldr{,u} {w,x}M, [xN, #imm]  or  ldr {w,x}M, [xN, {w,x}K{, extend #scale}] (libdyld's __tlv_get_addr)
// Inspects up to `count` instructions ending at the faulting PC instruction,
// verifying `cur_reg` traces directly back to `mrs xK, TPIDRRO_EL0` without
// intervening branches/calls or writes to `cur_reg`.
static inline bool darling_tpidrro_sigsegv_decode(
	const uint32_t* insns,
	uint32_t count,
	const uint64_t regs[31],
	uint64_t fault_addr,
	uint32_t* out_rt,
	uint32_t* out_rn,
	uint64_t* out_offset,
	bool* out_is_64bit)
{
	if (!insns || count == 0 || fault_addr >= DARLING_TSD_SIZE)
		return false;

	uint32_t insn = insns[count - 1];
	bool is_64 = false;
	uint64_t offset = 0;

	if ((insn & 0xFFC00000u) == 0xB9400000u) {
		is_64 = false;
		offset = ((uint64_t)((insn >> 10) & 0xFFFu)) << 2;
	} else if ((insn & 0xFFC00000u) == 0xF9400000u) {
		is_64 = true;
		offset = ((uint64_t)((insn >> 10) & 0xFFFu)) << 3;
	} else if ((insn & 0xFFE00C00u) == 0xB8400000u || (insn & 0xFFE00C00u) == 0xF8400000u) {
		int32_t simm9 = (int32_t)((insn >> 12) & 0x1FFu);
		if (simm9 & 0x100)
			simm9 |= ~0x1FF;
		if (simm9 < 0)
			return false;
		is_64 = (insn & 0x40000000u) != 0;
		offset = (uint64_t)simm9;
	} else if ((insn & 0xBFE00C00u) == 0xB8600800u) {
		// The load has not run, so the index register still has its value. Register 31 is XZR here.
		uint32_t rm = (insn >> 16) & 0x1Fu;
		uint64_t index = rm == 31 ? 0 : regs[rm];
		is_64 = (insn & 0x40000000u) != 0;
		switch ((insn >> 13) & 7u) {
			case 2: index = (uint32_t)index; break;                    // UXTW
			case 3: case 7: break;                                     // LSL, SXTX
			case 6: index = (uint64_t)(int64_t)(int32_t)index; break;  // SXTW
			default: return false;
		}
		offset = (insn & 0x1000u) ? index << (is_64 ? 3 : 2) : index;
	} else {
		return false;
	}

	uint32_t rn = (insn >> 5) & 0x1Fu;
	uint32_t rt = insn & 0x1Fu;
	if (rn >= 31 || regs[rn] >= 4096ULL || regs[rn] + offset != fault_addr)
		return false;

	uint32_t cur_reg = rn;
	for (uint32_t idx = count - 1; idx > 0; --idx) {
		uint32_t prev = insns[idx - 1];
		if ((prev & 0xFFFFFFE0u) == 0xD53BD060u && (prev & 0x1Fu) == cur_reg) {
			*out_rt = rt;
			*out_rn = rn;
			*out_offset = offset;
			*out_is_64bit = is_64;
			return true;
		}
		if (((prev & 0xFFFFFC00u) == 0x927DB000u || (prev & 0xFFFFFC00u) == 0x927DF000u) &&
		    (prev & 0x1Fu) == cur_reg) {
			cur_reg = (prev >> 5) & 0x1Fu;
			if (cur_reg >= 31)
				return false;
			continue;
		}
		if ((prev & 0xFFE0FFE0u) == 0xAA0003E0u && (prev & 0x1Fu) == cur_reg) {
			cur_reg = (prev >> 16) & 0x1Fu;
			if (cur_reg >= 31)
				return false;
			continue;
		}
		/* Reject branches/calls/traps or writes to the tracked register. */
		if ((prev & 0x7C000000u) == 0x14000000u ||
		    (prev & 0xFE000000u) == 0xD6000000u ||
		    (prev & 0xFF000000u) == 0x54000000u ||
		    (prev & 0x7E000000u) == 0x34000000u ||
		    (prev & 0x7E000000u) == 0x36000000u ||
		    (prev & 0xFFE0001Fu) == 0xD4000001u)
			return false;
		bool is_store_only =
		    ((prev & 0xBFC00000u) == 0xB9000000u) ||
		    ((prev & 0xBFE00C00u) == 0xB8000000u) ||
		    ((prev & 0xFFE0001Fu) == 0xF100001Fu) ||
		    ((prev & 0xFFE0001Fu) == 0xEB00001Fu);
		if (!is_store_only && (prev & 0x1Fu) == cur_reg)
			return false;
	}

	return false;
}

#endif // _DARLING_TSD_TRAP_H_
