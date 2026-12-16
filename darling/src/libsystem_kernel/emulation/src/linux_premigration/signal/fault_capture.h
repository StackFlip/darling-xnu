#ifndef DARLING_FAULT_CAPTURE_H
#define DARLING_FAULT_CAPTURE_H

#include <stdint.h>
#include <stddef.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

// Never dereference interrupted registers. A corrupt or concurrently unmapped
// frame yields an error or short read, even if it straddles a guard page.
static unsigned fault_frames(int pid, uintptr_t sp, uintptr_t fp, uintptr_t out[8])
{
	unsigned count = 0;
	while (count < 8 && sp && fp >= sp && fp - sp < 8u * 1024 * 1024 &&
			fp <= UINTPTR_MAX - 2 * sizeof(uintptr_t) && !(fp % sizeof(uintptr_t))) {
		uintptr_t pair[2];
		struct { void* base; size_t len; } local = { pair, sizeof(pair) },
			remote = { (void*)fp, sizeof(pair) };
		if (LINUX_SYSCALL(__NR_process_vm_readv, pid, &local, 1, &remote, 1, 0) != sizeof(pair) || !pair[1])
			break;
		out[count++] = pair[1];
		if (pair[0] < fp + sizeof(pair))
			break;
		fp = pair[0];
	}
	return count;
}

struct fault_line {
	char bytes[512];
	size_t used;
};

static void fault_char(struct fault_line* line, char c)
{
	if (line->used < sizeof(line->bytes) - 1)
		line->bytes[line->used++] = c;
}

static void fault_text(struct fault_line* line, const char* text)
{
	while (*text)
		fault_char(line, *text++);
}

static void fault_hex(struct fault_line* line, const char* label, uint64_t value)
{
	fault_text(line, label);
	fault_text(line, "0x");
	int shift = 60;
	while (shift && !(value >> shift))
		shift -= 4;
	for (; shift >= 0; shift -= 4)
		fault_char(line, "0123456789abcdef"[(value >> shift) & 15]);
}

static void fault_number(struct fault_line* line, const char* label, int value)
{
	char digits[10];
	unsigned n = 0, magnitude = (unsigned)value;
	fault_text(line, label);
	if (value < 0) {
		fault_char(line, '-');
		magnitude = 0u - magnitude;
	}
	do {
		digits[n++] = '0' + magnitude % 10;
		magnitude /= 10;
	} while (magnitude);
	while (n)
		fault_char(line, digits[--n]);
}

static void fault_write(struct fault_line* line)
{
	line->bytes[line->used++] = '\n';
	size_t sent = 0;
	while (sent < line->used) {
		long n = LINUX_SYSCALL(__NR_write, 2, line->bytes + sent, line->used - sent);
		if (n == -LINUX_EINTR)
			continue;
		if (n <= 0 || (size_t)n > line->used - sent)
			break;
		sent += n;
	}
}
#endif
