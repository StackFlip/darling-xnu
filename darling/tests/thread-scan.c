// Run with run-thread-scan.py <Darling CMake build directory>.
#ifdef NATIVE_DRIVER
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/syscall.h>
extern void mach_sq_scan_end(void);
extern void mach_sq_postfork_child(void);
static volatile sig_atomic_t delivered;
static void interrupt_flush(int sig)
{
	mach_sq_scan_end();
	delivered = sig;
}
int send_signal(void)
{
	signal(SIGUSR1, interrupt_flush);
	raise(SIGUSR1);
	return delivered == SIGUSR1;
}
int fork_pending(void)
{
	pid_t child = fork();
	if (!child) {
		mach_sq_postfork_child();
		mach_sq_scan_end();
		_exit(0);
	}
	int status;
	return child > 0 && waitpid(child, &status, 0) == child && status == 0;
}

long linux_syscall(long a, long b, long c, long d, long e, long f, int nr)
{
	return syscall(nr, a, b, c, d, e, f);
}

int __darling_fast_gettid(void) { return syscall(SYS_gettid); }
int __darling_fast_getpid(void) { return getpid(); }
void __simple_abort(void) { abort(); }
void __simple_printf(const char* message, ...) { puts(message); }

extern int test_scan(void);
extern int test_csops(void);
extern int test_sandbox(void);

int main(void)
{
	int line = test_scan();
	if (!line)
		line = test_csops();
	if (!line) line = test_sandbox();
	if (line)
		fprintf(stderr, "thread-scan.c failure at line %d\n", line);
	return line != 0;
}
#else
#include "../src/libsystem_kernel/emulation/src/xnu_syscall/mach/impl/mach_sq.c"
#include "../src/libsystem_kernel/emulation/xsim/csops_status.c"
#include "../src/libsystem_kernel/emulation/xsim/sandbox.c"
#include <mach/i386/ndr_def.h>
extern int send_signal(void);
extern int fork_pending(void);
static int inject, interrupted;
static dsq_q_region_t writable;

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

mach_port_t mach_task_self_ = 99;
static dsq_s_region_t region;
static uint32_t ports[513];
static int batches, singles, fallback;
static xsim_port_batch_t saved;

int xsim_dserver_rpc_port_batch(const xsim_port_batch_t* batch)
{
	saved = *batch;
	++batches;
	if (inject) interrupted = send_signal();
	return fallback ? -LINUX_ENOSYS : 0;
}

int dserver_rpc_mach_port_deallocate(uint32_t target, uint32_t name)
{
	++singles;
	return 0;
}

int test_scan(void)
{
	sq_view.s = &region;
	sq_view.q = &writable;
	sq_state = SQ_STATE_READY;
	sq_pid = __darling_fast_getpid();
	uint32_t gen = 0;
	bool capture = false;
	mach_msg_return_t result = -1;
	int code = -1;
	CHECK(!mach_sq_thread_state_clean(&gen));
	region.hdr.flags = DSQ_FLAG_TASK_STATE;
	region.hdr.thread_death_gen = 23;
	for (unsigned i = 0; i < 512; ++i)
		ports[i] = i + 100;

	__Request__thread_get_state_t req = {0};
	req.Head.msgh_bits = MACH_MSGH_BITS(19, 21);
	req.Head.msgh_id = 3402;
	req.Head.msgh_local_port = 77;
	req.Head.msgh_remote_port = 99;
	req.NDR = NDR_record;
	union {
		unsigned char bytes[300];
		__Reply__thread_get_state_t reply;
	} out;
	CHECK(!mach_sq_scan_request(&req.Head, 3, 24, 64, 77, &out, &gen, &capture, &result));
	CHECK(capture && gen == 23);
	__Reply__task_threads_t list = {0};
	list.Head.msgh_bits = MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(0, 18);
	list.Head.msgh_local_port = 77;
	list.Head.msgh_size = 56;
	list.Head.msgh_id = 3502;
	list.msgh_body.msgh_descriptor_count = 1;
	list.act_list.type = MACH_MSG_OOL_PORTS_DESCRIPTOR;
	list.act_list.disposition = 17;
	list.act_list.address = ports;
	list.act_list.count = list.act_listCnt = 512;
	list.NDR = NDR_record;
	mach_sq_scan_reply(&list, 77, gen);

	req.Head.msgh_id = 3603;
	req.Head.msgh_remote_port = 100;
	req.flavor = 4;
	req.old_stateCnt = 42;
	__builtin_memset(&out, 0xab, sizeof(out));
	CHECK(mach_sq_scan_request(&req.Head, 3, 40, 216, 77, &out, &gen, &capture, &result));
	CHECK(!result && out.bytes[216] == 0xab && out.bytes[212] == 8);
	CHECK(out.reply.Head.msgh_size == 208 && out.reply.Head.msgh_id == 3703);
	CHECK(out.reply.Head.msgh_bits == 0x1200 && out.reply.Head.msgh_local_port == 77);
	CHECK(!out.reply.Head.msgh_remote_port && !out.reply.RetCode && out.reply.old_stateCnt == 42);
	for (unsigned i = 0; i < 42; ++i)
		CHECK(!out.reply.old_state[i]);
	CHECK(!mach_sq_scan_request(&req.Head, 3 | (3 << 24), 40, 260, 77, &out, &gen, &capture, &result));
	CHECK(writable.synthesized_hits == 1);
	mach_sq_scan_reply(&list, 77, gen);

	for (unsigned i = 0; i < 512; ++i) {
		CHECK(mach_sq_scan_deallocate(99, ports[i], &code) && !code);
		CHECK(batches == (i + 1) / 256);
	}
	CHECK(saved.count == 256 && saved.names[255] == 611);
	mach_sq_scan_reply(&list, 77, gen);
	CHECK(mach_sq_scan_deallocate(99, 103, &code));
	CHECK(!mach_sq_scan_deallocate(99, 103, &code));
	CHECK(batches == 3 && saved.count == 1 && saved.names[0] == 103);
	mach_sq_scan_reply(&list, 77, gen);
	CHECK(!mach_sq_scan_deallocate(99, 13, &code) && batches == 3);
	mach_sq_scan_reply(&list, 77, gen);
	CHECK(!mach_sq_scan_deallocate(123, 101, &code) && batches == 3);

	mach_sq_scan_reply(&list, 77, gen);
	req.Head.msgh_remote_port = 42;
	CHECK(!mach_sq_scan_request(&req.Head, 3, 40, 216, 77, &out, &gen, &capture, &result));
	req.Head.msgh_remote_port = 100;
	mach_sq_scan_reply(&list, 77, gen);
	CHECK(!mach_sq_scan_request(&req.Head, 3 | MACH_RCV_TIMEOUT, 40, 216, 77, &out, &gen, &capture, &result));
	mach_sq_scan_reply(&list, 77, gen);
	CHECK(!mach_sq_scan_request(&req.Head, 3, 40, 216, 76, &out, &gen, &capture, &result));
	mach_sq_scan_reply(&list, 77, gen);
	req.flavor = 1;
	CHECK(!mach_sq_scan_request(&req.Head, 3, 40, 216, 77, &out, &gen, &capture, &result));
	req.flavor = 4;
	mach_sq_scan_reply(&list, 77, gen);
	region.hdr.thread_state_dirty = 1;
	CHECK(!mach_sq_scan_request(&req.Head, 3, 40, 216, 77, &out, &gen, &capture, &result));
	region.hdr.thread_state_dirty = 0;
	mach_sq_scan_reply(&list, 77, gen);
	region.hdr.thread_state_dirty = 0x80000000u;
	CHECK(!mach_sq_scan_request(&req.Head, 3, 40, 216, 77, &out, &gen, &capture, &result));
	region.hdr.thread_state_dirty = 0;
	mach_sq_scan_reply(&list, 77, gen);
	// The target died after task_threads and before thread_get_state.
	++region.hdr.thread_death_gen;
	CHECK(!mach_sq_scan_request(&req.Head, 3, 40, 216, 77, &out, &gen, &capture, &result));
	region.hdr.thread_death_gen = gen;
	mach_sq_scan_reply(&list, 77, gen);
	CHECK(!mach_sq_scan_request(&req.Head, 3, 40, 215, 77, &out, &gen, &capture, &result));
	mach_sq_scan_reply(&list, 77, gen);
	req.old_stateCnt = 41;
	CHECK(!mach_sq_scan_request(&req.Head, 3, 40, 216, 77, &out, &gen, &capture, &result));
	mach_sq_scan_reply(&list, 77, gen);
	CHECK(mach_sq_scan_deallocate(99, 108, &code));
	req.Head.msgh_id = 3402;
	req.Head.msgh_remote_port = 99;
	capture = false;
	CHECK(!mach_sq_scan_request(&req.Head, 3, 24, 64, 77, &out, &gen, &capture, &result));
	CHECK(capture && batches == 4 && saved.count == 1 && saved.names[0] == 108);
	list.act_list.count = list.act_listCnt = 257;
	mach_sq_scan_reply(&list, 77, gen);
	inject = 1;
	for (unsigned i = 0; i < 257; ++i)
		CHECK(mach_sq_scan_deallocate(99, ports[i], &code) && !code);
	inject = 0;
	CHECK(interrupted && batches == 6 && saved.count == 1 && saved.names[0] == ports[256]);
	mach_sq_scan_reply(&list, 77, gen);
	CHECK(mach_sq_scan_deallocate(99, ports[0], &code));
	CHECK(fork_pending());
	mach_sq_scan_end();
	CHECK(batches == 7 && saved.count == 1);
	mach_sq_scan_reply(&list, 77, gen);
	mach_sq_scan_start();
	CHECK(!mach_sq_scan_deallocate(99, ports[1], &code));
	list.act_list.count = list.act_listCnt = 513;
	mach_sq_scan_reply(&list, 77, gen);
	CHECK(!mach_sq_scan_deallocate(99, 104, &code));
	list.act_list.count = list.act_listCnt = 512;
	mach_sq_scan_reply(&list, 77, gen);
	fallback = 1;
	CHECK(mach_sq_scan_deallocate(99, 104, &code));
	mach_sq_scan_end();
	CHECK(batches == 8 && singles == 1);
	mach_sq_scan_reply(&list, 77, gen);
	mach_sq_postfork_child();
	CHECK(!mach_sq_scan_deallocate(99, 102, &code));
	return 0;
}

static int calls;
int dserver_rpc_csops_status(int32_t pid, uint32_t op, uint64_t output, uint64_t size, uint64_t audit, bool with_audit)
{
	++calls;
	if (with_audit || (pid && pid != __darling_fast_getpid()))
		return -3;
	if (op == 0x58535752U)
		return 0;
	if (!op) {
		*(uint32_t*)output = 42;
		return 0;
	}
	if (op == 16 && size >= 75395) {
		uint32_t header[] = {0x7271defa, __builtin_bswap32(75395)};
		__builtin_memcpy((void*)output, header, 8);
		((unsigned char*)output)[75394] = 123;
		return 0;
	}
	if (op != 7)
		return -45;
	if (size < 8)
		return -34;
	uint32_t bytes[] = {size >= 12 ? 0x7171defa : 0, 0x0c000000, 0xdeadbeef};
	__builtin_memcpy((void*)output, bytes, size < 12 ? 8 : 12);
	return size < 12 ? -34 : 0;
}

int test_csops(void)
{
	sq_view.s = &region;
	sq_view.q = &writable;
	sq_state = SQ_STATE_READY;
	sq_pid = __darling_fast_getpid();
	uint32_t a[4] = {0};
	CHECK(!sys_csops(0, 0, a, 0) && a[0] == 42 && calls == 1);
	a[0] = 0;
	CHECK(!sys_csops(sq_pid, 0, a, 4) && a[0] == 42 && calls == 1);
	CHECK(sys_csops(-1, 0, a, 4) == -3 && calls == 2);
	CHECK(sys_csops_audittoken(0, 0, a, 4, a) == -3 && calls == 3);
	CHECK(sys_csops(0, 7, a, 8) == -34 && calls == 4 && !a[0] && a[1] == 0x0c000000);
	CHECK(!sys_csops(0, 7, a, 16) && a[2] == 0xdeadbeef && calls == 5);
	a[2] = 0;
	CHECK(sys_csops(0, 7, a, 8) == -34 && calls == 5 && !a[0] && a[1] == 0x0c000000 && !a[2]);
	CHECK(!sys_csops(0, 7, a, 16) && a[2] == 0xdeadbeef && calls == 5);
	static unsigned char large[75395];
	CHECK(!sys_csops(0, 16, large, sizeof(large)) && large[75394] == 123 && calls == 6);
	large[75394] = 0;
	CHECK(!sys_csops(0, 16, large, sizeof(large)) && large[75394] == 123 && calls == 6);
	CHECK(!sys_csops(0, 7, a, 16) && a[2] == 0xdeadbeef && calls == 6);
	CHECK(sys_csops(0, 7, a, 7) == -34 && calls == 7);
	++region.hdr.cs_state_gen;
	CHECK(!sys_csops(0, 0, a, 4) && calls == 8);
	CHECK(!xsim_signing_prepare_write(0, 1) && calls == 9);
	CHECK(!sys_csops(0, 0, a, 4) && calls == 10);
	xsim_csops_postfork_child();
	CHECK(!sys_csops(0, 0, a, 4) && calls == 11);
	return 0;
}

static int sandbox_calls, denial;
int dserver_rpc_sandbox(uint32_t operation,uint64_t policy,int32_t request,uint64_t address,
                        uint64_t token,int32_t child_pid,uint64_t *value)
{
	++sandbox_calls;
	struct sandbox_query *q = (void*)address;
	if (denial) return denial;
	if (q->pid != sq_pid || q->control) return -3;
	if (q->argument == 1) return -14;
	if (!*(char*)q->argument) return -78;
	*(uint64_t*)q->result = 0;
	*value = 1;
	return 0;
}

int test_sandbox(void)
{
	uint64_t result = 1;
	struct sandbox_query q = {(uintptr_t)&result,sq_pid,(uintptr_t)"file-read-data",1,(uintptr_t)"/a",0};
	region.hdr.sandbox_state_gen = 1;
#define QUERY() xsim_sys_sandbox_ms("Sandbox",2,&q)
	CHECK(!QUERY() && !result && sandbox_calls == 1);
	q.argument = (uintptr_t)"/b";
	result = 1;
	CHECK(!QUERY() && !result && sandbox_calls == 1);
	q.argument = 1;
	CHECK(QUERY() == -14 && sandbox_calls == 2);
	q.argument = (uintptr_t)"";
	CHECK(QUERY() == -78 && sandbox_calls == 3);
	q.argument = (uintptr_t)"/a";
	q.control = 0x40000000;
	CHECK(QUERY() == -3 && sandbox_calls == 4);
	q.control = 0;
	++q.pid;
	CHECK(QUERY() == -3 && sandbox_calls == 5);
	--q.pid;
	region.hdr.sandbox_state_gen = 0;
	CHECK(!QUERY() && sandbox_calls == 6); // Tracing
	denial = -45;
	CHECK(QUERY() == -45 && sandbox_calls == 7); // Confinement
	region.hdr.sandbox_state_gen = 2;
	CHECK(QUERY() == -45 && QUERY() == -45 && sandbox_calls == 9);
	denial = 0;
	CHECK(!QUERY() && !QUERY() && sandbox_calls == 10);
	return 0;
}
#endif
