#ifndef _DARLING_EMULATION_MACH_SQ_H_
#define _DARLING_EMULATION_MACH_SQ_H_

#include <stdbool.h>
#include <stdint.h>
#include <mach/message.h>

// Simple messages a task sends to its own ports, and receives from them, without darlingserver.
// The ports stay darlingserver's; only the message queue of a port the server put in shared-queue mode
// lives in memory the task shares with the server (darlingserver/mach-sq.h). Anything this code does
// not cover goes to the server as before.

// at libsystem_kernel initialization: reads the kill switch DARLING_MACH_SERVER=1
void mach_sq_init(const char* envp[]);

// before an RPC that creates a receive right for this task: makes sure the task has its region
void mach_sq_prepare(void);

// mach_msg_overwrite_trap(): returns true when the call was done here (`*result` set), false when it
// has to go to the server unchanged
bool mach_sq_msg(mach_msg_header_t* msg, mach_msg_option_t option, mach_msg_size_t send_size,
		mach_msg_size_t rcv_size, mach_port_name_t rcv_name, mach_msg_timeout_t timeout,
		mach_msg_header_t* rcv_msg, mach_msg_return_t* result);

// from the suspend and sigexc signal handlers, for a signal not caused by this thread: if the thread is
// between making a message visible and waking its waiter, keeps the signal to be raised again right
// after the wake and returns true (the handler then returns at once)
struct linux_siginfo;
bool mach_sq_defer_signal(int linux_signum, const struct linux_siginfo* info);

#if defined(__x86_64__) && !defined(VARIANT_DYLD)
bool mach_sq_thread_state_clean(uint32_t* death_gen_out);
bool mach_sq_cs_state_gen(uint32_t* cs_gen_out);
bool mach_sq_scan_request(const mach_msg_header_t* msg, mach_msg_option_t option, mach_msg_size_t send_size,
		mach_msg_size_t rcv_size, mach_port_name_t reply, void* dst, uint32_t* generation,
		bool* capture, mach_msg_return_t* result);
void mach_sq_scan_reply(const void* dst, mach_port_name_t reply, uint32_t generation);
bool mach_sq_scan_deallocate(mach_port_name_t target, mach_port_name_t name, int* result);
uint32_t mach_sq_sandbox_gen(void);
void mach_sq_scan_start(void);
void mach_sq_scan_end(void);
#else
static inline void mach_sq_scan_end(void) {}
#endif

// The calling task's published audit pidversion, or zero without a stable identity.
uint32_t mach_sq_exec_generation(int pid);

// in the child of a fork: the region was not inherited
void mach_sq_postfork_child(void);

#endif // _DARLING_EMULATION_MACH_SQ_H_
