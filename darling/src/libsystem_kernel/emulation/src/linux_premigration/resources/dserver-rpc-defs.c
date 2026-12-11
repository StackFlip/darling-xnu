#include <darling/emulation/linux_premigration/resources/dserver-rpc-defs.h>

#include <libsimple/lock.h>

#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pipe.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>

#include <darlingserver/rpc.h>

#ifndef DSERVER_RPC_USE_LOG_FILE
	// CHANGE TO 0 BEFORE COMMITTING
	#define DSERVER_RPC_USE_LOG_FILE 1
#endif

void __dserver_rpc_hooks_push_reply(int socket, const dserver_rpc_hooks_msghdr_t* reply, size_t size) {
	dserver_rpc_call_push_reply_t call = {
		.header = {
			.architecture = dserver_rpc_hooks_get_architecture(),
			.pid = dserver_rpc_hooks_get_pid(),
			.tid = dserver_rpc_hooks_get_tid(),
			.number = dserver_callnum_push_reply,
		},
		.reply = reply->msg_iov->iov_base,
		.reply_size = size,
	};
	dserver_rpc_hooks_iovec_t call_data = {
		.iov_base = &call,
		.iov_len = sizeof(call),
	};
	char controlbuf[DSERVER_RPC_HOOKS_CMSG_SPACE(sizeof(int) * (DSERVER_RPC_REPLY_MAX_FD_COUNT + 1))];
	size_t fd_count = ((reply->msg_control && reply->msg_controllen >= sizeof(dserver_rpc_hooks_cmsghdr_t)) ? (((dserver_rpc_hooks_cmsghdr_t*)reply->msg_control)->cmsg_len - LINUX_CMSG_ALIGN(sizeof(dserver_rpc_hooks_cmsghdr_t))) : 0) / sizeof(int);
	dserver_rpc_hooks_msghdr_t callmsg = {
		.msg_name = dserver_rpc_hooks_get_server_address(),
		.msg_namelen = dserver_rpc_hooks_get_server_address_length(),
		.msg_iov = &call_data,
		.msg_iovlen = 1,
		.msg_control = controlbuf,
		.msg_controllen = DSERVER_RPC_HOOKS_CMSG_LEN(sizeof(int) * (fd_count + 1)),
	};
	int pipe_ends[2];
	long int long_status;
	char tmp;
	dserver_rpc_hooks_cmsghdr_t* cmsg = (void*)&controlbuf[0];
	int* fds = (void*)DSERVER_RPC_HOOKS_CMSG_DATA(cmsg);

	cmsg->cmsg_level = DSERVER_RPC_HOOKS_SOL_SOCKET;
	cmsg->cmsg_type = DSERVER_RPC_HOOKS_SCM_RIGHTS;
	cmsg->cmsg_len = DSERVER_RPC_HOOKS_CMSG_LEN(sizeof(int) * (fd_count + 1));

	// copy over the FDs from the reply
	memcpy(fds, DSERVER_RPC_HOOKS_CMSG_DATA((dserver_rpc_hooks_cmsghdr_t*)reply->msg_control), sizeof(int) * fd_count);

	long_status = sys_pipe(pipe_ends);
	if (long_status < 0) {
		dserver_rpc_hooks_printf("*** sys_pipe failed: %ld ***\n", long_status);
		__simple_abort();
	}

	// give the write end to the server and keep the read end
	fds[fd_count] = pipe_ends[1];

	long_status = dserver_rpc_hooks_send_message(socket, &callmsg);

	if (long_status < 0) {
		dserver_rpc_hooks_printf("*** %d:%d: %s: BAD SEND STATUS: %ld ***\n", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status);
		__simple_abort();
	}

	if (long_status != sizeof(call)) {
		dserver_rpc_hooks_printf("*** %d:%d: %s: BAD SEND LENGTH: %ld (expected %zu) ***\n", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status, sizeof(call));
		__simple_abort();
	}

	// close the write end
	close_internal(pipe_ends[1]);

	// and wait for a byte from the server
	sys_read_nocancel(pipe_ends[0], &tmp, sizeof(tmp));

	close_internal(pipe_ends[0]);
}

#if !defined(VARIANT_DYLD) && DSERVER_RPC_USE_LOG_FILE
static int printf_file = -1;
static libsimple_once_t printf_file_token = LIBSIMPLE_ONCE_INITIALIZER;

static void printf_file_init(void* context) {
	printf_file = LINUX_SYSCALL(__NR_openat, -100 /* AT_FDCWD */, "/tmp/dserver-client-rpc.log", LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_APPEND, 0644);
}
#endif

#define XSIM_RPC_MACH_MSG_INLINE_MAGIC 0x58534D49U
#define XSIM_MACH_INLINE_MAX 2048U

struct xsim_mach_inline_req_meta {
	uint32_t magic;
	uint16_t send_inline_len;
	uint16_t recv_inline_cap;
};

struct xsim_mach_inline_req_packet {
	dserver_rpc_call_mach_msg_overwrite_t base;
	struct xsim_mach_inline_req_meta meta;
};

struct xsim_mach_inline_reply_hdr {
	dserver_rpc_reply_mach_msg_overwrite_t base;
	uint32_t magic;
	uint16_t recv_inline_len;
	uint16_t reserved;
};

_Static_assert(sizeof(dserver_rpc_call_mach_msg_overwrite_t) == 56, "unexpected call_mach_msg_overwrite size");
_Static_assert(sizeof(struct xsim_mach_inline_req_meta) == 8, "unexpected req meta size");
_Static_assert(sizeof(struct xsim_mach_inline_reply_hdr) == 16, "unexpected inline reply hdr size");

int xsim_dserver_rpc_mach_msg_overwrite_inline(
	void* msg,
	int32_t option,
	uint32_t send_size,
	uint32_t rcv_size,
	uint32_t rcv_name,
	uint32_t timeout,
	uint32_t priority,
	void* rcv_msg,
	uint16_t send_inline_len,
	uint16_t recv_inline_cap,
	int* handled_out
) {
	*handled_out = 0;

	if (send_inline_len > XSIM_MACH_INLINE_MAX || recv_inline_cap > XSIM_MACH_INLINE_MAX) {
		return 0;
	}

	void* effective_rcv = (rcv_msg != NULL) ? rcv_msg : msg;
	if (recv_inline_cap > 0 && effective_rcv == NULL) {
		recv_inline_cap = 0;
	}
	if (send_inline_len == 0 && recv_inline_cap == 0) {
		return 0;
	}

	int server_socket = dserver_rpc_hooks_get_socket();

	struct xsim_mach_inline_req_packet req = {
		.base = {
			.header = {
				.architecture = dserver_rpc_hooks_get_architecture(),
				.pid = dserver_rpc_hooks_get_pid(),
				.tid = dserver_rpc_hooks_get_tid(),
				.number = dserver_callnum_mach_msg_overwrite,
			},
			.body = {
				.msg = (uint64_t)(uintptr_t)msg,
				.option = option,
				.send_size = send_size,
				.rcv_size = rcv_size,
				.rcv_name = rcv_name,
				.timeout = timeout,
				.priority = priority,
				.rcv_msg = (uint64_t)(uintptr_t)rcv_msg,
			},
		},
		.meta = {
			.magic = XSIM_RPC_MACH_MSG_INLINE_MAGIC,
			.send_inline_len = send_inline_len,
			.recv_inline_cap = recv_inline_cap,
		},
	};

	dserver_rpc_hooks_iovec_t call_iov[2] = {
		{ .iov_base = &req, .iov_len = sizeof(req) },
		{ .iov_base = msg, .iov_len = send_inline_len },
	};
	dserver_rpc_hooks_msghdr_t callmsg = {
		.msg_name = dserver_rpc_hooks_get_server_address(),
		.msg_namelen = dserver_rpc_hooks_get_server_address_length(),
		.msg_iov = call_iov,
		.msg_iovlen = (send_inline_len > 0) ? 2 : 1,
		.msg_control = NULL,
		.msg_controllen = 0,
	};

	long int long_status = dserver_rpc_hooks_send_message(server_socket, &callmsg);
	if (long_status == -LINUX_EFAULT) {
		*handled_out = 0;
		return 0;
	}
	if (long_status == dserver_rpc_hooks_get_interrupt_status()) {
		*handled_out = 1;
		return (int)long_status;
	}
	if (long_status < 0) {
		*handled_out = 1;
		dserver_rpc_hooks_printf("*** %d:%d: %s: BAD SEND STATUS: %ld ***\n", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status);
		return (int)long_status;
	}

	size_t expected_send = sizeof(req) + (size_t)send_inline_len;
	if ((size_t)long_status != expected_send) {
		*handled_out = 1;
		dserver_rpc_hooks_printf("*** %d:%d: %s: BAD SEND LENGTH: %ld (expected %zu) ***\n", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status, expected_send);
		return dserver_rpc_hooks_get_communication_error_status();
	}

	union {
		struct xsim_mach_inline_reply_hdr hdr;
		unsigned char bytes[sizeof(struct xsim_mach_inline_reply_hdr) + XSIM_MACH_INLINE_MAX];
		dserver_s2c_call_t s2c;
	} reply_msg;
	int fds[1];
	char controlbuf[DSERVER_RPC_HOOKS_CMSG_SPACE(sizeof(fds))];

	dserver_rpc_hooks_iovec_t reply_data = {
		.iov_base = &reply_msg,
		.iov_len = sizeof(reply_msg),
	};
	dserver_rpc_hooks_msghdr_t replymsg = {
		.msg_name = NULL,
		.msg_namelen = 0,
		.msg_iov = &reply_data,
		.msg_iovlen = 1,
		.msg_control = controlbuf,
		.msg_controllen = sizeof(controlbuf),
	};

retry_receive:
	replymsg.msg_controllen = sizeof(controlbuf);
	long_status = dserver_rpc_hooks_receive_message(server_socket, &replymsg);
	if (long_status == dserver_rpc_hooks_get_interrupt_status()) {
		goto retry_receive;
	}
	*handled_out = 1;
	if (long_status < 0) {
		dserver_rpc_hooks_printf("*** %d:%d: %s: BAD RECEIVE STATUS: %ld ***\n", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status);
		return (int)long_status;
	}
	if ((size_t)long_status < sizeof(dserver_rpc_replyhdr_t) ||
	    reply_msg.hdr.base.header.number != dserver_callnum_mach_msg_overwrite) {
		dserver_rpc_hooks_printf("*** %d:%d: %s: BAD RECEIVE MESSAGE: length=%ld number=%d ***\n",
			dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status,
			((size_t)long_status >= sizeof(dserver_rpc_replyhdr_t)) ? (int)reply_msg.hdr.base.header.number : -1);
		return dserver_rpc_hooks_get_communication_error_status();
	}

	if ((size_t)long_status >= sizeof(struct xsim_mach_inline_reply_hdr) &&
	    reply_msg.hdr.magic == XSIM_RPC_MACH_MSG_INLINE_MAGIC) {
		uint16_t recv_len = reply_msg.hdr.recv_inline_len;
		if (recv_len > recv_inline_cap ||
		    (size_t)long_status != sizeof(struct xsim_mach_inline_reply_hdr) + (size_t)recv_len) {
			dserver_rpc_hooks_printf("*** %d:%d: %s: BAD INLINE REPLY: length=%ld recv_len=%u cap=%u ***\n",
				dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status, recv_len, recv_inline_cap);
			return dserver_rpc_hooks_get_communication_error_status();
		}
		if (recv_len > 0) {
			dserver_rpc_hooks_memcpy(effective_rcv, reply_msg.bytes + sizeof(struct xsim_mach_inline_reply_hdr), recv_len);
		}
		return reply_msg.hdr.base.header.code;
	}

	if ((size_t)long_status == sizeof(dserver_rpc_reply_mach_msg_overwrite_t)) {
		return reply_msg.hdr.base.header.code;
	}

	dserver_rpc_hooks_printf("*** %d:%d: %s: BAD REPLY LENGTH: %ld ***\n", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status);
	return dserver_rpc_hooks_get_communication_error_status();
}

void __attribute__((visibility("default"))) __dserver_rpc_hooks_printf(const char* format, ...) {
	va_list args;
	va_start(args, format);
#if defined(VARIANT_DYLD) || !DSERVER_RPC_USE_LOG_FILE
	__simple_vprintf(format, args);
#else
	libsimple_once(&printf_file_token, printf_file_init, NULL);
	__simple_vfprintf(printf_file, format, args);
#endif
	va_end(args);
}
