#include <darling/emulation/linux_premigration/resources/dserver-rpc-defs.h>

#include <libsimple/lock.h>

#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/iovec.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/pipe.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/read.h>
#include <darling/emulation/linux_premigration/ext/sys/linux_time.h>

#include <darlingserver/rpc.h>

// Keep missing operations visible without entering the RPC machinery or
// flooding stderr when a caller probes the same optional feature repeatedly.
int xsim_unavailable_rpc(const char *name, unsigned char *reported)
{
	if (!__atomic_exchange_n(reported, 1, __ATOMIC_RELAXED))
		__simple_fprintf(2, "XSIM_UNSUPPORTED_RPC name=%s errno=ENOSYS\n", name);
	return -LINUX_ENOSYS;
}

#ifndef DSERVER_RPC_USE_LOG_FILE
	// Logging RPC errors to a hard-coded, unbounded host file is a debugging aid only.
	// Pass -DDSERVER_RPC_USE_LOG_FILE=1 to enable it.
	#define DSERVER_RPC_USE_LOG_FILE 0
#endif

#ifndef DSERVER_RPC_SPIN_DEFAULT
	#define DSERVER_RPC_SPIN_DEFAULT 24
#endif

int __dserver_rpc_spin = DSERVER_RPC_SPIN_DEFAULT;

// every thread starts with no debt (dserver-rpc-defs.h)
struct dserver_rpc_spin_state __dserver_rpc_spin_states[DSERVER_RPC_SPIN_SLOTS];

unsigned int dserver_rpc_spin_now_us(void) {
	struct timespec ts;
	// through the vDSO where Darling uses it, a system call otherwise; if the clock cannot be read, every call
	// looks like it came right after the previous one and only the debt decides
	if (__linux_clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0;
	}
	return (unsigned int)ts.tv_sec * 1000000u + (unsigned int)(ts.tv_nsec / 1000);
}

#ifdef LINUX_ABI_GUEST_BIG_ENDIAN

#define RPC_MAX_IOVECS 4

// Converts the control messages in a buffer between the guest's byte order and Linux's, in place: the headers, and the
// descriptors of SCM_RIGHTS messages. Their layout is the same in both (32-bit words).
static void convert_control(void* control, size_t length, bool to_linux)
{
	char* p = control;
	char* const end = p + length;

	while (p + sizeof(struct bsd_cmsghdr) <= end) {
		struct bsd_cmsghdr* cmsg = (struct bsd_cmsghdr*)p;
		if (to_linux) {
			const uint32_t cmsg_len = cmsg->cmsg_len;
			if (cmsg->cmsg_level == LINUX_SOL_SOCKET && cmsg->cmsg_type == DSERVER_RPC_HOOKS_SCM_RIGHTS && cmsg_len >= sizeof(*cmsg) && p + cmsg_len <= end)
				linux_le32_array(cmsg->cmsg_data, (cmsg_len - sizeof(*cmsg)) / sizeof(uint32_t));
			linux_le32_array(cmsg, 3);
			if (cmsg_len < sizeof(*cmsg))
				break;
			p += BSD_CMSG_ALIGN(cmsg_len);
		} else {
			linux_le32_array(cmsg, 3);
			const uint32_t cmsg_len = cmsg->cmsg_len;
			if (cmsg->cmsg_level == LINUX_SOL_SOCKET && cmsg->cmsg_type == DSERVER_RPC_HOOKS_SCM_RIGHTS && cmsg_len >= sizeof(*cmsg) && p + cmsg_len <= end)
				linux_le32_array(cmsg->cmsg_data, (cmsg_len - sizeof(*cmsg)) / sizeof(uint32_t));
			if (cmsg_len < sizeof(*cmsg))
				break;
			p += BSD_CMSG_ALIGN(cmsg_len);
		}
	}
}

// The Linux copy of a message header in the guest's byte order, with its I/O vectors
static int linux_message(const struct bsd_msghdr* message, struct linux_msghdr* lmessage, struct linux_iovec* liov)
{
	if (message->msg_iovlen < 0 || message->msg_iovlen > RPC_MAX_IOVECS)
		return -LINUX_EINVAL;
	for (int i = 0; i < message->msg_iovlen; i++) {
		liov[i].iov_base = (unsigned long)message->msg_iov[i].iov_base;
		liov[i].iov_len = message->msg_iov[i].iov_len;
	}
	lmessage->msg_name = (unsigned long)message->msg_name;
	lmessage->msg_namelen = message->msg_namelen;
	lmessage->msg_iov = (unsigned long)liov;
	lmessage->msg_iovlen = message->msg_iovlen;
	lmessage->msg_control = (unsigned long)message->msg_control;
	lmessage->msg_controllen = message->msg_controllen;
	lmessage->msg_flags = 0;
	return 0;
}

long __dserver_rpc_guest_sendmsg(int socket, const struct bsd_msghdr* message, int flags)
{
	struct linux_msghdr lmessage;
	struct linux_iovec liov[RPC_MAX_IOVECS];
	long ret = linux_message(message, &lmessage, liov);
	if (ret < 0)
		return ret;

	// the caller may send the same message again (after EINTR), so its control data is restored afterwards
	if (message->msg_control)
		convert_control(message->msg_control, message->msg_controllen, true);
#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL(LINUX_SYS_SENDMSG, socket, &lmessage, flags);
#else
	ret = LINUX_SYSCALL(__NR_sendmsg, socket, &lmessage, flags);
#endif
	if (message->msg_control)
		convert_control(message->msg_control, message->msg_controllen, false);
	return ret;
}

long __dserver_rpc_guest_recvmsg(int socket, struct bsd_msghdr* message, int flags)
{
	struct linux_msghdr lmessage;
	struct linux_iovec liov[RPC_MAX_IOVECS];
	long ret = linux_message(message, &lmessage, liov);
	if (ret < 0)
		return ret;

#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL(LINUX_SYS_RECVMSG, socket, &lmessage, flags);
#else
	ret = LINUX_SYSCALL(__NR_recvmsg, socket, &lmessage, flags);
#endif
	if (ret < 0)
		return ret;

	message->msg_controllen = lmessage.msg_controllen;
	message->msg_flags = lmessage.msg_flags;
	if (message->msg_control)
		convert_control(message->msg_control, message->msg_controllen, false);
	return ret;
}

#endif // LINUX_ABI_GUEST_BIG_ENDIAN

// DARLING_RPC_SPIN=<n> (0 to 4096) sets __dserver_rpc_spin for the program (read once, at libsystem_kernel's start)
void dserver_rpc_spin_init(const char* envp[]) {
	static const char setting[] = "DARLING_RPC_SPIN=";

	for (unsigned long i = 0; envp != NULL && envp[i] != NULL; i++) {
		unsigned long k = 0;
		while (setting[k] != '\0' && envp[i][k] == setting[k])
			k++;
		if (setting[k] != '\0')
			continue;
		int n = 0;
		const char* v = envp[i] + k;
		while (*v >= '0' && *v <= '9' && n <= 4096)
			n = n * 10 + (*v++ - '0');
		if (*v == '\0' && v != envp[i] + k)
			__dserver_rpc_spin = (n > 4096) ? 4096 : n;
	}
}

void __dserver_rpc_hooks_push_reply(int socket, const dserver_rpc_hooks_msghdr_t* reply, size_t size) {
	dserver_rpc_call_push_reply_t call = {
		.header = {
			.architecture = dserver_rpc_hooks_get_architecture(),
			.pid = dserver_rpc_hooks_get_pid(),
			.tid = dserver_rpc_hooks_get_tid(),
			.number = dserver_callnum_push_reply,
		},
		.reply = (uint64_t)(uintptr_t)reply->msg_iov->iov_base,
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

#if defined(__x86_64__) && !defined(VARIANT_DYLD)
#include <darlingserver/port-batch.h>

// Both custom RPCs use the shared receive hook, which consumes S2C calls
// before returning the final reply. Keep room for its largest message and fd.
int xsim_dserver_rpc_port_batch(const xsim_port_batch_t* batch)
{
	size_t length = xsim_port_batch_size(batch->count);
	if (!length)
		return -LINUX_EINVAL;
	dserver_rpc_callhdr_t header = {
		.number = XSIM_DSERVER_CALLNUM_MACH_PORT_DEALLOCATE_BATCH,
		.pid = dserver_rpc_hooks_get_pid(),
		.tid = dserver_rpc_hooks_get_tid(),
		.architecture = dserver_rpc_hooks_get_architecture(),
	};
	dserver_rpc_hooks_iovec_t parts[] = {
		{ .iov_base = &header, .iov_len = sizeof(header) },
		{ .iov_base = (void*)batch, .iov_len = length },
	};
	dserver_rpc_hooks_msghdr_t request = {
		.msg_name = dserver_rpc_hooks_get_server_address(),
		.msg_namelen = dserver_rpc_hooks_get_server_address_length(),
		.msg_iov = parts, .msg_iovlen = 2,
	};
	int socket = dserver_rpc_hooks_get_socket();
	long status;
	do {
		status = dserver_rpc_hooks_send_message(socket, &request);
	} while (status == -LINUX_EINTR);
	if (status < 0)
		return status;
	if ((size_t)status != sizeof(header) + length)
		return dserver_rpc_hooks_get_communication_error_status();

	union {
		dserver_rpc_replyhdr_t header;
		dserver_s2c_call_t s2c;
	} reply;
	char control[DSERVER_RPC_HOOKS_CMSG_SPACE(sizeof(int))];
	dserver_rpc_hooks_iovec_t data = { .iov_base = &reply, .iov_len = sizeof(reply) };
	dserver_rpc_hooks_msghdr_t response = {
		.msg_iov = &data, .msg_iovlen = 1, .msg_control = control,
	};
	do {
		response.msg_controllen = sizeof(control);
		status = dserver_rpc_hooks_receive_message(socket, &response);
	} while (status == -LINUX_EINTR);
	if (status < 0)
		return status;
	if (status != sizeof(reply.header) || reply.header.number != header.number)
		return dserver_rpc_hooks_get_communication_error_status();
	return reply.header.code;
}
#endif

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
#ifdef __NR_process_vm_writev
			struct iovec local = {reply_msg.bytes + sizeof(struct xsim_mach_inline_reply_hdr), recv_len};
			struct iovec remote = {effective_rcv, recv_len};
			if (LINUX_SYSCALL6(__NR_process_vm_writev, __darling_fast_getpid(), &local, 1, &remote, 1, 0) != recv_len)
				return 0x10004008; // MACH_RCV_INVALID_DATA
#else
			dserver_rpc_hooks_memcpy(effective_rcv, reply_msg.bytes + sizeof(struct xsim_mach_inline_reply_hdr), recv_len);
#endif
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
