// Exercise the real custom RPC paths over a datagram pair with an S2C
// request between each send and reply. Interrupt every S2C reply once.
#ifdef NATIVE_DRIVER
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <darlingserver/rpc-supplement.h>
static int pair[2];
static int interrupted;
static unsigned word;
int mach_driver_get_fd(void) { return pair[0]; }
const void *__dserver_socket_address(void) { return NULL; }
int __darling_fast_getpid(void) { return getpid(); }
int __darling_fast_gettid(void) { return syscall(SYS_gettid); }
void mach_sq_scan_end(void) {}
long close_internal(int fd) { return close(fd); }
long xsim_s2c_mmap(void) { abort(); }
void __simple_abort(void) { abort(); }
void __simple_printf(void) { abort(); }
void __simple_vprintf(void) { abort(); }
int __linux_clock_gettime(void) { return -1; }
long linux_syscall(long a,long b,long c,long d,long e,long f,int nr)
{
	if (nr == SYS_sendto && !(interrupted++ & 1)) return -EINTR;
	long result = syscall(nr,a,b,c,d,e,f);
	return result < 0 ? -errno : result;
}
extern int exercise(void);
int main(void)
{
	alarm(10);
	assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
	pid_t child = fork();
	assert(child >= 0);
	if (!child) {
		close(pair[1]);
		_exit(exercise());
	}
	close(pair[0]);
	for (unsigned i=0;i<256;i++) {
		unsigned request[1024];
		assert(recv(pair[1],request,sizeof(request),0)>0);
		struct iovec local={&i,sizeof(i)}, remote={&word,sizeof(word)};
		assert(process_vm_writev(child,&local,1,&remote,1,0)==sizeof(i));
		unsigned back=0;
		local.iov_base=&back;
		assert(process_vm_readv(child,&local,1,&remote,1,0)==sizeof(i) && back==i);
		dserver_s2c_call_munmap_t call={{0x52cca11,dserver_s2c_msgnum_munmap},1,0};
		assert(send(pair[1],&call,sizeof(call),0)==sizeof(call));
		dserver_s2c_reply_munmap_t reply;
		assert(recv(pair[1],&reply,sizeof(reply),0)==sizeof(reply));
		assert(reply.header.s2c_number==dserver_s2c_msgnum_munmap && reply.errno_result==EINVAL);
		unsigned final[2]={request[0],0};
		assert(send(pair[1],final,sizeof(final),0)==sizeof(final));
	}
	int status;
	assert(waitpid(child,&status,0)==child && status==0);
}
#else
#include "../src/libsystem_kernel/emulation/src/linux_premigration/resources/dserver-rpc-defs.c"
int exercise(void)
{
	xsim_port_batch_t batch={.count=1,.names={100}};
	unsigned msg[6]={0};
	__dserver_rpc_spin=0;
	for (unsigned i=0;i<128;i++) {
		int handled=0;
		if (xsim_dserver_rpc_port_batch(&batch)) return 1;
		if (xsim_dserver_rpc_mach_msg_overwrite_inline(msg,1,sizeof(msg),0,0,0,0,0,sizeof(msg),0,&handled)
		    || !handled) return 2;
	}
	return 0;
}
#endif
