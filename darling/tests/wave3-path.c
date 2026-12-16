#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

enum { DSQ_TOKEN_HISTORY = 8 };
typedef struct { uint32_t gen, audit_token[8]; } dsq_token_entry_t;
typedef struct { uint32_t token_seq, token_gen; dsq_token_entry_t tokens[8]; } dsq_s_header_t;
static struct region { dsq_s_header_t hdr; } region;
static struct { struct region* s; } sq_view = {&region};
static int sq_pid = 123, self = 123, calls, ready = 1, error, change_during_rpc;
static const char* reply;
#define sq_ready() ready
#define __darling_fast_getpid() self
#define errno_linux_to_bsd(err) (err)
#define __simple_sprintf sprintf
int vchroot_unexpand(struct vchroot_unexpand_args* args)
{
	if (!strncmp(args->path, "/root/", 6))
		memmove(args->path, args->path + 5, strlen(args->path + 5) + 1);
	return 0;
}
static bool read_string(const char* file, char* path, int maxlen)
{
	assert(!strcmp(file, "/proc/123/cmdline") && maxlen >= 10);
	strcpy(path, "/fallback");
	return true;
}
static int dserver_rpc_get_executable_path(int pid, char* path, uint64_t size, uint64_t* length)
{
	assert(pid > 0);
	++calls;
	if (error) return error;
	if (change_during_rpc) ++region.hdr.tokens[0].audit_token[7];
	*length = strlen(reply);
	memcpy(path, reply, *length < size ? *length + 1 : size);
	return 0;
}
#include "path.inc"

static void shared_path(void)
{
	char buf[1024];
	reply = "/root/bin/example";
	assert(_proc_pidinfo_pathinfo(self, NULL, 5) == -EFAULT);
	assert(_proc_pidinfo_pathinfo(self, buf, 0) == -ENOMEM && !calls);
	assert(_proc_pidinfo_pathinfo(self, buf, 12) == -ENOMEM);
	assert(_proc_pidinfo_pathinfo(self, buf, 13) == 12 && !strcmp(buf, "/bin/example"));
	assert(!darling_process_name(self, buf, 0));
	assert(darling_process_name(self, buf, 4) && !strcmp(buf, "exa"));
	assert(darling_process_name(self, buf, 1) && !*buf && calls == 1);
	assert(darling_process_name(self + 1, buf, sizeof(buf)) && calls == 2);
	assert(darling_process_name(self + 1, buf, sizeof(buf)) && calls == 3);
}

static void identity(void)
{
	char buf[64];
	uint32_t* token = region.hdr.tokens[0].audit_token;
	reply = "/new";
	++token[7];
	assert(darling_process_name(self, buf, sizeof(buf)) && !strcmp(buf, "new") && calls == 4);
	++self;
	token[5] = sq_pid = self;
	assert(darling_process_name(self, buf, sizeof(buf)) && calls == 5);
	executable.busy = 1;
	darling_path_postfork_child();
	assert(!executable.busy && !executable.version);
	assert(darling_process_name(self, buf, sizeof(buf)) && calls == 6);
	region.hdr.token_seq = 1;
	assert(darling_process_name(self, buf, sizeof(buf)) && calls == 7);
	region.hdr.token_seq = 2;
	region.hdr.token_gen = 8;
	assert(!mach_sq_exec_generation(self));
	region.hdr.tokens[0].gen = 8;
	assert(mach_sq_exec_generation(self) == token[7]);
	--token[5];
	assert(darling_process_name(self, buf, sizeof(buf)) && calls == 8);
	self = sq_pid = 123;
	token[7] = 0;
	assert(darling_process_name(self, buf, sizeof(buf)) && calls == 9);
	token[7] = 50;
	change_during_rpc = 1;
	assert(darling_process_name(self, buf, sizeof(buf)) && executable.version != 50);
	change_during_rpc = 0;
}

static void errors_and_truncation(void)
{
	char buf[4096], long_path[1500];
	int before = calls;
	reply = "";
	assert(_proc_pidinfo_pathinfo(self, buf, sizeof(buf)) == -ESRCH);
	assert(darling_process_name(self, buf, sizeof(buf)) && !strcmp(buf, "fallback"));
	error = ESRCH;
	assert(_proc_pidinfo_pathinfo(self, buf, sizeof(buf)) == -ESRCH);
	error = -EIO;
	assert(_proc_pidinfo_pathinfo(self, buf, sizeof(buf)) == -EIO);
	error = 0;
	memset(long_path, 'a', sizeof(long_path) - 1);
	long_path[sizeof(long_path) - 1] = 0;
	reply = long_path;
	assert(darling_process_name(self, buf, sizeof(buf)) && strlen(buf) == 1023);
	assert(_proc_pidinfo_pathinfo(self, buf, sizeof(buf)) == 1499);
	assert(darling_process_name(self, buf, sizeof(buf)) && strlen(buf) == 1023);
	assert(calls == before + 6);
}

int main(void)
{
	region.hdr.tokens[0].audit_token[5] = self;
	region.hdr.tokens[0].audit_token[7] = 1;
	shared_path();
	identity();
	errors_and_truncation();
	puts("path: shared hits, identity changes, errors and truncation passed");
}
