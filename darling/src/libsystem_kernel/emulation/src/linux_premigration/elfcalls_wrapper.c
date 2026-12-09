#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>

#include <elfcalls.h>
#include <dlfcn.h>

#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

extern struct elf_calls* _elfcalls;

struct elf_calls* elfcalls(void)
{
	if (!_elfcalls)
	{
		//void* module = dlopen("/usr/lib/darling/libelfloader.dylib", RTLD_NOW);
		// if (!module)
		//	__simple_printf("Load error: %s\n", dlerror());

		// struct elf_calls** ptr = (struct elf_calls**) dlsym(module, "_elfcalls");
		// __simple_printf("_elfcalls is at %p\n", ptr);
		// __simple_printf("*_elfcalls = %p\n", *ptr);
		//_elfcalls = *(struct elf_calls**) dlsym(module, "_elfcalls");
		__simple_printf("elfcalls not found?\n");
		__simple_abort();
	}
	return _elfcalls;
}

void native_exit(int ec)
{
	if (_elfcalls)
		_elfcalls->exit(ec);
}

long native_sysconf(int name)
{
	if (_elfcalls)
		return _elfcalls->sysconf(name);
	return -1;
}

void* __darling_thread_create(unsigned long stack_size, unsigned long pthobj_size,
			void* entry_point, uintptr_t arg3,
			uintptr_t arg4, uintptr_t arg5, uintptr_t arg6,
			darling_thread_create_callbacks_t callbacks, void* dthread)
{
	return elfcalls()->darling_thread_create(stack_size, pthobj_size, entry_point,
			arg3, arg4, arg5, arg6, callbacks, dthread);
}

int __darling_thread_terminate(void* stackaddr,
			unsigned long freesize, unsigned long pthobj_size)
{
	return elfcalls()->darling_thread_terminate(stackaddr, freesize, pthobj_size);
}

void* __darling_thread_get_stack(void)
{
	return elfcalls()->darling_thread_get_stack();
}

void* native_dlopen(const char* path)
{
	return elfcalls()->dlopen(path);
}

char* native_dlerror(void)
{
	return elfcalls()->dlerror();
}

void* native_dlsym(void* module, const char* name)
{
	return elfcalls()->dlsym(module, name);
}

int native_dlclose(void* module)
{
	return elfcalls()->dlclose(module);
}

const void* __attribute__((visibility("default"))) __dserver_socket_address(void) {
	return elfcalls()->dserver_socket_address();
};

int __dserver_per_thread_socket(void) {
	return elfcalls()->dserver_per_thread_socket();
};

void __dserver_per_thread_socket_refresh(void) {
	return elfcalls()->dserver_per_thread_socket_refresh();
};

void __dserver_close_socket(int socket) {
	return elfcalls()->dserver_close_socket(socket);
};

int __dserver_get_process_lifetime_pipe() {
	return elfcalls()->dserver_get_process_lifetime_pipe();
}

int __dserver_process_lifetime_pipe_refresh(void) {
	return elfcalls()->dserver_process_lifetime_pipe_refresh();
};

void __dserver_close_process_lifetime_pipe(int fd) {
	return elfcalls()->dserver_close_process_lifetime_pipe(fd);
};

int __linux_vdso_clock_gettime(int clockid, void* tp) {
	struct elf_calls* ec = _elfcalls;
	if (__builtin_expect(ec != NULL && ec->linux_clock_gettime != NULL, 1))
		return ec->linux_clock_gettime(clockid, tp);
	return (int)LINUX_SYSCALL(__NR_clock_gettime, clockid, tp);
}

int __linux_vdso_gettimeofday(void* tv, void* tz) {
	struct elf_calls* ec = _elfcalls;
	if (__builtin_expect(ec != NULL && ec->linux_gettimeofday != NULL, 1))
		return ec->linux_gettimeofday(tv, tz);
	return (int)LINUX_SYSCALL(__NR_gettimeofday, tv, tz);
}

VISIBLE
int __darling_fast_getpid(void) {
	struct elf_calls* ec = _elfcalls;
	if (__builtin_expect(ec != NULL && ec->linux_getpid != NULL, 1))
		return ec->linux_getpid();
	return (int)LINUX_SYSCALL0(__NR_getpid);
}

VISIBLE
int __darling_fast_gettid(void) {
	struct elf_calls* ec = _elfcalls;
	if (__builtin_expect(ec != NULL && ec->linux_gettid != NULL, 1))
		return ec->linux_gettid();
	return (int)LINUX_SYSCALL(__NR_gettid);
}

void __darling_postfork_pid_tid(void) {
	struct elf_calls* ec = _elfcalls;
	if (__builtin_expect(ec != NULL && ec->linux_pid_tid_postfork != NULL, 1))
		ec->linux_pid_tid_postfork();
}
