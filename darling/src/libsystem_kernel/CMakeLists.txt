project(darling-libsystem_kernel)

cmake_minimum_required(VERSION 3.13)
if(COMMAND cmake_policy)
	cmake_policy(SET CMP0003 NEW)
	cmake_policy(SET CMP0018 NEW)
endif(COMMAND cmake_policy)

include_directories(${CMAKE_CURRENT_SOURCE_DIR})

add_subdirectory(emulation)

# DARLING: -msse* is x86-only; gate by target arch.
if (TARGET_i386 OR TARGET_x86_64)
	set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -msse -msse2 -msse3")
endif()
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -w -fblocks -ffreestanding")

# Why -bind_at_load is necessary:
# I couldn't find something like -Bsymbolic in Apple's ld
# -> internal functions are being resolved by dyld
# -> dyld places stubs -> stubs go into dyld_stub_binder at first use
# -> there is a temporary loss of 16-byte stack alignment in __darling_bsd_syscall
# -> dyld_stub_binder checks for this and bails out with a SIGSEGV
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -D__DARWIN_UNIX03 -fPIC -w -nostdinc -Wl,-bind_at_load")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -nostdlib")

#set(DYLIB_INSTALL_NAME "/usr/lib/system/libsystem_c.dylib")
#add_darling_library(fakelibc SHARED fakelibc.c)
#make_fat(fakelibc)
#set(DYLIB_INSTALL_NAME "/usr/lib/system/libdyld.dylib")
#add_darling_library(fakedyld SHARED fakedyld.c)
#make_fat(fakedyld)

add_definitions(-DHAVE_STDINT_H=1)
add_definitions(-DPRIVATE=1)

add_subdirectory(libsyscall)

set(DYLIB_INSTALL_NAME "/usr/lib/system/libsystem_kernel.dylib")
add_circular(system_kernel FAT
	OBJECTS
		$<IF:$<BOOL:${BUILD_TARGET_32BIT}>,$<TARGET_OBJECTS:libsyscall_32>,>
		$<IF:$<BOOL:${BUILD_TARGET_64BIT}>,$<TARGET_OBJECTS:libsyscall_64>,>
		$<TARGET_OBJECTS:libsyscall>
		$<TARGET_OBJECTS:libsyscall_dynamic>
		#$<TARGET_OBJECTS:kqueue>
		$<TARGET_OBJECTS:emulation>
	SIBLINGS
		system_c
		compiler_rt
		system_dyld
	DEPENDENCIES
		libsimple_darling
)
#target_link_libraries(system_kernel system_duct platform_static32 platform_static64)
make_fat(system_kernel)

add_library(system_kernel_static32 STATIC
	$<TARGET_OBJECTS:libsyscall_32>
	$<TARGET_OBJECTS:libsyscall>
	$<TARGET_OBJECTS:emulation_dyld>
)

add_library(system_kernel_static64 STATIC
	$<TARGET_OBJECTS:libsyscall_64>
	$<TARGET_OBJECTS:libsyscall>
	$<TARGET_OBJECTS:emulation_dyld>
)

target_link_libraries(system_kernel_static32 PRIVATE
	libsimple_darling
)

target_link_libraries(system_kernel_static64 PRIVATE
	libsimple_darling
)

install(TARGETS system_kernel DESTINATION libexec/darling/usr/lib/system)

add_dependencies(system_kernel migcom)

include(${CMAKE_CURRENT_SOURCE_DIR}/emulation/xsim/link_stubs.cmake)
add_dependencies(system_kernel ${XSIM_LINK_STUBS})
add_dependencies(system_kernel_firstpass ${XSIM_LINK_STUBS})
# Match the provider reexport and eager binding; stubs are never installed.
target_link_libraries(system_kernel PRIVATE "-Wl,-reexport_library,${XSIM_STUB_DIR}/libxsim_kernel.dylib")
target_link_libraries(system_kernel PRIVATE "${XSIM_STUB_DIR}/libxsim_mk_timer.dylib")
target_link_libraries(system_kernel PRIVATE "${XSIM_STUB_DIR}/libxsim_process.dylib")
target_link_libraries(system_kernel_firstpass PRIVATE "-Wl,-reexport_library,${XSIM_STUB_DIR}/libxsim_kernel.dylib")
target_link_libraries(system_kernel_firstpass PRIVATE "${XSIM_STUB_DIR}/libxsim_mk_timer.dylib")
target_link_libraries(system_kernel_firstpass PRIVATE "${XSIM_STUB_DIR}/libxsim_process.dylib")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,__kernelrpc_mach_vm_deallocate,_xsim_raw__kernelrpc_mach_vm_deallocate")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,__libkernel_functions,_xsim_raw__libkernel_functions")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,__libkernel_voucher_functions,_xsim_raw__libkernel_voucher_functions")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_atfd,_xsim_raw_atfd")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_errno_linux_to_bsd,_xsim_raw_errno_linux_to_bsd")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_msgflags_bsd_to_linux,_xsim_raw_msgflags_bsd_to_linux")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_accept_nocancel,_xsim_raw_sys_accept_nocancel")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_bind,_xsim_raw_sys_bind")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_bsdthread_create,_xsim_raw_sys_bsdthread_create")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_connect_nocancel,_xsim_raw_sys_connect_nocancel")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_fgetattrlist,_xsim_raw_sys_fgetattrlist")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_getattrlistat,_xsim_raw_sys_getattrlistat")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_getpeername,_xsim_raw_sys_getpeername")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_getsockname,_xsim_raw_sys_getsockname")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_posix_spawn,_xsim_raw_sys_posix_spawn")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_pthread_canceled,_xsim_raw_sys_pthread_canceled")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_recvfrom_nocancel,_xsim_raw_sys_recvfrom_nocancel")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_recvmsg_nocancel,_xsim_raw_sys_recvmsg_nocancel")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_sendmsg_nocancel,_xsim_raw_sys_sendmsg_nocancel")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_sendto_nocancel,_xsim_raw_sys_sendto_nocancel")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_sysctl,_xsim_raw_sys_sysctl")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_sysctlbyname,_xsim_raw_sys_sysctlbyname")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_ulock_wait,_xsim_raw_sys_ulock_wait")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_ulock_wake,_xsim_raw_sys_ulock_wake")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_vchroot_expand,_xsim_raw_vchroot_expand")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_vchroot_unexpand,_xsim_raw_vchroot_unexpand")

foreach(t system_kernel system_kernel_firstpass)
 target_link_libraries(${t} PRIVATE "${XSIM_STUB_DIR}/libxsim_remap.dylib")
endforeach()
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,___simple_abort,_xsim_raw___simple_abort")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,___simple_atoi,_xsim_raw___simple_atoi")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,___simple_printf,_xsim_raw___simple_printf")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,___simple_sprintf,_xsim_raw___simple_sprintf")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_close_internal,_xsim_raw_close_internal")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_dserver_rpc_stop_after_exec,_xsim_raw_dserver_rpc_stop_after_exec")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_linux_syscall,_xsim_raw_linux_syscall")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_memcpy,_xsim_raw_memcpy")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_chdir,_xsim_raw_sys_chdir")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_dup,_xsim_raw_sys_dup")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_dup2,_xsim_raw_sys_dup2")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_execve,_xsim_raw_sys_execve")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_exit,_xsim_raw_sys_exit")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_fchdir,_xsim_raw_sys_fchdir")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_fcntl,_xsim_raw_sys_fcntl")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_fork,_xsim_raw_sys_fork")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_getgid,_xsim_raw_sys_getgid")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_getuid,_xsim_raw_sys_getuid")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_open,_xsim_raw_sys_open")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_read,_xsim_raw_sys_read")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_setgid,_xsim_raw_sys_setgid")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_setpgid,_xsim_raw_sys_setpgid")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_setuid,_xsim_raw_sys_setuid")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_sigaction,_xsim_raw_sys_sigaction")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_sigprocmask,_xsim_raw_sys_sigprocmask")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_sys_write,_xsim_raw_sys_write")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,___dserver_rpc_hooks_printf,_xsim_raw___dserver_rpc_hooks_printf")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,___dserver_socket_address,_xsim_raw___dserver_socket_address")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,_mach_driver_get_fd,_xsim_raw_mach_driver_get_fd")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,___darling_fast_getpid,_xsim_raw___darling_fast_getpid")
set_property(TARGET system_kernel APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-alias,___darling_fast_gettid,_xsim_raw___darling_fast_gettid")
