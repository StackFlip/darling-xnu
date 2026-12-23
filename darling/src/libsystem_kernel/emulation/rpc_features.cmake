# Use the declarations generated for the server we actually link. The XSim
# protocol retains shorter versions of four calls and has no numbers for
# some optional upstream operations. Never send those under guessed IDs.
file(READ "${RPC_HEADER}" rpc)
set(features "#pragma once\n#include <darlingserver/rpc.h>\n#include <darling/emulation/conversion/duct_errno.h>\n")
string(APPEND features "int xsim_unavailable_rpc(const char *name, unsigned char *reported);\n")
foreach(name IN ITEMS
	cs_copy_entitlements cs_deny_attach cs_get_state cs_mark_sandboxed cs_update_flags cs_verify_image
	get_executable_uuid get_platform_identity get_system_config host_pid pid_for_host_pid process_uidgid
	iosurface_copy_gpu_buffer iosurface_get_state iosurface_lookup iosurface_publish_gpu_buffer
	iosurface_release iosurface_retain iosurface_set_usage
	mk_timer_arm_leeway
	kernel_control_attach_utun kernel_control_open kernel_control_query
	pthread_testcancel set_platform_identity set_system_config stopped_at_start take_sigexc_stop wait_system_config)
	if(rpc MATCHES "int dserver_rpc_${name}\\(")
		string(TOUPPER "${name}" upper)
		string(APPEND features "#define XSIM_RPC_HAS_${upper} 1\n")
	else()
		string(APPEND features
			"static inline int xsim_missing_${name}(void) {\n"
			"    static unsigned char reported;\n"
			"    return xsim_unavailable_rpc(\"${name}\", &reported);\n"
			"}\n#define dserver_rpc_${name}(...) xsim_missing_${name}()\n")
	endif()
endforeach()

function(check_rpc name legacy_count extended_count)
	string(REGEX MATCH "int dserver_rpc_${name}\\(([^)]*)\\)" signature "${rpc}")
	if(NOT signature)
		message(FATAL_ERROR "Missing required RPC: ${name}")
	endif()
	string(REPLACE "," ";" parameters "${CMAKE_MATCH_1}")
	list(LENGTH parameters count)
	if(count EQUAL extended_count)
		string(TOUPPER "${name}" upper)
		string(APPEND features "#define XSIM_RPC_EXTENDED_${upper} 1\n")
		set(features "${features}" PARENT_SCOPE)
	elseif(NOT count EQUAL legacy_count)
		message(FATAL_ERROR "Unexpected RPC signature: ${signature}")
	endif()
endfunction()
check_rpc(checkin 3 4)
check_rpc(interrupt_enter 0 1)
check_rpc(set_thread_handles 2 3)
check_rpc(sigprocess 8 12)
# The extended form also takes the path of the program, as checkout does.
check_rpc(spawn_exec_checkout 6 8)
file(WRITE "${OUTPUT}" "${features}")
