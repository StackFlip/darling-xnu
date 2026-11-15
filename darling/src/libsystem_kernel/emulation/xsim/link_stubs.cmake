# Link-only export libraries for cctools configured without TAPI support.
# These are never installed or used by a running process.
set(XSIM_STUB_DIR ${CMAKE_BINARY_DIR}/xsim-link-stubs)
file(MAKE_DIRECTORY ${XSIM_STUB_DIR})
add_custom_command(OUTPUT ${XSIM_STUB_DIR}/libxsim_process.dylib
 COMMAND ${CMAKE_C_COMPILER} -target x86_64-apple-macos11 -c ${CMAKE_CURRENT_LIST_DIR}/libxsim_process.S -o ${XSIM_STUB_DIR}/libxsim_process.o
 COMMAND ${CMAKE_BINARY_DIR}/src/external/cctools-port/cctools/ld64/src/${APPLE_TARGET_TRIPLET_PRIMARY}-ld -dylib -arch x86_64 -macosx_version_min 11.0 -install_name /usr/lib/system/libxsim_process.dylib -o ${XSIM_STUB_DIR}/libxsim_process.dylib ${XSIM_STUB_DIR}/libxsim_process.o
 DEPENDS ${APPLE_TARGET_TRIPLET_PRIMARY}-ld ${CMAKE_CURRENT_LIST_DIR}/libxsim_process.S)
add_custom_target(libxsim_process_link_stub DEPENDS ${XSIM_STUB_DIR}/libxsim_process.dylib)
add_custom_command(OUTPUT ${XSIM_STUB_DIR}/libxsim_mk_timer.dylib
 COMMAND ${CMAKE_C_COMPILER} -target x86_64-apple-macos11 -c ${CMAKE_CURRENT_LIST_DIR}/libxsim_mk_timer.S -o ${XSIM_STUB_DIR}/libxsim_mk_timer.o
 COMMAND ${CMAKE_BINARY_DIR}/src/external/cctools-port/cctools/ld64/src/${APPLE_TARGET_TRIPLET_PRIMARY}-ld -dylib -arch x86_64 -macosx_version_min 11.0 -install_name /usr/lib/system/libxsim_mk_timer.dylib -o ${XSIM_STUB_DIR}/libxsim_mk_timer.dylib ${XSIM_STUB_DIR}/libxsim_mk_timer.o
 DEPENDS ${APPLE_TARGET_TRIPLET_PRIMARY}-ld ${CMAKE_CURRENT_LIST_DIR}/libxsim_mk_timer.S)
add_custom_target(libxsim_mk_timer_link_stub DEPENDS ${XSIM_STUB_DIR}/libxsim_mk_timer.dylib)
add_custom_command(OUTPUT ${XSIM_STUB_DIR}/libxsim_kernel.dylib
 COMMAND ${CMAKE_C_COMPILER} -target x86_64-apple-macos11 -c ${CMAKE_CURRENT_LIST_DIR}/libxsim_kernel.S -o ${XSIM_STUB_DIR}/libxsim_kernel.o
 COMMAND ${CMAKE_BINARY_DIR}/src/external/cctools-port/cctools/ld64/src/${APPLE_TARGET_TRIPLET_PRIMARY}-ld -dylib -arch x86_64 -macosx_version_min 11.0 -install_name /usr/lib/system/libxsim_kernel.dylib -o ${XSIM_STUB_DIR}/libxsim_kernel.dylib ${XSIM_STUB_DIR}/libxsim_kernel.o
 DEPENDS ${APPLE_TARGET_TRIPLET_PRIMARY}-ld ${CMAKE_CURRENT_LIST_DIR}/libxsim_kernel.S)
add_custom_target(libxsim_kernel_link_stub DEPENDS ${XSIM_STUB_DIR}/libxsim_kernel.dylib)
add_custom_command(OUTPUT ${XSIM_STUB_DIR}/libxsim_remap.dylib
 COMMAND ${CMAKE_C_COMPILER} -target x86_64-apple-macos11 -c ${CMAKE_CURRENT_LIST_DIR}/libxsim_remap.S -o ${XSIM_STUB_DIR}/libxsim_remap.o
 COMMAND ${CMAKE_BINARY_DIR}/src/external/cctools-port/cctools/ld64/src/${APPLE_TARGET_TRIPLET_PRIMARY}-ld -dylib -arch x86_64 -macosx_version_min 11.0 -install_name /usr/lib/system/libxsim_remap.dylib -o ${XSIM_STUB_DIR}/libxsim_remap.dylib ${XSIM_STUB_DIR}/libxsim_remap.o
 DEPENDS ${APPLE_TARGET_TRIPLET_PRIMARY}-ld ${CMAKE_CURRENT_LIST_DIR}/libxsim_remap.S)
add_custom_target(libxsim_remap_link_stub DEPENDS ${XSIM_STUB_DIR}/libxsim_remap.dylib)
set(XSIM_LINK_STUBS libxsim_kernel_link_stub libxsim_process_link_stub libxsim_remap_link_stub libxsim_mk_timer_link_stub)
