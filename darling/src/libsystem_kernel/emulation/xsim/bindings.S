/* M1: load-time GOT imports, never lazy syscall-path binding. */
.text
.globl _mach_make_memory_entry_64
_mach_make_memory_entry_64:
 jmpq *_xsim_mach_make_memory_entry_64@GOTPCREL(%rip)
.globl _mach_generate_activity_id
_mach_generate_activity_id:
 jmpq *_xsim_mach_generate_activity_id@GOTPCREL(%rip)
.globl _host_create_mach_voucher_trap
_host_create_mach_voucher_trap:
 jmpq *_xsim_host_create_mach_voucher_trap@GOTPCREL(%rip)
.globl _getiopolicy_np
_getiopolicy_np:
 jmpq *_xsim_getiopolicy_np@GOTPCREL(%rip)
.globl _mach_vm_deallocate
_mach_vm_deallocate:
 jmpq *_xsim_mach_vm_deallocate@GOTPCREL(%rip)
.globl _mach_vm_protect
_mach_vm_protect:
 jmpq *_xsim_mach_vm_protect@GOTPCREL(%rip)
.globl _mach_vm_map
_mach_vm_map:
 jmpq *_xsim_mach_vm_map@GOTPCREL(%rip)
.globl _mach_vm_purgable_control
_mach_vm_purgable_control:
 jmpq *_xsim_mach_vm_purgable_control@GOTPCREL(%rip)
.globl ___ulock_wait
___ulock_wait:
 jmpq *_xsim_ulock_wait@GOTPCREL(%rip)
.globl ___ulock_wake
___ulock_wake:
 jmpq *_xsim_ulock_wake@GOTPCREL(%rip)
.globl ___libkernel_init
___libkernel_init:
 jmpq *_xsim_libkernel_init@GOTPCREL(%rip)
.globl _os_unfair_lock_unlock
.weak_definition _os_unfair_lock_unlock
_os_unfair_lock_unlock:
 jmpq *_xsim_os_unfair_lock_unlock@GOTPCREL(%rip)
.globl _os_unfair_lock_lock
.weak_definition _os_unfair_lock_lock
_os_unfair_lock_lock:
 jmpq *_xsim_os_unfair_lock_lock@GOTPCREL(%rip)
.globl _kevent_impl
.weak_definition _kevent_impl
_kevent_impl:
 jmpq *_xsim_kevent_impl@GOTPCREL(%rip)
.globl _kevent64_impl
.weak_definition _kevent64_impl
_kevent64_impl:
 jmpq *_xsim_kevent64_impl@GOTPCREL(%rip)
.globl _sys_kevent_qos
_sys_kevent_qos:
 jmpq *_xsim_sys_kevent_qos@GOTPCREL(%rip)
.globl _kqueue_impl
.weak_definition _kqueue_impl
_kqueue_impl:
 jmpq *_xsim_kqueue_impl@GOTPCREL(%rip)
.globl _sys_csops
_sys_csops:
 jmpq *_xsim_sys_csops@GOTPCREL(%rip)
.globl _sys_csops_audittoken
_sys_csops_audittoken:
 jmpq *_xsim_sys_csops_audittoken@GOTPCREL(%rip)
.globl _sys_proc_info
_sys_proc_info:
 jmpq *_xsim_process_info@GOTPCREL(%rip)
.globl _sys_mmap
_sys_mmap:
 jmpq *_xsim_sys_mmap@GOTPCREL(%rip)
.globl _sys_munmap
_sys_munmap:
 jmpq *_xsim_sys_munmap@GOTPCREL(%rip)
.globl _sys_mprotect
_sys_mprotect:
 jmpq *_xsim_sys_mprotect@GOTPCREL(%rip)
.globl _sys_fork
_sys_fork:
 jmpq *_xsim_credential_sys_fork@GOTPCREL(%rip)
.globl _sys_setpriority
_sys_setpriority:
 jmpq *_xsim_sys_setpriority@GOTPCREL(%rip)
.globl _sys_kill
_sys_kill:
 jmpq *_xsim_process_kill@GOTPCREL(%rip)
.globl _kqueue_close
.weak_definition _kqueue_close
_kqueue_close:
 jmpq *_xsim_kqueue_close@GOTPCREL(%rip)
.globl _kqueue_closed_fd
.weak_definition _kqueue_closed_fd
_kqueue_closed_fd:
 jmpq *_xsim_workqueue_closed_fd@GOTPCREL(%rip)
.globl _kqueue_dup
.weak_definition _kqueue_dup
_kqueue_dup:
 jmpq *_xsim_kqueue_dup@GOTPCREL(%rip)
.globl _sys_getegid
_sys_getegid:
 jmpq *_xsim_sys_getegid@GOTPCREL(%rip)
.globl _sys_geteuid
_sys_geteuid:
 jmpq *_xsim_sys_geteuid@GOTPCREL(%rip)
.globl _sys_getgid
_sys_getgid:
 jmpq *_xsim_sys_getgid@GOTPCREL(%rip)
.globl _sys_getuid
_sys_getuid:
 jmpq *_xsim_sys_getuid@GOTPCREL(%rip)
.globl _sys_setegid
_sys_setegid:
 jmpq *_xsim_sys_setegid@GOTPCREL(%rip)
.globl _sys_seteuid
_sys_seteuid:
 jmpq *_xsim_sys_seteuid@GOTPCREL(%rip)
.globl _sys_setgid
_sys_setgid:
 jmpq *_xsim_sys_setgid@GOTPCREL(%rip)
.globl _sys_setuid
_sys_setuid:
 jmpq *_xsim_sys_setuid@GOTPCREL(%rip)
.globl _xsim_s2c_mmap
_xsim_s2c_mmap:
 jmpq *_xsim_s2c_remap_mmap@GOTPCREL(%rip)
