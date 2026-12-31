# New memory over shared memory

Build `vm-map-overwrite.c` as a Darwin or iOS Simulator executable and run it inside Darling, or in a simulator with `simctl spawn`. It prints one line for each case, then the number of failures, and its exit status is 0 when nothing failed. It was not run on a Mac; the expected results come from XNU (`osfmk/vm/vm_map.c`, `vm_map_enter` with `overwrite`, and `vm_map_delete`).

`mach_vm_map()` with `VM_FLAGS_OVERWRITE`, `mmap()` with `MAP_FIXED`, `mach_vm_deallocate()` and `munmap()` work on any range of pages: over private memory, over a mapped memory entry, over several of them, and over a part of one. What lies outside of the range stays as it was, and other mappings of the same entry do not change.

We refused every range that did not match one mapped entry exactly (`KERN_NOT_SUPPORTED`). The allocator of iOS for arm64 clears a large block that it uses again by mapping new memory over it, and ends the program when that fails, so programs of Safari stopped while they drew.

The last case shares blocks from `malloc`, frees them and asks `calloc` for them again. A block of which only a part was shared before cannot be shared again with write access yet; the test counts these and does not judge them.
