# New memory over old memory with extra flags

Build `vm-map-overwrite-flags.c` as a Darwin or iOS Simulator executable and run it inside Darling, or in a simulator with `simctl spawn`. It prints one line for each flag, then `PASS` or `FAILED`.

iOS's allocator for arm64 maps new memory over the blocks of its purgeable zone with `VM_FLAGS_PURGABLE`. Programs take that zone for pictures, and the allocator ends the program with a trap when the call fails. The library refused every extra flag, so programs of Safari and Expo stopped now and then while they drew. The last part of the test takes and frees blocks of that zone, and stops at the same address as those programs when the flag is refused.

`VM_FLAGS_NO_CACHE` is only advice. `VM_FLAGS_PERMANENT` stays refused: callers then map without it.
