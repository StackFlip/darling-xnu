# `mach_vm_map()` with memory tags

Build `vm-map-tags.c` as a Darwin or iOS Simulator executable and run it inside Darling, or in a simulator with `simctl spawn`. It prints `FAIL` lines, then `failures N`, and its exit status is 0 when nothing failed. An argument changes the number of rounds of the second part (6000). It was not run on a Mac.

A caller can put a tag in the top byte of the flags (`VM_MAKE_TAG`), which only labels the memory for tools such as `vmmap`. The test maps a memory entry with each of the 256 tags and checks that the mapping is shared and writable, that the caller's send right to the entry is still there, and that the memory can be freed. Then it maps and frees the same entry thousands of times without a tag and with tag 51.

Our own request to the server uses the same byte for options of its own. While the tag was sent along, tags with certain bits were read as such options: the answer had another form than the caller expected and was thrown away, but the server had already noted the address as mapped. Later mappings that overlapped such a stale note could not be freed any more, and after 4096 of them a program could not share memory at all.
