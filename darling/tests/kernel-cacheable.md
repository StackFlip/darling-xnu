# The kernel library in a simulator's shared cache

A simulator uses the host's `libsystem_kernel.dylib`, and Apple's builder of the simulator's shared cache puts it into the cache. The builder refuses a library that has a section `__DATA,__interpose`. Without the library in the cache, dyld_sim patches every use of it in every library, in every process.

`kernel-cacheable.c` checks that the library has no such section, and that the record it needs for older simulator runtimes is still there as `__DATA,__libc_record`. Whoever starts such a runtime renames the section in a copy of the library.

Build it as a Darwin executable against libSystem with the configured Darling toolchain and run it in a guest:

```
cc -o kernel-cacheable darling/tests/kernel-cacheable.c
./kernel-cacheable
```

| Check | Before the change | With the change |
|---|---|---|
| the library interposes nothing | FAIL | PASS |
| it keeps the record for older simulator runtimes | FAIL | PASS |
