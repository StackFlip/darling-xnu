# Encrypted programs are refused

`mremap-encrypted.c` checks the two answers of `mremap_encrypted()`. dyld calls it for every program with an encryption load command.

Build it for the simulator with any iOS SDK, or as a Darwin executable against libSystem, and run it in a guest:

```
clang -o mremap-encrypted darling/tests/mremap-encrypted.c
./mremap-encrypted
```

It prints `mremap-encrypted: ok` and exits with 0, or names the line that failed. Cases:

- `cryptid` 0 means "not encrypted": the call succeeds and does nothing.
- `cryptid` 1 needs Apple's decryption module, which Darling does not have: the call fails with `ENOTSUP`, as XNU does without that module.

Before, both succeeded, and dyld went on to run encrypted code.
