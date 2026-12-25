# File times with setattrlist()

`setattrlist-times.c` checks that `setattrlist()`, `fsetattrlist()` and `utimensat()` set the modification time, the access time or both, and that a kqueue then reports `NOTE_ATTRIB` and not `NOTE_WRITE`.

libc makes a `setattrlistat()` of `utimensat()`, so `touch` comes here too. Darling set the two times with one Linux call each. inotify reports a change of only the modification time as a write, and of only the access time as a read, so a program that watched a file for its attributes did not notice a `touch`. Both times are now set in one call.

It uses only public calls. Build it as a Darwin executable against libSystem and run it in a guest:

```
cc -o setattrlist-times darling/tests/setattrlist-times.c
./setattrlist-times
```

Without the change, all cases but `link` fail in a container without a simulator. With it, all nine pass.
