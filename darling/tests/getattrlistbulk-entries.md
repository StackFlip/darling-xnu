# Reading a folder with getattrlistbulk

`getattrlistbulk(2)` returns the attributes of many entries of a folder with one call. LaunchServices reads every folder of every app this way when a simulator starts for the first time.

`getattrlistbulk-entries.c` makes a folder with files, a link, a folder, a file nobody may read, and files with Finder info and a resource fork. It reads the folder with a buffer for a few entries and compares every entry with `lstat(2)`. Then six threads read the same folder 300 times each.

Build it as a Darwin executable against libSystem with the configured Darling toolchain and run it in a guest. The argument is the folder to work in. Run it for a folder in the prefix and for one below `/Volumes/SystemRoot`:

```
cc -o getattrlistbulk-entries darling/tests/getattrlistbulk-entries.c
./getattrlistbulk-entries /tmp
./getattrlistbulk-entries /Volumes/SystemRoot/tmp
```

| Check | Before the change | With the change |
|---|---|---|
| the entries match `lstat(2)`, in the prefix | FAIL: a sub-folder comes back as an error | PASS |
| a file nobody may read reports its flags | FAIL | PASS |
| 1,800 readings by six threads at the same time | FAIL: about 1,786 end with `EAGAIN` | PASS |
