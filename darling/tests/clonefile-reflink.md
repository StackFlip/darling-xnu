# clonefile reflink passthrough

Build `clonefile-reflink.c` as a Darwin executable against libSystem with the configured Darling toolchain and run it under Darling. No display is needed.

The error checks: an existing destination is `EEXIST` and is not touched, a missing source or an empty path is `ENOENT`, an undefined flag bit is `EINVAL` and creates nothing, a FIFO or a device is `EINVAL` (and a FIFO source does not block), and `CLONE_NOFOLLOW` clones a symbolic link as a link (a dangling one too) while a link is followed without it. These are the results `clonefile(2)` gives on macOS 26.7.3 and 10.14.4; that part of the program passed unchanged there.

The test also clones files with `clonefileat` and `fclonefileat` and checks that each result is a different file with the same size, mode, atime, mtime, contents and extended attributes, including with a directory descriptor and for a read-only source, that the set-user-ID bit is dropped, and that the source's file offset does not move.

A filesystem of Linux that can reflink (for example btrfs or XFS) shares the data. On the others (ext4, tmpfs) the data is copied: every volume that a macOS or iOS app writes to can clone, so apps do not expect `ENOTSUP`, and `getattrlist()` reports the capability. Before, the call failed with `ENOTSUP` there, and a clone on btrfs lost its extended attributes. A directory is still `ENOTSUP`; `copyfile()` then copies it entry by entry.

The test runs in `/tmp` of the guest; an optional first argument names another directory, to choose the filesystem. For example, the host's `/tmp` is reachable under `/Volumes/SystemRoot/tmp`.

A successful run prints `PASS: clonefileat and fclonefileat`.
