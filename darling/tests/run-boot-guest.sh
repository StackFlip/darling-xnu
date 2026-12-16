#!/bin/sh
# Run inside the runtime container with the directory of built guest probes.
set -eu
for probe in mach-msg-ool-dealloc mach-msg2 thread-scan-remote workqueue-thread-handles; do
    echo "Running $probe"
    if [ "$probe" = mach-msg2 ]; then
        timeout 30 darling exec "$1/$probe" darling
    else
        timeout 30 darling exec "$1/$probe"
    fi
done
