# The core size limit and the crash handler of the host

`core-limit.c` checks that a crashed guest process is gone at once, and that the core size limit reads as on macOS: 0 under a hard limit without a cap.

Linux starts the crash handler that `/proc/sys/kernel/core_pattern` names (apport, systemd-coredump) even when the limit is 0. Only with a limit of 1 it does not. The dead process must wait for the handler, and with a higher limit also until its whole address space is written. So darlingserver starts launchd with 1, `getrlimit()` shows 1 as 0, and `setrlimit()` stores 0 as 1.

It uses only public calls. Build it as a Darwin executable against libSystem and run it in a guest:

```
cc -o core-limit darling/tests/core-limit.c
./core-limit
```

The cases are listed at the top of the source. Runs in a container without a simulator, on Ubuntu with apport:

| Case | Without the change | With the change |
|---|---|---|
| `start` | FAIL (no limit) | PASS (0, unlimited) |
| `crash`: gone at once | PASS (0.17 s) | PASS (0.01 s) |
| `crash`: no core file | FAIL | PASS |
| `zero`, `raise` | PASS | PASS |

The time of the crash depends on the handler. Outside a container, a process with 4 GiB reserved took 7.03 s without a limit, 1.12 s with 0 and 0.00 s with 1 on the same computer.
