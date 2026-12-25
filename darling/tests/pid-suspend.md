# `pid_suspend()` and `pid_resume()`

Build `pid-suspend.c` as a Darwin or iOS Simulator executable and run it inside Darling, or in a simulator with `simctl spawn`. Without an argument it runs every group; with the name of one it runs only that group. It prints a `PASS`, `FAIL` or `SKIP` line for each check, then `failures N`, and its exit status is 0 when nothing failed.

| Group | What it checks |
|-------|----------------|
| `errors` | the error codes for pid 0, unknown and negative pids, a zombie, a second suspend and a resume without a suspend |
| `spinning` | busy threads stop, and go on after the resume; `SIGKILL` ends a suspended program at once and it can be reaped |
| `waiting` | threads blocked in 16 kinds of calls sleep through a suspension, and through 100 quick ones, and are then woken once and without an error |
| `creation` | threads that are created while the program is being suspended stop as well |
| `signals` | `SIGTERM` and handlers wait for the resume; `SIGSTOP` and `SIGCONT` do not undo a suspension |
| `task` | the combination with `task_suspend()` and `task_resume()`, and reading and writing the memory of a suspended program |
| `busy` | 400 suspensions of a program that allocates memory, locks, sends messages and creates threads |
| `client` | a program that waits for an answer of a suspended one can time out, and gets the answer after the resume |
| `suspender` | a program that suspends itself; a suspension outlives the program that asked for it |
| `permission` | another user may not suspend a program and root may (skipped when the test does not run as root) |

The error codes come from XNU's public source: `pid_suspend()` and `pid_resume()` in `bsd/vm/vm_unix.c`, `task_pidsuspend()` and `task_pidresume()` in `osfmk/kern/task.c`. The test was not run on a Mac. In the iOS 26.5 simulator on x86_64 every group passes except `permission`, which is skipped there.

Before the two calls existed both failed with `ENOSYS`, so every group that is not skipped fails.
