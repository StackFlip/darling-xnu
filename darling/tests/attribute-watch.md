# Dispatch sources for the attributes of a file

`attribute-watch.c` checks that dispatch sources which watch a file for `NOTE_ATTRIB` only do not use an inotify instance, and that they still hear of every change. It also checks that dispatch keeps out of the descriptor numbers a program uses.

Linux gives a user 128 inotify instances by default (`fs.inotify.max_user_instances`). libdispatch in the simulator watches the file in `SIMULATOR_MEMORY_WARNINGS` in nearly every process, so one simulator alone could reach the limit. darlingserver now watches such a file once for all processes (`xsim/attribute_watches.hpp`) and gives them an eventfd to share. That is only for the kqueues of libdispatch and of the work queue. A kqueue of the program keeps its own inotify instance, because its events must be there as soon as the change was made.

It uses only public calls. Build it as a Darwin executable against libSystem with blocks and run it in a guest:

```
cc -fblocks -o attribute-watch darling/tests/attribute-watch.c
./attribute-watch
```

The cases are listed at the top of the source. Each prints `PASS` or `FAIL`, and the exit status is 1 if any failed. It starts itself again as `attribute-watch watch <path>` for the case with other processes. The number of inotify instances comes from Linux's `/proc`; without it a `NOTE` says so and that check passes.

Runs in a container without a simulator:

| Case | Without the change | With the change |
|---|---|---|
| `shared`: other processes without an inotify instance | FAIL | PASS (four runs) |
| `shared`: this process without an inotify instance | FAIL | PASS (four runs) |
| `numbers` | FAIL | PASS |
| the others | PASS | PASS (four runs) |

In a simulator, `close` ended with a crash in libdispatch as long as the kqueues of the work queue, or the epoll and eventfd that wait for them, had ordinary numbers. It passes in the container on both builds, since Darling's own libdispatch does not use the work queue's kqueue. libkqueue's `test/vnode-shared.c` covers the kqueues of a program and passes on both builds.
