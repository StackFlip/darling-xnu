# One kevent registration per udata value

`kevent-udata-specific.c` checks that `EV_UDATA_SPECIFIC` keeps a separate registration for every udata value of one descriptor, signal, timer or user event. Dispatch sources rely on it: a program may watch one open file or one signal from several sources.

Build it for the simulator with any iOS SDK, or as a Darwin executable against libSystem, and run it in a guest:

```
clang -fblocks -o kevent-udata-specific darling/tests/kevent-udata-specific.c
./kevent-udata-specific
```

It prints `kevent-udata-specific: ok` and exits with 0, or names the line that failed. Cases:

- `vnode`: two registrations of one descriptor both report a write, deleting one leaves the other, and closing the descriptor ends both.
- `socket`: two registrations of one socket both report that the peer closed it.
- `signal`: two registrations of one signal both report it, and deleting one leaves the other.
- `timer`: two timers with one identifier both fire.
- `user`: triggering one of two user events with one identifier reports only that one.
- `dispatch`: five dispatch sources on one descriptor, two on one serial queue, one on another and two on a global queue, each get one event per write, and cancelling one does not affect the rest. Serial queues register through `kevent_id()`, global queues through `kevent_qos()`.
- `dispatch signal`: two sources for one signal on one serial queue each get it once, and cancelling one leaves the other.

| Case | Without the fix | With the fix |
|---|---|---|
| `vnode` | one of two reports | ok |
| `socket` | one of two reports | ok |
| `dispatch` | the second source on a serial queue is refused with `ENOTSUP` | ok |
| `signal`, `timer`, `user` | the second registration replaces the first | ok |
| `dispatch signal` | the second source is refused with `ENOTSUP` | ok |
