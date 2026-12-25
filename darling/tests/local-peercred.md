# The user at the other end of a UNIX socket

`local-peercred.c` checks `LOCAL_PEERCRED` and `getpeereid()` for a peer in this process and in another one.

For another process the answer was a zeroed structure: user and group 0, and no version. So every client looked like root. Now darlingserver names the guest's user of that process (`process_uidgid`). XNU keeps the credentials from the time of the connection, so the answers differ for a peer that changed its user since then, and for one that has ended (that one gets the caller's user).

It uses only public calls. Build it as a Darwin executable against libSystem and run it in a guest, not as root:

```
cc -o local-peercred darling/tests/local-peercred.c
./local-peercred
```

| Case | Without the change | With the change |
|---|---|---|
| `accept`, `connect` | FAIL | PASS |
| `pair`, `short` | PASS | PASS |
