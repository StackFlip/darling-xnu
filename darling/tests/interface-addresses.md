# Interfaces and their IPv6 addresses

`interface-addresses.c` checks what `getifaddrs()` and the `NET_RT_IFLIST` and `NET_RT_IFLIST2` queries list.

Two functions answered these queries. The one behind `getifaddrs()` knew no IPv6 addresses and no traffic counters. The other had counters, but gave IPv4 addresses to a program that asked for IPv6. Now one function answers all of them.

It uses only public calls. Build it as a Darwin executable against libSystem and run it in a guest:

```
cc -o interface-addresses darling/tests/interface-addresses.c
./interface-addresses
```

The IPv6 addresses to expect come from Linux's `/proc/net/if_inet6`; without it a `NOTE` says so. An interface without an IPv4 address is still missing, as in the list that Linux gives for `SIOCGIFCONF`.

| Case | Without the change | With the change |
|---|---|---|
| `loopback` (::1), `linux`, `family` (IPv6), `counters` | FAIL | PASS |
| the others | PASS | PASS |
