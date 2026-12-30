# lws-api-test-iface-rebind

A server vhost given an `iface` by name listens again when the iface's
addresses change, as soon as netlink tells lws, rather than at the periodic
retry of the vhosts that wait for their iface (every 30s):

 - **its ipv4 address changes**, eg, a new DHCP lease: the vhost listens on
   the new one.

 - **it gets an ipv6 address**, having none when the vhost was created: the
   vhost listens on it as well.

Changing the addresses of an interface needs `CAP_NET_ADMIN`, so the test
enters a user and network namespace of its own, where it has it.  There it
brings `lo` up and removes its `::1`, creates a vhost on iface `lo` and
connects to `127.0.0.1` on its port.  Then it changes the ipv4 address of `lo`
to `10.9.0.1`, and gives it up to 3s, servicing lws, to accept a connection
there.  Last it gives `lo` `fe80::1`, and the same time to accept one at
`[fe80::1%lo]`.

It exits 77, which ctest shows as skipped, where it can't set that up: user
namespaces are not allowed (eg, by `kernel.unprivileged_userns_clone` or an
AppArmor policy), or `lo` can't have the addresses (eg, ipv6 is disabled).

Needs `LWS_WITH_NETLINK` and Linux.

```
$ ./bin/lws-api-test-iface-rebind
```
