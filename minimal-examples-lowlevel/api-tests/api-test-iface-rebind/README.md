# lws-api-test-iface-rebind

A server vhost given an `iface` by name listens again when the iface's
addresses change, as soon as netlink tells lws, rather than at the periodic
retry of the vhosts that wait for their iface (every 30s):

 - **its ipv4 address changes**, eg, a new DHCP lease: the vhost listens on
   the new one.

 - **it gets an ipv6 address**, having none when the vhost was created: the
   vhost listens on it as well.

 - **that was a link-local one, and it gets a global one too**: the vhost
   listens on the global one, as it would had it been created now.

 - **it gets another global one**: the vhost goes on listening on the first.
   An address added to an iface doesn't take a server away from the one it
   is reached at.

Changing the addresses of an interface needs `CAP_NET_ADMIN`, so the test
enters a user and network namespace of its own, where it has it.  There it
brings `lo` up and removes its `::1`, creates a vhost on iface `lo` and
connects to `127.0.0.1` on its port.  Then it changes the ipv4 address of `lo`
to `10.9.0.1`, and gives it up to 3s, servicing lws, to accept a connection
there.  Then it gives `lo` `fe80::1`, and the same time to accept one at
`[fe80::1%lo]`, and `2001:db8::1`, and the same at `[2001:db8::1]`.  Last it
gives `lo` `2001:db8::2` as well, and `[2001:db8::1]` must accept a connection
every 50ms of the second after.

It exits 77, which ctest shows as skipped, where it can't set that up: user
namespaces are not allowed (eg, by `kernel.unprivileged_userns_clone` or an
AppArmor policy), or `lo` can't have the addresses (eg, ipv6 is disabled).

Needs `LWS_WITH_NETLINK` and Linux.

```
$ ./bin/lws-api-test-iface-rebind
```
