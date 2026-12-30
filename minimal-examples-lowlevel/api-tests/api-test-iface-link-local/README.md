# lws-api-test-iface-link-local

A server vhost given an `iface` by name listens on the iface's addresses,
also when it has none for one af, or only a link-local ipv6 one:

 - **no ipv6 address**, as on an interface with ipv6 disabled, or one down at
   startup: the vhost listens on ipv4, its ipv6 listen socket waiting for an
   address.  It must not try to bind that socket to the ipv4 address mapped
   to ipv6, which a v6-only socket refuses (EINVAL), failing the vhost.
   Asked for any free port, it keeps the one ipv4 chose.  A client bound to
   the iface still uses the mapped address, to reach a peer at a mapped
   address.  Only with `LWS_WITH_IPV4`: in an IPv6-only build such an iface
   is not usable.

 - **only a link-local ipv6 address**, as on an interface of a network with
   no ipv6 configuration: the vhost listens there too.  The bind to a
   link-local address needs the iface's index as its scope id: with a wrong
   one it fails with ENODEV, and so does the vhost.

 - **no ipv4 address**, only the link-local ipv6 one: the vhost listens on
   ipv6, its ipv4 listen socket waiting for an address.  That wait must not
   stop the ipv6 listen socket, neither when the vhost is created nor when
   it is retried later.  Only with `LWS_WITH_IPV4`.

Making such interfaces needs `CAP_NET_ADMIN`, so the test enters a user and
network namespace of its own, where it has it.  There it brings `lo` up and
removes its `::1`, creates a vhost on iface `lo` and connects to `127.0.0.1`
on its port, does the same with a vhost on any free port, and has an lws
client bound to iface `lo` connect to `[::ffff:127.0.0.1]`.  Then it gives
`lo` `fe80::1`, creates another vhost on iface `lo`, and connects to
`[fe80::1%lo]` on its port.  Last it removes `127.0.0.1` from `lo`, and does
the same with a third vhost.

It exits 77, which ctest shows as skipped, where it can't set that up: user
namespaces are not allowed (eg, by `kernel.unprivileged_userns_clone` or an
AppArmor policy), or `lo` can't have or lose the addresses (eg, ipv6 is
disabled).

Needs `LWS_WITH_IPV6` and Linux.

```
$ ./bin/lws-api-test-iface-link-local
```
