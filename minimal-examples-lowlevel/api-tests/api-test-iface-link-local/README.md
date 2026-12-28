# lws-api-test-iface-link-local

A server vhost given an `iface` by name also listens on the iface's ipv6
address when that is link-local, as on an interface of a network with no ipv6
configuration.  The bind to a link-local address needs the iface's index as
its scope id: with a wrong one it fails with ENODEV, and so does the vhost.

Making an interface whose only ipv6 address is link-local needs
`CAP_NET_ADMIN`, so the test enters a user and network namespace of its own,
where it has it.  There it brings `lo` up, replaces its `::1` by `fe80::1`,
creates a vhost on iface `lo`, and connects to `[fe80::1%lo]` on its port.

It exits 77, which ctest shows as skipped, where it can't set that up: user
namespaces are not allowed (eg, by `kernel.unprivileged_userns_clone` or an
AppArmor policy), or `lo` can't have the address (eg, ipv6 is disabled).

Needs `LWS_WITH_IPV6` and Linux.

```
$ ./bin/lws-api-test-iface-link-local
```
