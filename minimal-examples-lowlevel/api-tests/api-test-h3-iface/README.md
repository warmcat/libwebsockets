# lws-api-test-h3-iface

An h3 server vhost given an `iface` by name has a quic listener beside each
of its tcp ones, at the same address of the iface:

 - **the name is not what the udp socket binds**: it used to be, which had it
   looked up as a dns name, and the vhost served no h3 at all.

 - **an af the iface has no address for yet** doesn't stop the other one from
   having its quic listener.

 - **when the iface gets an address for that af**, the vhost listens there on
   tcp and on quic.

Changing the addresses of an interface needs `CAP_NET_ADMIN`, so the test
enters a user and network namespace of its own, where it has it.  There it
brings `lo` up and removes its `::1`, and creates the vhost on iface `lo`.  An
h3 client in the same process, that may not fall back to tcp, gets `/` from
`127.0.0.1`.  Then `lo` is given `2001:db8::1`: once the vhost accepts a tcp
connection there, the client gets `/` from `[2001:db8::1]`, and from
`127.0.0.1` again.

lws hears of the new address by netlink, so at once; without
`LWS_WITH_NETLINK` it is the periodic retry of the vhosts that wait for their
iface, every 30s, and the test takes that long.

It exits 77, which ctest shows as skipped, where it can't set that up: user
namespaces are not allowed (eg, by `kernel.unprivileged_userns_clone` or an
AppArmor policy), or `lo` can't have the addresses (eg, ipv6 is disabled).

Needs `LWS_ROLE_H3`, both `LWS_WITH_IPV4` and `LWS_WITH_IPV6`, and Linux.

```
$ ./bin/lws-api-test-h3-iface --cert localhost-100y.cert --key localhost-100y.key
```

The cert and key are in `../api-test-ws-close`.
