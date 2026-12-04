# lws-api-test-dht-martian

Any dht node can tell us of others, and we will send to them.  So a node said
to be on our own host or network, or somewhere no node can be, must not get
into the routing table: that would have us probe there for whoever named it.
An IPv6 address carrying an IPv4 one, NAT64 or 6to4, is judged by the IPv4
address it leads to (see `lws_sa46_scope()`).

The test makes two dhts without sockets, so nothing is sent, and offers each a
node at each of a list of addresses with `lws_dht_insert_node()`.

|dht|keeps|refuses|
|---|---|---|
|public-only, as on the internet|global addresses|private, CGNAT, benchmarking, documentation, NAT64 / 6to4 of those, and the rest below|
|`allow_private_ads`, for a LAN or tests on loopback|global, private, and documentation addresses as stand-ins for public hosts|IETF protocol, "this network", multicast, IPv6 link-local (no zone), IPv4-mapped IPv6|

## Run

```
$ ctest -R api-test-dht-martian
```

Exits 0 if every address was kept or refused as it should be.
