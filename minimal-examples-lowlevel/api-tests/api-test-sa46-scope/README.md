# lws-api-test-sa46-scope

`lws_sa46_scope()` says how far an address reaches: unusable, documentation,
loopback, link-local, private or global.  Code uses it before sending to an address
somebody else chose, eg, a peer's ICE candidate, a QUIC server's
`preferred_address` or a DHT node, so the address can't lead somewhere they
have no business directing us, like our own host or network.

The test checks addresses on and either side of the edges of the
special-purpose ranges in the IANA IPv4 and IPv6 registries, and IPv6 addresses
that carry an IPv4 one (IPv4-mapped, NAT64 and 6to4), which must have the scope
of the IPv4 address they carry.  The IPv6 cases need `LWS_WITH_IPV6`, and the
test is only built with `LWS_WITH_NETWORK`.

## Run

```
$ ctest -R api-test-sa46-scope
```

Exits 0 if every address got the scope it should.
