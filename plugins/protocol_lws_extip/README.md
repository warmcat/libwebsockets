# `protocol_lws_extip` Plugin

This plugin implements a very lightweight UDP-based IP detection mechanism that's cheap to operate even for millions of clients. It operates cleanly from behind NAT environments, allowing clients to be notified within 60s of their external IP changing. To protect against UDP reflection/amplification attacks, it uses a zero-state HMAC-SHA256 cookie validation mechanism that requires an attacker to own the IP it's attacking from in order to receive a valid cookie.

## Build requirements

 - LWS_WITH_UDP=1
 - LWS_WITH_EXTIP=1
 - LWS_WITH_SYS_ASYNC_DNS=1

## Operation

1. **Client** resolves the server hostname via `lws_async_dns` for both A (IPv4) and AAAA (IPv6) records, detecting them them entirely independently over separate UDP sockets.
2. **Client** requests an IPv4/IPv6 cookie (`R`).
3. **Server** issues a `C` with the cookie and the address it saw the `R` from. The cookie is a stateless HMAC-SHA256 signature of the client's current IP and port.
4. **Client** pings periodically (`P` with the cookie).
5. **Server** validates the cookie against the incoming IP address. If it matches, the Server replies with an `O` (OK heartbeat).
6. If the NAT drops and the Client changes IPs, the ping arrives from a new IP. The HMAC fails to validate against the new IP. The Server instantly replies with `I` and the new IP, denoting an IP change.
7. The Client clears its cookie, reports the newly verified IP with `lws_extip_report()` and `LWS_EXTIP_STATUS_CHANGED`, and loops back to step 1.
8. If the Client hears nothing from the server for 90 seconds on a specific family socket, it declares that IP route offline and reports it with `LWS_EXTIP_STATUS_OFFLINE`.

### The client keeps trying

Being without an address for a family may mean nobody can reach the node on
it, and the cause is usually a passing one: the node started before its
network or resolver was ready, or the server is being restarted or has moved.
So the client never gives up on a family:

|What's wrong|What the client does|
|---|---|
|The server's name didn't resolve for the family|Looks it up again after 5s, doubling to every 5 minutes|
|The server has been silent for 90s|The same lookup, in case it moved, while still asking the address it has; a new address is taken only if the one in use is no longer listed|
|A request went unanswered|Sends it again after 3s, doubling to every 30s|
|Its udp socket was closed, or couldn't be made|Makes another, and asks for a cookie again|

A server that restarts has a new secret, so it answers the client's next ping
with `I`, and the client carries on from step 7.

Every request carries a fresh random 16-byte nonce from the client, and every
reply echoes it:

|datagram|contents|
|---|---|
|`R`|`R`, nonce, 32 zero bytes|
|`P`|`P`, nonce, cookie|
|`C`|`C`, nonce, cookie, the client's address as text|
|`O`|`O`, nonce|
|`I`|`I`, nonce, the client's address as text|

The sizes are exact: the earlier protocol, without the nonce, is neither
answered by the server nor taken by the client, so clients and servers must be
updated together.

## Per-Vhost Options (PVOs)

The plugin can operate as a server or a client on a per-vhost basis. Both modes can be enabled simultaneously if acting as a peer.

### Server Mode PVOs

To enable the server:
- `"listen-port"`: Set the UDP port to listen on. Presence of this option implicitly enables the server.

### Client Mode PVOs

To enable the client:
- `"connect"`: **(Mandatory for client)** The address and port of the server to ping, formatted as `address:port`. Presence of this option implicitly enables the client.

## Integration

When the client detects an IP change, or loses sight of its IP, it reports it
with `lws_extip_report(..., LWS_EXTIP_SRC_EXTIP, ...)`.  The context keeps each
source's view separately, and the address it broadcasts in the `ext-ips` SMD
message, and returns from `lws_extip_get_best()`, is the one from the strongest
source that has one: the router (`protocol_lws_extip_router`), then this
plugin, then the DHT consensus.

## lwsws Config Example

To configure the plugin to run as a server using the `lwsws` JSON convention, you can add it to your vhost's `ws-protocols` section.

```json
{
  "vhosts": [
    {
      "name": "myvhost",
      "port": 443,
      "ws-protocols": [
        {
          "protocol-lws-extip": {
            "status": "ok",
            "listen-port": "49200"
          }
        }
      ]
    }
  ]
}
```

## Security notes

- The client sockets are bound rather than connected, so the kernel delivers
  datagrams from any source to them.  The client therefore checks that the
  source address *and* port of a `C` / `O` / `I` datagram match the server
  address it resolved and sent its request to, and drops anything else.  Since
  these replies set the process-wide notion of the node's external IP (and the
  SMD `ext-ips` broadcast derived from it), without that check any host able to
  reach the bound port - including an off-path spoofer - could set it.
- But an off-path spoofer can send from the server's address too, so that
  alone is no proof.  The client only takes a reply that echoes the nonce of
  the request it has outstanding, compared in constant time, and only once:
  the nonce is fresh and random for each request, and unknown to anybody who
  can't see the request.  This matters because the address may be published
  in the node's DNS (see `protocol_lws_dht_dnssec_monitor`).  Somebody on the
  path between client and server can still see the nonce, and decides what
  address the server sees anyway.
- The client also pairs each reply with the request it actually made: it only
  sends `R` when it has no cookie and `P` when it has one, so a `C` is only
  honoured while no cookie is held, and an `O` or `I` only while one is.  An
  unsolicited reply cannot drive a state transition.
- An `I` (or the address trailing a `C`) that does not parse as a numeric
  address is dropped rather than reported: reporting the zeroed result would
  be taken as "offline" and would clear the address we do have.
- The server compares the ping cookie with `lws_timingsafe_bcmp()`.
- The server still answers an `R` from an unvalidated source (it must, to
  bootstrap the cookie), so it is technically a UDP reflector; the requests
  are padded to the size of the largest reply less its address, so the reply
  is under 2x the size of the request, and everything after the
  bootstrap requires a cookie the sender can only obtain at its own address.
  Do not expose the server port to the internet without a packet-rate limit in
  front of it if that gain matters to you.
