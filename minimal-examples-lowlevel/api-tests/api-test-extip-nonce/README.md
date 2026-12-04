# lws-api-test-extip-nonce

The extip client learns the node's external address from the extip server's
replies, and that address may be published in the node's DNS.  The source
address of a reply is no proof the server sent it: an off-path spoofer can
send from that address too.  So each request carries a fresh random nonce, and
only a reply echoing the nonce of the request outstanding counts, once.

The test has one udp socket of its own, playing the server to the plugin's
client, and a client to the plugin's server.

|step|what happens|what must be true|
|---|---|---|
|1|the plugin's client asks the test, as its server, for a cookie|it sends `R` with a nonce|
|2|from the address it asked: `C` with the wrong nonce, `C` with none, `C` with the right one, then `I` reusing it|only the right `C`, the first time, sets the external address|
|3|the test sends the plugin's server `R` and `P` without a nonce, then `R` with one|only the last is answered, with a `C` echoing its nonce|
|4|the test pings with the cookie, and with a wrong cookie|`O` and `I`, each echoing its own `P`'s nonce|

The plugin is built into the test.

## Switches

|switch|meaning|
|---|---|
|--port <port>|first of two udp ports to use: the plugin's server, then the test's socket (required)|
|--help|Show the switches|

## Build and run

Needs `LWS_WITH_EXTIP`, `LWS_WITH_UDP`, `LWS_WITH_SYS_ASYNC_DNS` and
`LWS_WITH_SYS_SMD`.  ctest gives it two ports from the port allocator.

```
$ ctest -R api-test-extip-nonce
```

Exits 0 if every step passed.
