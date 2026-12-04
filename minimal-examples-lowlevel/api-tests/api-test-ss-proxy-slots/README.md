# lws-api-test-ss-proxy-slots

A Secure Streams policy can leave a `${metadata}` slot in a url path or query,
or in an mqtt topic, for an SS proxy client to fill in, eg,
`users/${uid}/profile`.  The client may only fill in its own slot: if its value
could bring url or topic structure with it, it could make the proxy ask for
anything else on that server, under the policy's credentials.

The test is an SS proxy, a small server on a tcp port that notes the http
request lines and mqtt topics it gets, and a raw client of its own proxy that
speaks the serialized SS protocol the way an sspc client process would.  For
each leg the client creates a stream, sets one metadata value, and asks the
proxy for the onward connection.

|leg|policy template|value the client sets|what must happen|
|---|---|---|---|
|url path slot|`users/${uid}/profile`|`alice`|server gets `GET /users/alice/profile`|
|url path, extra segments|`users/${uid}/profile`|`alice/../../admin`|refused|
|url path, dot dot segment|`users/${uid}/profile`|`..`|refused|
|url path, starts query|`users/${uid}/profile`|`alice?admin=1`|refused|
|url path, starts fragment|`users/${uid}/profile`|`alice#`|refused|
|url path, escaped dots|`users/${uid}/profile`|`%2e%2e`|refused|
|url path, backslash|`users/${uid}/profile`|`..\admin`|refused|
|url query slot|`search?q=${term}`|`a/b?c%20d`|server gets `GET /search?q=a/b?c%20d`|
|url query, extra parameter|`search?q=${term}`|`a&admin=1`|refused|
|url all from metadata|`${path}`|`x/../y?z=1`|server gets `GET /x/../y?z=1`|
|endpoint url path|endpoint `${endpoint}`|`http://server:port/x/${endpoint}`|server gets `GET /x/${endpoint}`, not expanded again|
|ws path slot|`users/${uid}/feed`|`alice`|server gets `GET /users/alice/feed`|
|ws path, extra segments|`users/${uid}/feed`|`../admin`|refused|
|mqtt topic slot|`devices/${uid}/cmd`, will `devices/${uid}/status`|`dev1`|broker gets both topics|
|mqtt topic, extra level|as above|`tenantB/dev9`|refused|
|mqtt topic, + wildcard|as above|`+`|refused|
|mqtt topic, # wildcard|as above|`#`|refused|

Refused means the proxy tells the client the stream is `LWSSSCS_UNREACHABLE`,
and nothing connects to the server.  The ws legs need `LWS_ROLE_WS` and the mqtt
legs `LWS_ROLE_MQTT`; without them, those legs are left out.

The policy is built into the test.

## Switches

|switch|meaning|
|---|---|
|--port <port>|tcp port for the test server (required)|
|--server <address>|Address of the test server (default localhost)|
|--help|Show the switches|

## Build

Needs `LWS_WITH_SECURE_STREAMS_PROXY_API`, `LWS_WITH_CLIENT`,
`LWS_WITH_SERVER`, `LWS_WITH_UNIX_SOCK`, and a JSON policy build (not
`LWS_WITH_SECURE_STREAMS_STATIC_POLICY_ONLY`).  It is registered with ctest as
`api-test-ss-proxy-slots`, with a free port from the ctest port allocator.

## Run

```
$ ctest -R api-test-ss-proxy-slots
```

## Exit

0 if every leg passed, otherwise nonzero.
