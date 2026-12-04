# Secure Streams

## Default Secure Streams policy

Similar to how low-level lws provides a default protocol
suitable for the common case of http processing that is
available is no explicit user protocol is provided, SS
provides a simple default policy that is suitable for
https connections that are trusted by the system trust
store.

This typically requires:

 1) Openssl, which is wired up to a trust store
 2) Http GET type connections on :443

If you need anything more complicated, you will have to
provide your own policy JSON in place of the default one.

The default policy defines a streamtype "__default" that
allows overriding `${endpoint}` with metadata.  What you
put here may be just the endpoint address like `mysite.com`,
or it can be a url like `https://mysite.com:1234/path`,
the elements given here control the stream address, port and
url path.

A value from outside the process (an SS proxy client's, or one
captured from a response header) can't make an endpoint a `file://`
url or a `+` Unix Domain Socket address.  And if the policy endpoint
is more than a single `${name}`, eg, `${bucket}.mysite.com`, it can't
contain url delimiters (`:` `/` `\` `@` `?` `#` `[` `]` `%`), so it
can't replace the parts the policy wrote: see `endpoint` in
`lib/secure-streams/README.md`.  In the same way, such a value may only fill
in its own slot in a policy `http_url` or mqtt topic, not add path segments,
query parameters or topic levels: see `http_url` and `mqtt_topic` there.

## Who can use a Secure Streams proxy

A Secure Streams proxy (`lws_ss_proxy_create()`) makes connections for its
clients using its own policy and whatever credentials it holds: the system
auth token, client certificates, signing keys, cookies.  Anybody who can use
the proxy gets the use of them, so it matters who can reach its listener.

### Unix Domain Socket proxy link

By default the proxy listens on, and clients connect to, `@proxy.ss.lws` in the
Linux abstract namespace (`/tmp/proxy.ss.lws` elsewhere).  The proxy checks
who each client is, see `.ss_proxy_perms`.  But clients do **not** check who
the proxy is, and a name in the abstract namespace has no filesystem
permissions: it belongs to whichever local process binds it first, whatever
user it runs as.  A local user who binds the name while the proxy is not
listening (before it starts, or while it restarts, after which the real
proxy's own bind fails) receives every client's streamtypes, metadata (which
may be API keys or tokens) and payload, and can answer them with anything it
likes.

So where the proxy's identity matters, give the proxy and its clients a socket
path in the filesystem instead (`.ss_proxy_bind`, eg, `/run/myproxy/proxy.ss`
for the proxy and `+/run/myproxy/proxy.ss` for the clients), in a directory
only the proxy's user may create files in.  Then the file's owner and mode
decide who can be the proxy and who can reach it.  Clients log the proxy's
uid and gid when they connect, where the platform can tell them (Linux and
the BSDs).

### tcp proxy link

A proxy listening on tcp (`lws_ss_proxy_create()` with a port, eg,
`ssproxy-socket -p <port>`) has **no client authentication**: anybody who can
connect to the port can create any client streamtype in the proxy's policy,
set its metadata, and send payload.  So:

 - With no `.ss_proxy_bind` (or `bind` argument), the listener is bound to
   loopback only: 127.0.0.1, or ::1 in a build without IPv4.

 - A bind that is not a numeric loopback address (127.0.0.0/8, ::1) is
   refused, unless the context creation info sets
   `.ss_proxy_tcp_allow_remote`.  Only set it where the network the port is
   reachable from is itself trusted, eg, firewalled to the containers or VMs
   the clients run in.  lws warns about it when the proxy starts.

The link is not authenticated in the other direction either: a client cannot
tell that what answers on the address is the real proxy.
