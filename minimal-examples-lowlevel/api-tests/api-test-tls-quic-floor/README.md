# lws-api-test-tls-quic-floor

Which vhosts still talk TLS 1.2.

wolfSSL only makes a QUIC connection from a tls ctx that can't negotiate less
than TLS 1.3, and a vhost's tcp connections come from the same ctx.  So on
wolfSSL a vhost that does QUIC, one with `h3` in its alpn list as the default
list has, is TLS 1.3 only for tcp too, as server and as client.  A vhost
without `h3` in its alpn list is not.  With the other tls libraries no vhost
has the floor.

Two server vhosts and two client vhosts in one process, all over tcp and h1:

|vhost|alpn list|TLS versions|
|---|---|---|
|`s12`|`http/1.1`|1.2 only|
|`sq`|the default|all it has|
|`c12`|`http/1.1`|1.2 only|
|`cq`|the default|all it has|

|Case|Must be|
|---|---|
|`c12` to `s12`|served over TLS 1.2: neither does QUIC|
|`cq` to `sq`|served over TLS 1.3|
|`c12` to `sq`|refused on wolfSSL with QUIC in lws; elsewhere served over TLS 1.2|
|`cq` to `s12`|the same|

## Running it

```
$ lws-api-test-tls-quic-floor -p 7681 --port-quic 7682 --cert <cert> --key <key>
```

|Option|Meaning|
|---|---|
|`-p <port>`|Port of `s12` (default 7681)|
|`--port-quic <port>`|Port of `sq` (default 7682)|
|`-s <address>`|Address the clients connect to (default `localhost`)|
|`--cert <file>`, `--key <file>`|The server vhosts' cert and key (required)|
