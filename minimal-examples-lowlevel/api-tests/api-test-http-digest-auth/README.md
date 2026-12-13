# lws api test http digest auth

Mounts behind HTTP Digest Auth (RFC 7616) and an htdigest file, over every http
transport the build has: h1, h2 with prior knowledge, h2 over tls and h3.  lws
is both ends, in one process.

The client makes its own `Authorization:` header, so it can also send what a
proper client would not.  It asks once without credentials, for the challenge
and its nonce, and again with them on another connection: the server has to
know its own nonce without having kept it.

|mount|realm|what|
|---|---|---|
|`/`|-|public files, `./docroot`|
|`/private`|`test realm`|`./docroot-private`; the file has an MD5 and a SHA-256 line for the user|
|`/md5`|`md5only`|the same files; the file has only an MD5 line|
|`/who`|`test realm`|callback mount answering with `lws_http_basic_auth_user()`|

The ws protocol `da-ws-open` has nothing of its own in front of it, and `da-ws`
has the htdigest file as its `"digest-auth"` pvo, with `"auth-realm"`.

|request|expected|
|---|---|
|no credentials|401; a `Digest` challenge for each algorithm the file has for the realm, SHA-256 first, asking `qop="auth"`|
|right credentials, SHA-256 or MD5|200, the private file|
|wrong password, unknown user, credentials made for a POST, credentials for another realm the file also has, Basic credentials|401, challenged again, not as stale|
|right password, a nonce the server did not issue|401, with `stale=true`|
|wrong password, a nonce the server did not issue|401, not as stale|
|right credentials without `qop` (RFC 2069 style)|403|
|right credentials naming another path, or another query|403|
|right credentials for `/private//./x/../index.html?a=b%26c&d;e=%3D+f`, named as sent|200: it is the private file after the server's uri parsing|
|`/who` with right credentials|200, naming the user|
|`/md5/...`, SHA-256 credentials|401: the realm has no SHA-256 line|
|`/md5/...`, lws' own client with `auth_username` / `auth_password`|200|
|`/private/...`, lws' own client|200: it answers the first of the two challenges|
|`/private/...`, lws' own client given the wrong password|401 with the challenge, as a response: refused once, it does not answer again|
|`/pick`, lws' own client|200: a callback mount lists challenges the client can't answer (SHA-512-256, Basic, `qop="auth-int"`) ahead of one it can, and wants that one answered|
|ws upgrade to `/private/ws`, lws' own client|established, as the user: it signs `GET` on h1 and `CONNECT` on h2 / h3|
|ws upgrade to `/private/ws`, no or wrong credentials|401 with the challenge|
|ws upgrade to `/private/ws`, right credentials (for `GET` on h1, `CONNECT` on h2 / h3)|established, as the user|

With `LWS_WITH_SYS_FAULT_INJECTION`, another h1 vhost has the fault
`digest_nonce_old`, so its nonces are already too old when issued: right
credentials for one get 401 with `stale=true`, wrong ones 401 without.

## usage

Run it from this directory, where `./htdigest.txt`, `./docroot` and
`./docroot-private` are, as ctest does.

```
 $ lws-api-test-http-digest-auth
```

|option|meaning|
|---|---|
|`--server <name>`|address to listen on and connect to (default 127.0.0.1)|
|`-p`, `--h2c-port`, `--tls-port`, `--h3-port`, `--old-port`|the ports of the h1, h2 prior knowledge, tls, h3 and old-nonce vhosts|
|`-d <level>`|log level|
