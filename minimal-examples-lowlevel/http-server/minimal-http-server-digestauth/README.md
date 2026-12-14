# lws minimal http server digest auth

Protects a mount with HTTP Digest Auth (RFC 7616), checked against an htdigest
format password file.

There are two mounts: a normal one at `/` and one behind Digest Auth at
`/secret`.

|what|value|
|---|---|
|user|`user`|
|password|`password`|
|realm|`lwsws`|
|password file|`./da-passwords`|

## The password file

Each line is `user:realm:HA1`, as apache's `htdigest` writes them:

```
 $ htdigest -c ./da-passwords lwsws user
```

`HA1` is the hex MD5 of `user:realm:password`.  lws also takes the SHA-256 of
the same string there, for clients that can do better than MD5:

```
 $ echo "user:lwsws:$(printf '%s' 'user:lwsws:password' | sha256sum | cut -d' ' -f1)" >> ./da-passwords
```

lws offers the algorithms the file has lines for in the mount's realm, SHA-256
first, so give every user of a realm the same kinds of line.

The mount's `basic_auth_realm` has to be the realm the lines were made with.

## The authenticated user

`lws_http_basic_auth_user(wsi)` gives the user name, as it does for Basic Auth.

## Limits

Use it over https: within a nonce's life (5 minutes) somebody who saw a request
can send the same request again.  More in the Digest Auth part of
`READMEs/README.lwsws.md`.

## build

```
 $ cmake . && make
```

Needs `LWS_WITH_HTTP_BASIC_AUTH` and `LWS_WITH_HTTP_DIGEST_AUTH`, which
needs tls (`LWS_WITH_SSL`).

## usage

```
 $ ./lws-minimal-http-server-digestauth
[...] USER: LWS minimal http server digest auth | visit http://localhost:7681
```

Visit `http://localhost:7681`, follow the link to `/secret`, and give `user` /
`password` when the browser asks.  Or

```
 $ curl --digest -u user:password http://localhost:7681/secret/index.html
```
