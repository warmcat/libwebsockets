# lws-api-test-tls-mem-cert

An lws client and lws tls server vhosts in one process confirm a server
vhost given its cert and key in memory (`.server_ssl_cert_mem` and
`.server_ssl_private_key_mem`), and no cert files, serves over tls:

|case|expected|
|---|---|
|cert in memory|an h1 request is served|
|cert in memory, `LWS_SERVER_OPTION_IGNORE_MISSING_CERT`|an h1 request is served: the cert files are missing, but the cert in memory is used|

Each case has its own server vhost, on its own port.

## The PKI

It uses the certs of `api-test-tls-renew`:

|File|What|
|---|---|
|`ca.crt`|A throwaway CA, its key not kept, which the client trusts|
|`server.crt` / `.key`|Server cert for `short.example`, signed by `ca.crt`|

## Running it

```
$ lws-api-test-tls-mem-cert -p 7681 --certs <api-test-tls-renew dir>
```

|Option|Meaning|
|---|---|
|`-p <port>`|Port of the first tls server vhost, the next one is on the next port (default 7681)|
|`-s <address>`|Address the client connects to (default `localhost`)|
|`--certs <dir>`|Dir holding the certs and key (default `.`)|
