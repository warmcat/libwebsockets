# lws-api-test-tls-client-expired

`LCCSCF_ALLOW_EXPIRED` on a client connection forgives the dates of the
server's cert, and nothing else: who signed it still decides.

Three server vhosts, one port each, present a cert for the same key and
names.  A client vhost trusts only `ca.cert`, with the OS trust store off.

|Server vhost|Its cert|
|---|---|
|`valid`|in date, signed by `ca.cert`|
|`expired`|signed by `ca.cert`, its dates passed in 2021|
|`expired-other-key`|the same dates, naming `ca.cert`'s subject as its issuer, but signed by another key|

|Case|Server|Connection flags|Connecting|
|---|---|---|---|
|`valid`|`valid`||served: so a refusal below means something|
|`expired`|`expired`||refused|
|`expired, ALLOW_EXPIRED`|`expired`|`LCCSCF_ALLOW_EXPIRED`|served|
|`expired-other-key`|`expired-other-key`||refused|
|`expired-other-key, ALLOW_EXPIRED`|`expired-other-key`|`LCCSCF_ALLOW_EXPIRED`|refused: the dates are forgiven, the signature is not|

## The certs

`ca.cert` is a throwaway CA valid for 100 years, and `server.key` the key all
three server certs are for.  The keys of the CA, and of the same-named CA
that signed `expired-other-key.cert`, were not kept: the certs can't be
reissued, only replaced as a set.

## Running it

```
$ lws-api-test-tls-client-expired -p 7681 --certs <this dir>
```

|Option|Meaning|
|---|---|
|`-p <port>`|First of the three adjacent server ports (default 7681)|
|`-s <address>`|Address the client connects to (default `localhost`)|
|`--certs <dir>`|Dir holding the certs and key (default `.`)|
