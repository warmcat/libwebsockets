# lws api test tls-cipher-list

A vhost whose cipher list has nothing the tls library can use must fail to be
created, on every backend that takes the list.  It must not come up quietly on
the library's default ciphers, which is what the OpenSSL backend used to do.  A
usable list, or none, must still work.  Schannel and BearSSL take no cipher
lists, so the test isn't built for them.

Each case creates one vhost and checks whether it was created:

Case|List|Backends
---|---|---
srv-default|none|all
srv-good, srv-bad|server TLS1.2 list (GnuTLS: priority string)|OpenSSL, mbedTLS, GnuTLS
srv-good-tls13, srv-bad-tls13|server TLS1.3 list|OpenSSL with `SSL_CTX_set_ciphersuites()`
srv-good-iana, srv-bad-iana|server `tls_ciphers_iana`|OpenSSL, mbedTLS, openHiTLS
cli-good, cli-bad|client TLS1.2 list|OpenSSL, mbedTLS, GnuTLS

## usage

Commandline option|Meaning
---|---
-d <loglevel>|Debug verbosity in decimal, eg, -d15
--port <port>|First of the consecutive ports the server cases listen on
--cert <file>|Server certificate (required)
--key <file>|Server private key (required)

```
 $ ./lws-api-test-tls-cipher-list --cert localhost-100y.cert --key localhost-100y.key
[2026/12/03 12:01:10:2511] U: LWS API selftest: unusable cipher lists are refused
[2026/12/03 12:01:10:2530] U: PASS: srv-default: created
[2026/12/03 12:01:10:2541] U: PASS: srv-good: created
[2026/12/03 12:01:10:2543] U: PASS: srv-bad: refused
...
[2026/12/03 12:01:10:2602] U: Completed: PASS
```
