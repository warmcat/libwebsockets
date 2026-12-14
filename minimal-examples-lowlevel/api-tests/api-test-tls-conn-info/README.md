# lws api test tls-conn-info

`lws_tls_conn_info()` tells what a connection's tls handshake negotiated: the
protocol version, the cipher suite, the key exchange group, and whether the
group is post-quantum (eg, the RFC 10024 hybrid `X25519MLKEM768`).  lws also
logs the same thing at INFO level as each tls handshake completes.

The test runs a server vhost per step and a client in one process.  Each step
makes one request, over h1, h2 and (if lws has h3) h3, and both ends describe
the connection: the client its own, the server the wsi the request came on,
which for h2 and h3 is a stream of the connection the tls belongs to.

 - both ends must get an answer with a version and a cipher
 - both ends use the same tls library, so they must give the same answer
 - where the tls library can name the group (OpenSSL 3.2+, BoringSSL,
   AWS-LC, GnuTLS), there must be one
 - a last request without tls must get no answer at either end

## Post-quantum

`--groups` sets the vhosts' group list (OpenSSL), and `--ciphers` their cipher
list in the tls library's own syntax, eg, a GnuTLS priority string.
`--expect-pq` then requires every tls step to have used a post-quantum group.

With an OpenSSL that has ML-KEM (3.5+), ctest also runs
`api-test-tls-conn-info-pq`, restricting both ends to `X25519MLKEM768`.

On GnuTLS, lws puts the ML-KEM hybrid groups first by default (where the
GnuTLS has them: recent, built with leancrypto), so ctest runs
`api-test-tls-conn-info-pq-default` with `--expect-pq` and no cipher list.
`--skip-without-pq` makes it exit 77, skipped, on a GnuTLS without them.

## usage

Commandline option|Meaning
---|---
-d <loglevel>|Debug verbosity in decimal, eg, -d15
--port <port>|First of the four consecutive ports the server vhosts listen on
--cert <file>|Server certificate (required)
--key <file>|Server private key (required)
--groups <list>|Group list for both ends (OpenSSL), eg, `X25519MLKEM768`
--ciphers <list>|Cipher list for both ends, in the tls library's syntax
--expect-pq|Every tls step must have used a post-quantum group
--skip-without-pq|Exit 77 (skipped) if the tls library has no ML-KEM hybrid groups (GnuTLS)

```
 $ ./lws-api-test-tls-conn-info --cert localhost-100y.cert --key localhost-100y.key
[2026/12/03 09:33:49:0170] U: next_step: step 0: h1 over tls
[2026/12/03 09:33:49:0259] U:   client: rc 0, 'TLS1.3' 'TLS_AES_256_GCM_SHA384' 'SECP256R1'
[2026/12/03 09:33:49:0259] U:   server: rc 0, 'TLS1.3' 'TLS_AES_256_GCM_SHA384' 'SECP256R1'
[2026/12/03 09:33:49:0259] U: PASS: step 0: h1 over tls
...
[2026/12/03 09:33:49:0476] U: Completed: PASS (0 of 4 steps failed)
```
