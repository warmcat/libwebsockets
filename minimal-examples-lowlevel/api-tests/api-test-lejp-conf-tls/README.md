# lws api test lejp-conf-tls

The lwsws config's `"global"` section can set the tls policy for the whole
instance (`ciphers`, `tls13-ciphers`, `ecdh-curve` and their `client-`
forms): every vhost starts from it, and a vhost that sets its own keeps that.

Like lwsws, the test parses the globals into the context creation info,
creates the context from it, and then parses the vhosts with the same info.
The globals restrict the key exchange to X25519, which is not what OpenSSL
(X25519MLKEM768) or GnuTLS (P-256) would choose by themselves.  Of two tls
vhosts, `inherit` sets no policy of its own and `own` restricts itself to
P-384.  A client connects to each, and `lws_tls_conn_info()` must show the
handshake used X25519 with `inherit` and P-384 with `own`.

GnuTLS takes the groups in its priority string, so there the policy is
`ciphers`; on OpenSSL it is `ecdh-curve`.  The test is only built where
`lws_tls_conn_info()` can name the group: GnuTLS, OpenSSL 3.2+, BoringSSL
and AWS-LC.

## usage

Commandline option|Meaning
---|---
-d <loglevel>|Debug verbosity in decimal, eg, -d15
--port <port>|First of the two consecutive ports the tls vhosts listen on
--cert <file>|Server certificate (required)
--key <file>|Server private key (required)

```
 $ ./lws-api-test-lejp-conf-tls --cert localhost-100y.cert --key localhost-100y.key
[2026/12/03 09:41:02:1234] U: LWS API selftest: lwsws global tls policy
[2026/12/03 09:41:02:1301] U: PASS: vhost inherit: TLS1.3 TLS_AES_256_GCM_SHA384 X25519
[2026/12/03 09:41:02:1342] U: PASS: vhost own: TLS1.3 TLS_AES_256_GCM_SHA384 SECP384R1
[2026/12/03 09:41:02:1388] U: Completed: PASS
```
