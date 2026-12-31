# lws api test gencrypto

Demonstrates how to use and performs selftests for Generic Crypto,
which works the same whatever the tls backend is.

## RSA-PSS coverage

`lws-genrsa.c` contains an RSA-PSS section covering the JWS `PS256`, `PS384`
and `PS512` algs, which runs on every tls backend except wolfSSL before 5.8.2,
which has no RSA-PSS lws can use.  For each alg it

 - signs and verifies a round trip with the generic RSA apis in
   `LGRSAM_PKCS1_OAEP_PSS` mode (PSS salts randomly, so a signature we make
   cannot be compared against a fixed vector),

 - verifies a fixed RFC 8017 RSASSA-PSS signature made outside lws over the
   same key and message, so a backend that agrees with itself while doing the
   wrong thing (PKCS#1 v1.5 in place of PSS, or PSS with the wrong MGF1 hash
   or salt length) is still caught, and

 - checks that a PKCS#1 v1.5 signature over the same hash is *rejected* by
   the PSS verify.

## RSA-OAEP known-answer vectors

On the backends that do RSA-OAEP data encryption, `lws-genrsa.c` also
decrypts fixed RSAES-OAEP ciphertexts made outside lws to the public half of
the RSA-PSS key, one with SHA-1 (JWE `RSA-OAEP`) and one with SHA-256 (JWE
`RSA-OAEP-256`), OAEP and MGF1 on the same hash.  Each must decrypt with a ctx
created for its own OAEP hash and fail with the other one: OAEP encryption is
randomized, so a round trip alone can't catch a backend that ignores the OAEP
hash it was given and uses SHA-1 on both sides.

wolfSSL is such a backend: it only does OAEP with SHA-1, so lws refuses any
other OAEP hash on it, and there the test checks that it does.

## EdDSA known answers

On the backends that have EdDSA, `lws-genec.c` signs the RFC 8032 Ed25519 and
Ed448 test vectors and must get the RFC's signatures, EdDSA being
deterministic.  The public key alone must verify them, refuse a changed
message or signature, and not sign; a generated key must sign what its public
part verifies.  Ed448 is skipped where the backend only has Ed25519.

## AES key wrap known answers

On the backends that do RFC 3394 key wrap (`LWS_GAESM_KW`), `lws-genaes.c`
wraps and unwraps the RFC's 128- and 256-bit test vectors, and checks that a
wrapped key with one bit changed does not unwrap.

## X25519 known answers

`lws-genx25519.c` checks `lws_x25519()` against the RFC 7748 test vectors (the
second one's peer u-coordinate has its top bit set, which X25519 must ignore),
the iterated vector to 1000 rounds and the Alice / Bob key exchange.  It also
checks that a low-order peer point (u = 0, u = 1, and u = 1 written as p + 1)
is reported as an all-zero result, so protocols can refuse it.

## mbedtls cipher list mapping

On the mbedtls backend only, `lws-mbedtls-cipherlist.c` creates vhosts with
cipher lists in the OpenSSL, IANA and mbedtls spellings and confirms lws maps
them to mbedtls ciphersuite ids; a list entry naming no suite this mbedtls
has, or a list of nothing but OpenSSL cipher class selectors, must fail the
vhost rather than silently leave the mbedtls default suite list in force.

## build

```
 $ cmake . && make
```

## usage

Commandline option|Meaning
---|---
-d <loglevel>|Debug verbosity in decimal, eg, -d15

```
 $ ./lws-api-test-gencrypto
[2018/12/05 08:30:27:1342] USER: LWS gencrypto apis tests
[2018/12/05 08:30:27:1343] NOTICE: Creating Vhost 'default' (serving disabled), 1 protocols, IPv6 off
[2018/12/05 08:30:27:1343] NOTICE: created client ssl context for default
[2018/12/05 08:30:27:1344] NOTICE: test_genaes: selftest OK
[2018/12/05 08:30:27:1344] USER: Completed: PASS
```

