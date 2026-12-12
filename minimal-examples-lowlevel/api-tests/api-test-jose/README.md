# lws api test jose

Selftests for the JOSE apis: JWK, JWS and JWE

 - `jwk.c`: JWK import, export, generation and RFC7638 thumbprints
 - `jws.c`: JWS signing and validation with HS, RS, ES and EdDSA algs, and
   JWTs
 - `jwe.c`: JWE encryption and decryption
 - `mldsa.c`: RFC9964 ML-DSA JWS, with AKP keys

   - a JWS and key made outside lws (OpenSSL 3.5) must verify, and not
     with a changed signature or payload; the key's RFC7638 thumbprint must
     be the one computed independently over its `alg`, `kty` and `pub`

   - AKP JWKs without an alg, with a pub or priv of the wrong size for it,
     or with members of another key type, must not import

   - for each of ML-DSA-44/65/87, a generated key must survive export and
     import (privately and publicly), sign a JWT that its public part
     verifies, and a changed one must not verify

## build

```
 $ cmake . && make
```

## usage

Commandline option|Meaning
---|---
-d <loglevel>|Debug verbosity in decimal, eg, -d15

```
 $ ./lws-api-test-jose
[2026/12/12 12:45:39:6235] N: test_jws_mldsa: selftest OK
[2026/12/12 12:45:39:6236] U: Completed: PASS
```
