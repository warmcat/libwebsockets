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

 - `jws-all.c`: general JSON JWS that every key of a set (here ES512 and
   ML-DSA-87) must sign, `lws_jws_sign_json_all()` and
   `lws_jws_sig_confirm_json_all()`

   - what is signed verifies, with the keys in either order, and by the
     public keys imported from a JWK Set with `lws_jwk_import_set()`; a set
     with more keys than room is refused

   - each case refused below is otherwise validly signed, so it is the rule
     that refuses it: trailing garbage, a changed payload, more or fewer
     signatures than keys, any extra member at the top or in a signature
     (eg an unprotected `header`), a repeated member, member names spelling
     a path, a non-string payload, a protected header with anything but
     `alg` and `kid` or without `kid`, an alg that isn't the key's own
     (including `none`), one key signing twice, a key not in the set, and
     another key using one of the set's kids

   - a key without `kid` and `alg` can't be signed with

 - `jwt.c`: the claims of a JWT whose signature was good,
   `lws_jwt_token_sanity()`

   - only members of the claims object itself are claims: a nested `exp`,
     `aud`, `iss`, `sub` or `csrf` ahead of the real one changes nothing,
     however it is spelled

   - a claim that is judged appears once, with its RFC7519 type; `aud` may be
     an array with us in it

   - `nbf` and `exp` are nonnegative numbers that fit, without an exponent;
     a fraction can only shorten the token's life

   - the subject comes back decoded, and one too long to fit refuses the
     token

   - the payload is one whole JSON object, and nothing past its length is
     read

   - a signed token has one spelling: another last character of the
     signature, padding, whitespace or the original base64 alphabet in any
     part doesn't validate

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
