# JOSE support

JOSE is a set of web standards aimed at encapsulating crypto
operations flexibly inside JSON objects.

Lws provides lightweight apis to performs operations on JWK, JWS and JWE
independent of the tls backend in use.  The JSON parsing is handled by the lws
lejp stream parser.

|Part|RFC|Function|
|---|---|---|
|JWS|[RFC7515](https://tools.ietf.org/html/rfc7515)|JSON Web Signatures|
|JWE|[RFC7516](https://tools.ietf.org/html/rfc7516)|JSON Web Encryption|
|JWK|[RFC7517](https://tools.ietf.org/html/rfc7517)|JSON Web Keys|
|JWA|[RFC7518](https://tools.ietf.org/html/rfc7518)|JSON Web Algorithms|

JWA is a set of recommendations for which combinations of algorithms
are deemed desirable and secure, which implies what must be done for
useful implementations of JWS, JWE and JWK.

The base64url parts of a JWS or JWE are decoded strictly, as RFC7515 has
them: no `=` padding, whitespace, `+` or `/`, and no stray bits in a part's
last character.  A token then has exactly one spelling, which matters if you
tell tokens apart by their text, eg, to revoke one.  JWK members are still
decoded leniently.

## Supported algorithms

### Supported keys

 - All RFC7517 / JWK forms: octet, RSA and EC

 - OKP (RFC8037, Ed25519 / Ed448) and AKP (RFC9964, ML-DSA)

 - singleton and keys[] arrays of keys supported

### Symmetric ciphers

 - All common AES varaiants: CBC, CFB128, CFB8, CTR, EVB, OFB, KW and XTS

### Asymmetric ciphers

 - RSA

 - EC (P-256, P-384 and P-521 JWA curves)

### Payload auth and crypt

 - AES_128_CBC_HMAC_SHA_256
 - AES_192_CBC_HMAC_SHA_384
 - AES_256_CBC_HMAC_SHA_512
 - AES_128_GCM

For the required and recommended asymmetric algorithms, support currently
looks like this

|JWK kty|JWA|lws|
|---|---|---|
|EC|Recommended+|yes|
|RSA|Required|yes|
|oct|Required|yes|
|OKP|Optional|yes (where the tls library has EdDSA)|
|AKP|Optional|yes, ML-DSA (RFC9964)|

|JWE alg|JWA|lws|
|---|---|---|
|RSA1_5|Recommended-|no (removed, see below)|
|RSA-OAEP|Recommended+|yes (not on GnuTLS)|
|ECDH-ES|Recommended+|yes (with AES-CBC-HMAC "enc" only)|

lws deliberately does not support `RSA1_5` (RSAES-PKCS1-v1_5) key management:
its padding is open to Bleichenbacher-style padding oracle attacks (RFC 8725
section 3.2), and JWEs using it are rejected rather than decrypted.  Use
`RSA-OAEP` instead.

|JWS alg|JWA|lws|
|---|---|---|
|HS256|Required|yes|
|RS256|Recommended+|yes|
|ES256|Recommended|yes|
|EdDSA|Optional|yes (where the tls library has it)|
|ML-DSA-44, ML-DSA-65, ML-DSA-87|Optional|yes (RFC9964), on every tls library|

JWS are read and written in compact and flattened JSON form, with one
signature.  For a JWS that several keys must all sign, eg, one ES512 and one
ML-DSA-87 key so forging it needs both algs broken,
`lws_jws_sign_json_all()` and `lws_jws_sig_confirm_json_all()` write and
check the RFC7515 7.2.1 general JSON form: one separate signature per key of
a set, each by the key's own `alg`.  The check accepts nothing else in the
JWS, and never takes the key or its alg from it.  `lws_ota` manifests are
signed this way.

## Minimal Example tools

[JWK](https://libwebsockets.org/git/libwebsockets/tree/minimal-examples/crypto/minimal-crypto-jwk)

[JWS](https://libwebsockets.org/git/libwebsockets/tree/minimal-examples/crypto/minimal-crypto-jws)

[JWE](https://libwebsockets.org/git/libwebsockets/tree/minimal-examples/crypto/minimal-crypto-jwe)

## API tests

See `./minimal-examples/api-tests/api-test-jose/` for example test code.
The tests are built and confirmed during CI.

