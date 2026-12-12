# lws api test genmldsa

Selftests for the generic ML-DSA signature apis, `lws_genmldsa_*`, which do
ML-DSA (FIPS 204) the same way whatever the TLS backend.  Where the TLS
library has ML-DSA (eg, OpenSSL 3.5+) it is used, otherwise lws uses its own
implementation; the test logs which one each parameter set used.

For each of ML-DSA-44, ML-DSA-65 and ML-DSA-87 it checks

 - known answers made by OpenSSL 3.5's ML-DSA (`kat-vectors.h`): the public
   key made from a fixed seed, and that OpenSSL's signature of a fixed
   message verifies,

 - that the signature changed anywhere, over another message, under another
   key, of the wrong length, or with its hints not in their one canonical
   encoding, does not verify,

 - signing with the keypair, and with it restored from its seed, verifying
   with only its public key, and that two signatures of one message differ
   (signing is hedged) but both verify,

 - round trips between random keypairs and a peer that only has the public
   key, including an empty message,

 - that wrong lengths, a seed given with someone else's public key, and api
   misuse are refused.

## build

Needs `-DLWS_WITH_GENCRYPTO=1`.

```
 $ cmake . && make
```

## usage

Commandline option|Meaning
---|---
-d <loglevel>|Debug verbosity in decimal, eg, -d15

```
 $ ./lws-api-test-genmldsa
[2026/12/12 12:00:00:0000] USER: LWS genmldsa apis tests
[2026/12/12 12:00:00:0000] USER: test_kat: ML-DSA-44 using lws's ML-DSA
...
[2026/12/12 12:00:00:0000] USER: Completed: PASS
```
