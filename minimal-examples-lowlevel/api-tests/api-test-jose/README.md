# lws api test lwsac

Demonstrates how to use and performs selftests for lwsac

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

## build

```
 $ cmake . && make
```

## usage

Commandline option|Meaning
---|---
-d <loglevel>|Debug verbosity in decimal, eg, -d15

```
 $ ./lws-api-test-lwsac
[2018/10/09 09:14:17:4834] USER: LWS API selftest: lwsac
[2018/10/09 09:14:17:4835] USER: Completed: PASS
```

