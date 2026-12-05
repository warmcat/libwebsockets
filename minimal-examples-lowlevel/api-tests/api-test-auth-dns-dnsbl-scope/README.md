# lws-api-test-auth-dns-dnsbl-scope

With `dnsbl` configured, the authoritative-DNS plugin must never give out a name
or address a DNSBL lists, whatever response gives it out, and should not ask
the DNSBLs again about what they answered recently.

The context resolver is pinned to a stub in the test that answers at once: it
lists 9.8.7.66 and says NXDOMAIN, not listed, to everything else.

|Query|Response type|Expected|
|---|---|---|
|`clean.example.com A`|answer|answered, after the DNSBL lookups|
|`clean.example.com A` again|answer|answered, with no new lookups|
|`www.sub.example.com A`|referral, glue 9.8.7.66|REFUSED|
|`listed.example.com A` (9.8.7.66)|answer|REFUSED|
|`www.ok.example.com A`|referral, glue 9.8.7.7|referred|

## Commandline

|Option|Meaning|
|---|---|
|`-p PORT`|port for the auth dns UDP and TCP listeners|
|`-b PORT`|port for the resolver stub|

```
ctest -R api-test-auth-dns-dnsbl-scope --output-on-failure
```
