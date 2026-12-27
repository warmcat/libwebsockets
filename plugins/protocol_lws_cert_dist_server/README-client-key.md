# Certs whose private key the client holds

Normally the ACME client makes each cert's key, and `lws-cert-dist-server`
sends the key and chain to the host the cert is for.  A cert can instead be
one whose **host makes and keeps the key**: the host sends a CSR, and only the
signed chain comes back.  The key is then never on the server, nor on the wire.

It is chosen per cert, and the certs it isn't chosen for work as before.

|Who|What it does for such a cert|
|---|---|
|The host (the distribution client)|Makes the key and a CSR, sends the CSR, gets the chain.  It starts every issuance|
|`lws-cert-dist-server`|Files the CSR, tells the ACME client, sends the chain once it is issued.  Never looks for a key|
|`lws-acme-client`|Does the ACME order and challenge as usual, but finalizes with the host's CSR.  Never renews by itself|
|`lws-dht-dnssec-monitor`|Its root process keeps the notes below; its UI has the per-cert switch|

The lws distribution client has no such mode: the client side is in npro
(`npro certdist`).

## Turning it on

In the dnssec monitor's TLS tab, tick "held by its host" in the cert's
"Private Key" column.  That writes the marker
`<base>/domains/<domain>/conf.d/<fqdn>.client-key`; unticking removes it.

From then on **nothing on the server renews that cert**.  It is issued when
its host sends a CSR, and the host is told when to send one.  "Force reissue"
can't issue it either: it leaves a note, and the host is told to send a new
CSR when it next connects.

Not available for a wildcard (`_.<domain>`): its key is for many hosts.

## What the host sends and gets

Same mTLS link, ws subprotocol and provisioning as any distribution client.
The host sends

```json
{"hash":"<sha1 hex of the chain it has, if any>","csr":"<base64url of the PKCS#10 DER>"}
```

and the answer is the usual `{"subdomain":…,"fullchain":…,"privkey":…}` with
members added before the chain, and `privkey` always empty:

|Member|Meaning|
|---|---|
|`"csr":"waiting"`|The CSR is filed, the cert for it isn't issued yet.  Stay connected to be sent it, or come back later with the same CSR|
|`"csr":"issued"`|The cert there is was issued for this CSR.  `fullchain` carries it, unless `hash` says the host has it|
|`"csr":"refused"`|With `"key":"server"`, the cert isn't one whose key the host holds; otherwise the CSR couldn't be filed|
|`"key":"client"`|The cert is one whose key the host holds|
|`"renew":true`|Make a new key and send its CSR now: there's no cert, or it's in the last quarter of its validity, or a reissue was asked for|

So a host checks in with the CSR its cert was issued for, and when it sees
`"renew":true` sends a new one.  A host that sends no CSR gets `"key"` and
`"renew"` but never a chain.

The CSR is at most 2048 base64url characters, which is an RSA 4096 or EC key,
and too small for ML-DSA.  A CSR that isn't base64url, or is longer, closes the
link.

## When it is issued

A CSR that is waiting is issued at the ACME client's next evaluation if

 - there is no cert, or it is in the last quarter of its validity, or
 - a reissue was forced, or
 - the cert is at least 2 days old.

The last one lets a host that lost its key get a new cert early, without
letting it ask the CA for certs as often as it likes.  The cert distribution
server tells the ACME client about a new CSR over SMD (`LWSSMDCL_CERTS`,
`{"acme":"csr-waiting",…}`), so under lwsws, where both run in one process,
the evaluation is immediate; otherwise it is the hourly one.

If the host sends another CSR while one is being issued, the cert that arrives
is for the old one: the new one is issued after the usual failure backoff (2h,
doubling).

## Files

All under `<base>/domains/<domain>/certs/production/csr/`, public data, kept
by the monitor's root process and the cert distribution server's stub:

|File|What|
|---|---|
|`<fqdn>.csr`|The CSR waiting to be issued: the host's latest|
|`<fqdn>.issued`|The CSR the current cert was issued for.  The chain only goes to a host that sends this one|
|`<fqdn>.renew`|A reissue was forced: the host is told `"renew":true`|

The host should still check the chain it gets is for the key it holds.
