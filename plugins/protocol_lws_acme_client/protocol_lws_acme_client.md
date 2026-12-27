# lws-acme-client

## Introduction

The `lws-acme-client` plugin suite implements an ACME client designed for interacting with Certificate Authorities (like Let's Encrypt). It supports both `http-01` and `dns-01` challenges natively.

Recently, the plugin was refactored to support **centralized multi-certificate management**. Instead of only managing a single certificate for the vhost it is attached to, it can now manage an arbitrary number of certificates dynamically. It reads certificate configurations from JSON files located in a specified configuration directory (`conf.d`), deploys them, and monitors them for renewal.

The ACME logic is modularized into three separate protocol plugins:
- `lws-acme-client-core`: The backend state machine orchestrating the ACME process with the Certificate Authority.
- `lws-acme-client-http`: The frontend plugin for `http-01` challenges.
- `lws-acme-client-dns`: The frontend plugin for `dns-01` challenges.

## Per-Vhost Options (PVOs)

The `lws-acme-client` suite automatically reads the system global policy `/etc/lwsws/policy` during initialization to determine the `dns_base_dir`. You do not need to configure any PVOs for `conf-dir` or `root-dir`.

## Certificate JSON Configuration

Each certificate you want to manage should have its own `.json` file. These files must be placed within the domain-specific configuration directory: `$dns_base_dir/domains/<domain-name>/conf.d/`.

For example, config for `example.com` and its subdomains goes in `$dns_base_dir/domains/example.com/conf.d/`.

The configs are read at startup, while lwsws is still root, and read again at
the start of every evaluation, so certificates added, changed or removed while
lwsws runs, eg, by the `lws-dht-dnssec-monitor` UI, are picked up without a
restart.  A certificate keeps its backoff and any forced reissue when its file
is rewritten.  By then lwsws runs as its unprivileged user, so it only sees
the files it can read: the monitor makes them readable by lwsws's group.  A
file or directory it can't read is not taken to be gone, whatever was loaded
from it is kept, but a new one it can't read can't be loaded until lwsws is
restarted.  A domain with an `acme_disabled` file, and its certificates, are
left out.

| JSON Key | Description |
|---|---|
| `common-name` | CSR Subject: The primary domain being certified (e.g. `example.com`). **Required** to start acquisition. |
| `challenge-type` | The ACME challenge to use: either `"http-01"` or `"dns-01"`. Defaults to `"http-01"`. |
| `email` | Registration email for ACME account (used for expiry notifications by the CA). |
| `profile` | ACME certificate profile to request in the newOrder, e.g. `"classic"` (90-day) or `"shortlived"` (~6-day). If unset, the global `profile` from `acme_config.json` applies; if that is also unset, the CA's default profile is used. |
| `acme` | A nested JSON object containing ACME-specific properties for this certificate. |

### The `acme` sub-object properties

| JSON Key | Description |
|---|---|
| `country` | CSR Subject: 2-letter Country code. |
| `state` | CSR Subject: State or Province name. |
| `locality` | CSR Subject: Locality or geographic name. |
| `organization` | CSR Subject: Organization name. |
| `directory-url` | The initial ACME CA directory URL (e.g., Let's Encrypt staging or production URL). |

*Note: For dns-01, the plugin has the root daemon write the `_acme-challenge.<common-name>` TXT record into `$dns_base_dir/domains/<domain-name>/<domain-name>.zone.acme`, where `<domain-name>` is the directory the cert's config was found in. A cert for a name in the zone, eg `dist.example.com` configured in `domains/example.com/conf.d/`, has its challenge in the `example.com` zone; a wildcard `*.example.com` has it at `_acme-challenge.example.com`. A `common-name` that is not in the zone is refused. The `lws-dht-dnssec-monitor` merges the drop-in file into the zone and signs it.*

### Dynamic Path Generation

The plugin dynamically generates paths for your authentication keys, certificates, and private keys within the domain's standardized directory structure based on the `dns_base_dir`. You do **not** specify `auth-path`, `cert-path`, or `key-path` in the JSON.

* **Format:** `$dns_base_dir/domains/<domain-name>/certs/<production|staging>/{crt,key}/<common-name>-[latest|date].[crt|key]`

`<domain-name>` is the directory the cert's config was found in, so a cert for a name in the zone, eg `dist.example.com`, lives with the zone's other certs as `domains/example.com/certs/production/crt/dist.example.com-latest.crt`.

The plugin creates versioned files with timestamps and maintains a `-latest` symlink pointing to the most recently generated file for easy references by the web server.  Next to the leaf `<common-name>-latest.crt` is `<common-name>-latest-fullchain.crt`, the cert with its intermediates, which is what a server should be configured with (eg, `$dns_base_dir/domains/<domain-name>/certs/production/crt/<common-name>-latest-fullchain.crt`, with the key `.../key/<common-name>-latest.key`).  A vhost in the plugin's own process configured that way is handed the renewed pair directly; any other server sees the `-latest` symlinks move.

### The account key

Each certificate's ACME account key is kept at
`$dns_base_dir/domains/<domain-name>/<common-name>-auth.jwk`, and the same key,
so the same account at the CA, is used for every acquisition: given a key it
already knows, the CA's `newAccount` answers with the existing account.  When
the ACME client runs unprivileged alongside `lws-dht-dnssec-monitor`, it can't
read that file itself, so it asks the monitor's root process for the key over
their IPC.  Only when there is no stored key does it make a new one, which
the root process stores for next time.  If the stored key exists but can't be
had, the acquisition fails rather than replacing it.

## Example `lwsws` JSON Configuration

Here is an example of configuring `lwsws` to enable the ACME client plugin on a secure vhost.

```json
{
  "vhosts": [
    {
      "name": "dnssec-management",
      "port": "443",
      "host-ssl": "1",
      "ws-protocols": [
        {
          "lws-dht-dnssec": {
            "status": "ok",
             "dht-storage-path": "/var/lib/lws-dht"
          }
        },
        {
          "lws-dht-dnssec-monitor": {
            "status": "ok",
            "uds-path": "/var/run/dnssec.sock"
          }
        },
        {
          "lws-acme-client-core": {
            "status": "ok"
          }
        },
        {
          "lws-acme-client-dns": {
            "status": "ok"
          }
        }
      ]
    }
  ]
}
```

*Note: The acquisition sequence triggers automatically when `lws-acme-client-core` receives the `LWS_CALLBACK_VHOST_CERT_AGING` event on startup or when the certificate gets close to expiration. There is no manual trigger command required.*

### Forcing a reissue

Certificates are evaluated at startup and hourly after that, and renewed once
a quarter or less of their validity is left.  One certificate is acquired at a
time: an evaluation stops at the first certificate it starts an acquisition
for, and the certificates are evaluated again a few seconds after the
acquisition ends, either way.

After a failed acquisition, that certificate backs off for 2h, doubling after
each further failure up to 24h, before it is tried again (Let's Encrypt allows
5 duplicate certificates in 7 days).  The backoff belongs to the certificate:
while one backs off, the others are still evaluated and renewed as usual.  If
the CA says the challenge failed, the reason it gives is logged.

To reissue a certificate
before then, eg, to move it to a different `profile` straight away, send on
SMD class `LWSSMDCL_CERTS`

```json
{"acme":"force-reissue","domain":"example.com","common-name":"www.example.com"}
```

`domain` is the directory under `$dns_base_dir/domains/` the certificate's
config is in, and `common-name` its config's `common-name`.  The next
evaluation is brought forward to now (or follows the one or the acquisition
already running), and since it reads the configs again first, the certificate
can be one added just before.  It's acquired then, whether it has a
certificate yet or not, however much validity that has left, and even if it
is backing off after failed acquisitions: that's one attempt per request.

What came of it is sent back on `LWSSMDCL_CERTS` when the evaluation takes it
up,

```json
{"acme":"force-reissue-result","domain":"example.com",
 "common-name":"www.example.com","status":"ok"}
```

or `"status":"error"` with a `"msg"` saying why, eg, there is no config for
that certificate in that domain, or ACME is disabled.  `ok` means the request
was taken up: the certificate is acquired when the evaluation reaches it, and
the log says how that went.  The `lws-dht-dnssec-monitor`
UI sends the request from the "Force reissue" button on each row of its TLS
certificates table, and shows the result.

### Certs whose key their client holds

A cert with a `<common-name>.client-key` file next to its config in `conf.d`
is one whose host makes and keeps the private key.  The ACME client makes no
key for it and **never renews it by itself**, however little validity is left:
it issues it when a CSR from its host is waiting, finalizing the order with
that CSR, and stores only the cert.  A forced reissue of one with no CSR
waiting is left as a note for its host, which is told to send one.

The CSR reaches the root daemon through `lws-cert-dist-server`; the ACME
client asks the daemon for it (`get_csr`) and tells it when the cert is stored
(`csr_issued`).  It is told a CSR arrived with

```json
{"acme":"csr-waiting","domain":"example.com","common-name":"www.example.com"}
```

on `LWSSMDCL_CERTS`, which brings the next evaluation forward to now.  See
[Certs whose private key the client holds](../protocol_lws_cert_dist_server/README-client-key.md).

## How a dns-01 challenge is put in place

The DNS plugin hands the challenge TXT to the `lws-dht-dnssec-monitor` root
process over IPC, which merges it into the domain's zone and signs it again;
lwsws then publishes the new signed zone to the DHT, where the domain's
authoritative servers pick it up.  The plugin watches for the zone's
`.zone.signed.jws` being rewritten after it handed the TXT over.  If the zone
is not signed within 3 minutes (eg, it uses `${EXTIP4}` / `${EXTIP6}` and the
external addresses are not known yet), the attempt fails without the ACME
server being asked, so it doesn't count as a failed validation, and the usual
backoff applies.

Once it is signed, the plugin asks the zone's name servers (its apex `NS`
records, at the addresses the zone gives them or that they resolve to)
directly, every 2s, for `_acme-challenge.<common-name>` TXT, and only asks the ACME
server to validate when every one of them serves the challenge: a resolver
asking too soon could cache that there is no such record.  A name server
counts when one of its addresses answers with the challenge and none answers
without it; an address that doesn't answer at all, eg, over IPv6 from a host
with no IPv6 route, is ignored.  If they don't all serve it within 3 minutes,
the attempt fails the same way, and the log names the ones that didn't.  If
the zone has no usable `NS` records, or none of them can be looked up, the
plugin falls back to allowing 20s after signing.

## Example Certificate JSON Configurations (`$dns_base_dir/domains/<domain-name>/conf.d/*.json`)

### Example: DNS-01 Challenge

Place this file in your domain's config directory (e.g., `/etc/dnssec/domains/example.com/conf.d/example.com.json`):

```json
{
  "common-name": "example.com",
  "challenge-type": "dns-01",
  "email": "admin@example.com",
  "acme": {
    "country": "GB",
    "state": "London",
    "locality": "London",
    "organization": "My Organization",
    "directory-url": "https://acme-staging-v02.api.letsencrypt.org/directory"
  }
}
```

### Example: HTTP-01 Challenge

Place this file for another domain (e.g., `/etc/dnssec/domains/my-other-domain.com/conf.d/my-other-domain.com.json`):

```json
{
  "common-name": "my-other-domain.com",
  "challenge-type": "http-01",
  "email": "admin@my-other-domain.com",
  "acme": {
    "country": "US",
    "state": "California",
    "locality": "San Francisco",
    "organization": "Another Organization",
    "directory-url": "https://acme-staging-v02.api.letsencrypt.org/directory"
  }
}
```

## Global settings (`$dns_base_dir/acme_config.json`)

The `lws-dht-dnssec-monitor` Global Settings form persists its settings into `$dns_base_dir/acme_config.json`; the ACME client re-reads this file before each acquisition round and applies it to every configured certificate.

| JSON Key | Description |
|---|---|
| `enabled` | Global ACME kill-switch: when `false`, no acquisitions are attempted. |
| `production` | Selects the Let's Encrypt production or staging directory URL for all certs, and which `certs/` subdirectory keys and certs are stored under. |
| `email` | Registration email applied to all certs, overriding any per-cert `email`. |
| `profile` | ACME certificate profile (e.g. `"shortlived"` for ~6-day certs, `"classic"` for 90-day) applied to all certs, overriding any per-cert `profile`. If neither is set, the CA's default profile is used. |

