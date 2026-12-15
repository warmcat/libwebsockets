# lws_ota Over The Air updates

|Area|Definition|
|---|---|
|Cmake|`LWS_WITH_OTA` off by default, `LWS_OTA_PUBLIC_JWKS_FILE` the keys that must sign manifests|
|API|`./include/libwebsockets/lws-ota.h`|
|README|./READMEs/README.lws_ota.md|

![overview](../doc-assets/lws_ota.png)

`lws_ota` apis provide a standardized way to securely distribute gzipped
firmware update blobs over the internet, using a detached signed manifest that
describes the latest update for a particular variant and the corresponding
compressed firmware update blob.

Generic client infrastructure to fetch and check the related manifest on an
http update server to discover new firmware at boot and periodically, download
the related firemare via Secure Streams, decompress on-the-fly, check the
manifest is signed by every one of your issuer keys, eg, one ES512 and one
ML-DSA-87 key, and validate the decompressed download against the manifests's
signed hash, then if valid, interact with platform-specific firmware update
procedures such as erase and flash as implemented in user code via lws_system,
asynchronously.

This gives you a way to have standardized production, identification, discovery
and security on firmware updates leveraging the lws arrangements for all the
generic work no matter the SoC involved, while still remaining compatible with
SoC-specific OTA procedures flexibly.

`lws_ota` signing is an extra layer on top ensuring that only the firmware
issuer with the approriate keys can sign the update manifest for the firmware
blobs that will be accepted by the client as valid.  SoC-specific firmware
signing (eg, with bootloader key) is done separately before the `lws_ota` layer;
SoC-specific signatures should already have been applied on the blob before
`lws_ota` hashes it and signs the hash in the manifest.

## Separation of generic OTA and platform operations

lws_ota handles generic OTA steps such as checking for new firmware, starting
a new OTA action, downloading the image, checking its integrity and deciding if
it should be finalized.

For all platform-specific steps such as selection of OTA slot or the actual
flashing, there is an lws_system ops struct `lws_ota_ops_t` that lets the user
code define how the operations are actually done, outside of lws itself.
lws_ota calls these user-defined ops struct members to get platform-specific
stuff done without needing to understand the details.

These operation apis are given a completion callback and opaque completion
context pointer to call when their async operation completes; if the platform
implementation is synchronous, it's also possible to block and call the
completion callback before returning.

## Structure of firmware repo

The lws_ota network code uses "ota" streamtype from the policy, this sets the
endpoint address of the firmware repo and the first part of the URL path to use
statically, reflecting where the generic firmware update infrastructure lives.

In top of that, at build-time, cmake var `LWS_OTA_VARIANT` can be set to a
URL-compatible string identifying the build variant, this is appended to the
URL path using metadata so a given variant can only see firmware related to
its specific kind of device.

For example, the ota streamtype sets the endpoint (server address) and the first
part of the repo path, like this for lws examples

```
        "}},{\"ota\": {"
                "\"endpoint\":"         "\"libwebsockets.org\","
                "\"port\":"             "443,"
                "\"protocol\":"         "\"h2\","
                "\"http_method\":"      "\"GET\","
                "\"http_url\":"         "\"firmware/examples/${ota_variant}/${file}\","
                "\"metadata\": [{\n"
                        "\"ota_variant\":"      "\"\",\n"
                        "\"file\":"             "\"\"\n"
                "}],\n"
                ...
```

`ota_variant` metadata is set to the application's unique variant name, and
`file` metadata is set first to "manifest.jws" to find out if anything newer is
available, and if there is, to whatever filepath is told in the manifest as the
latest.

## Update discovery approach

lws_ota autonomously checks for update at boot, 30 + a random jitter of up to
15 seconds after reaching OPERATIONAL, and thereafter at intervals set in the
lws_ota_ops_t struct, by default every 24h.

To minimize network load from potentially large fleets checking for updates,
each variant has at least two files in its directory in the repo.

 - a signed detached JWS containing JSON manifest information about the latest
   update for the variant it relates to, with the fixed name "manifest.jws".
   It's the RFC7515 7.2.1 general JSON form of JWS, with one separate
   signature for each of the issuer's keys, like this (the base64 shortened)

```
{"payload":"eyJ2YXJpYW50IjoieHl6LXYxIiwicGF0aCI6...",
 "signatures":[
  {"protected":"eyJhbGciOiJFUzUxMiIsImtpZCI6Im15b3JnLWVjIn0",
   "signature":"AKbYKDcGcV5LwKSs9_c8T3qusD_PMrC2..."},
  {"protected":"eyJhbGciOiJNTC1EU0EtODciLCJraWQiOiJteW9yZy1wcSJ9",
   "signature":"7vSyjW47O8GDkFfVNY1hAfVPcWmuVZ9z..."}]}
```

   ... the protected headers decode to `{"alg":"ES512","kid":"myorg-ec"}` and
   `{"alg":"ML-DSA-87","kid":"myorg-pq"}`, and the payload to

```json
{
	"variant":	"xyz-v1",
	"path":		"xyz-v1-1797318889.img.gz",
	"size":		1234567,
	"unixtime":	1797318889,
	"expires":	1799910889,
	"sha512":	"9926033dce0d186c4e3d35b03825656031ee4360841a4b9dc6df9c7d46adde0376baed489948db102d7f1f1bd85fa2d47393af84a33dd26fed49d6f40c52e0d6",
	"reset":	true
}
```

   ... this describes the valid update image including its sha512 hash and
   expected size, and the filename on the server to fetch it from.

 - the matching, unmodified update image specified in the manifest, with
   whatever signatures the SoC update or boot process requires to see applied.
   In this example the update image is at the same url but file
   "xyz-v1-1797318889.img.gz"

There is a separate signed manifest in each variant directory, describing the
latest update available in the same directory.

## What makes a manifest trusted

A device acts on a manifest only if all of these are true, checked by
`lws_jws_sig_confirm_json_all()` and then lws_ota:

 - every key of the JWK Set the device was built with signed it, once each,
   with a signature of its own over the payload.  With one ES512 and one
   ML-DSA-87 key, forging a manifest needs both algs broken, so it stays safe
   if either one falls, eg, ECC to a quantum computer, or a flaw in the newer
   ML-DSA
 - the keys, and the alg each one signs with, are the device's own: each key
   in the set says its `alg` and `kid`.  Each signature's protected header is
   exactly `{"alg":..., "kid":...}`, the kid picks the key and the alg must
   be that key's own, so the manifest can't choose a weaker alg, `none`, or a
   key of its own
 - there is nothing else in the JWS: no unprotected `header`, no other
   members, no more or fewer signatures than keys
 - the payload's `variant` is exactly the device's own
 - it hasn't expired: `expires` is later than now and than `unixtime`.  A
   signed manifest can't be withdrawn, so without this an old one could be
   served forever, and the device would never learn of anything newer.  So
   the issuer signs the latest update again, with a new expiry, before the
   last one expires.  An expired manifest is a failed check
   (`LWSOTARET_FAILED`), not "up to date", and the device needs a valid clock
   to notice it, which `OPERATIONAL` normally implies
 - its `unixtime` is newer than the firmware the device last installed

The manifest is held on the heap while it is fetched and checked, up to 16KB;
one signed by ES512 and ML-DSA-87 keys is about 7KB, almost all of it the
ML-DSA-87 signature.

## Discovery of potential update vs updating

If the downloaded manifest JWS describes an update that we want, lws tries to
advance the system state to `LWS_SYSTATE_MODAL_UPDATING`.  User code can
register a notifier for system state changes that can either hook the transition
to this to indicate that the device is attempting to update, or countermand the
transition and defeat the update.  If it is not allowed to reach the required
state, the update is ignored and will be retried at the next periodic check.

## Using variant names as update epochs

In the case that updates change data stored on devices and must be applied in
some order, for example because on-device state formats have changed and must be
upgraded, updates after the change can use a different variant name (and so a
different directory path on the update repo and variant name stored in the
firmware).

Older devices can then update at any time, and will only see the older update
with the old variant name that brings their data to the new format, and has the
new variant name in itself, after rebooting into that and doing the local data
uplevel, it will have the new variant name and be able to see the latest updates
for that.

One-time updates in user code should be written to occur at
`LWS_SYSTATE_ONE_TIME_UPDATES` lws_system notification state, before
OPERATIONAL, which triggers the boot update check that might otherwise occur
first.

This method allows older devices to connect much later and still rejoin the
current updates cleanly, without needing all future updates to carry around the
code handling the data upgrade.

## Interface to platform flash operations

An ops struct for lws_ota operations is defined by lws, along with an enum for
the async operations it is requested to do

typedef enum {
	LWS_OTA_ASYNC_START = 1,
	LWS_OTA_ASYNC_WRITE,
	LWS_OTA_ASYNC_ABORT,
	LWS_OTA_ASYNC_FINALIZE
} lws_ota_async_t;

```C
typedef struct {

	/* asynchronous (completions via lws_cancel_service) */

	int (*ota_start)(struct lws_ota *g);
	/**< Creates the ota task and queues LWS_OTA_ASYNC_START on it. */

	void (*ota_queue)(struct lws_ota *g, lws_ota_async_t a);
	/**< Queue next command to OTA task (args are in g) */

	/* synchronous */

	int (*ota_report_current)(struct lws_ota *g, int bad);
	/**< Report information to the platform code about how we feel about the
	 * current boot... if we can check the OTA then we report it seems in
	 * good shape (bad = 0), if we can identify it's brain-damaged then
	 * (bad = 1).  What action the platform takes about these reports is up
	 * to the platform code */

	int (*ota_progress)(lws_ota_ret_t state, int percent);
	/**< Gets called so the platform can represent OTA progress, give
	 * platform a chance to choose what to do about an available update.
	 * See below for the states it reports */

	int (*ota_get_last_fw_unixtime)(uint64_t *fw_unixtime);
	/**< tries to recover the newest firmware unixtime that had been
	 * OTA'd into fw_unixtime, updates from same or earlier unixtime are
	 * ignored for update purposes. */

	int ota_periodic_check_secs;
	/**< Check after this many seconds for a new update */

	void (*ota_detach)(struct lws_ota *g);
	/**< Synchronous: abort, and return once the platform will not touch
	 * g again (see below) */
} lws_ota_ops_t;
```

`ota_progress()` hears how each check and update ends, eg so a UI can wait to
show it is on the latest firmware before it moves on:

|state|meaning|
|---|---|
|`LWSOTARET_UP_TO_DATE`|the check found the manifest is for firmware no newer than ours|
|`LWSOTARET_UPDATE_AVAILABLE`|the check found a newer firmware, we will try to enter `LWS_SYSTATE_MODAL_UPDATING` and fetch it|
|`LWSOTARET_PROGRESS`|`percent` of the update has been written|
|`LWSOTARET_COMPLETED`|the update is written and finalized, we are about to reboot into it|
|`LWSOTARET_FAILED`|the check couldn't get or didn't trust the manifest (eg, it expired), or the update didn't complete, or the reboot after it didn't happen|

Each check reports exactly one of `UP_TO_DATE`, `UPDATE_AVAILABLE` or
`FAILED`, and an update it goes on to fetch then reports `COMPLETED` or
`FAILED`.  The first check happens a little after the system first reaches
`LWS_SYSTATE_OPERATIONAL`.

If the platform being built has a specified OTA methodology, for example as with
esp-idf, lws may provide platform implementations for

 - `lws_plat_ota_start()`
 - `lws_plat_ota_queue()`
 - `lws_plat_ota_report_current()`
 - `lws_plat_ota_get_last_fw_unixtime()`
 - `lws_plat_ota_detach()`
 
that are suitable for use in the corresponding `lws_opta_ops_t` callbacks, either
directly or by being called through to by user implementations.

This means platform implementations for the flashing and OTA management part
only need to be done once per platform and can be reused easily by applications.

OTA operations on the platform are typically done in their own thread, created
at `lws_plat_ota_start()` and terminated when the `ABORT` or `FINALIZE` operations
are queued.  Such an implementation can be found for esp32 in
`./lib/plat/freertos/esp32/esp32-lws_ota.c`.

The generic lws_ota code queues async operations on the thread using the
`(*ota_queue)` op and on completion, the thread calls `lws_cancel_service()` to
synchronize the result back with the generic lws_ota code in the lws event loop
thread.  So there is a clean separation between generic OTA check, download and
validation flow, and platform-specific OTA actual flashing and slot selection
etc.

The platform holds the `struct lws_ota` from a successful `ota_start()` until
lws has taken the completion of `ABORT` or `FINALIZE`, and lws only queues an
op when no other is in flight.  However the update ends (completion, a failed
check of the image, a cut or stalled download, a refused update mode), lws puts
the system state back to OPERATIONAL if it moved it towards
`LWS_SYSTATE_MODAL_UPDATING`, resumes the periodic checks, and, if the platform
still holds the object, queues `ABORT` and keeps the object alive until that
completes.

The one case where lws cannot wait is when the object is destroyed from
outside, eg, by the lws_context being destroyed during an update.  Then lws
calls `(*ota_detach)()`, which must abort whatever the platform is doing and
return only once the platform will not touch the object again, including any
flash write still in flight.  Platforms whose ops are asynchronous must provide
it; for esp-idf, `lws_plat_ota_detach()` does this.

## Storing firmware state

The firmware itself contains a public `const char *lws_ota_variant`, which is
set via cmake symbol `LWS_OTA_VARIANT`.  By convention (used for the signing
and upload script) the leaf directory of the cwd is the variant string used for
the build.

This information is used as part of the url path when checking for updates, so
only updates appropriate for the currently installed build variant can be seen.

Part of the information signed in the manifest is its unixtime, when it was
signed.  The unixtime of the last installed firmware is stored by the
platform-specific OTA op in whatever manner suits the platform, for esp32 it
used `lws_settings` apis to store them in an esp-idf key-value store in a SPI
flash partition.

Subsequently when checking for updates, the new manifest's unixtime is compared
to the last installed update's unixtime, and ignored if older or same.

## Creation of Signing and Verification keys

The manifest is signed by every key of a JWK Set (RFC7517 5), and checked by
the public halves of them.  Make one ES512 and one ML-DSA-87 key, each with
its `alg` and a `kid` of your own, with the `lws-crypto-jwk` tool that lws
builds with `-DLWS_WITH_JOSE=1`

```bash
$ lws-crypto-jwk -t EC --curve P-521 --alg ES512 \
		 --kid "my.org lws_ota ES512 v2" \
		 --public ec.public.jwk > ec.private.jwk
$ lws-crypto-jwk -t AKP -v ML-DSA-87 --alg ML-DSA-87 \
		 --kid "my.org lws_ota ML-DSA-87 v2" \
		 --public pq.public.jwk > pq.private.jwk
```

then put each pair of halves together into a JWK Set

```bash
$ printf '{"keys":[%s,%s]}' "$(cat ec.private.jwk)" "$(cat pq.private.jwk)" \
	> my-lws-ota-v2.private.jwks
$ printf '{"keys":[%s,%s]}' "$(cat ec.public.jwk)" "$(cat pq.public.jwk)" \
	> my-lws-ota-v2.public.jwks
$ rm ec.private.jwk pq.private.jwk
```

Keep the private set somewhere only the signer can reach, ideally off any
machine that builds or serves updates, eg, `~/.lws_ota/` of your signing
user.

Point cmake option `-DLWS_OTA_PUBLIC_JWKS_FILE=$HOME/.lws_ota/my-lws-ota-v2.public.jwks`
at the public set, as plain JSON: it's built into lws, so lws_ota can check
manifests with it.  The set may have up to three keys, and every key in it
must have signed a manifest for it to be trusted.

## Creating the signed manifest and uploading to the repo

Lws includes a script to process and upload your firmware image in one step,
`./contrib/lws_ota-manifest.sh`.  It needs `lws-crypto-jws` on the path.

The script takes the variant name from the last part of the cwd it is executed
from.

The script takes the firmware image, the path to the private JWK Set to sign
with, the host:path to ssh the files to, and optionally how many days the
manifest is good for (default 30).  It signs with every key of the set,
checks the result, then uploads the image, and then the manifest, which
releases it.  Eg

```
 $ ../../../../../contrib/lws_ota-manifest.sh \
 	build/myapp.bin \
 	~/.lws_ota/my-lws-ota-v2.private.jwks \
 	"libwebsockets.org:/var/www/libwebsockets.org/firmware/examples/" 30
```

Run it again before the days are up, even with no new image, or devices will
report failed checks until there is a manifest they can trust.
