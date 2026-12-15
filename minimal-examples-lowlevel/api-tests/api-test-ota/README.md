# lws-api-test-ota

Runs `lws_ota` against a fake platform OTA layer (the `lws_ota_ops_t` a real
platform, like esp32, provides) and a raw socket http server in the same
process, and confirms that however an update ends, `lws_ota` leaves the
platform, the system state and the periodic update checks the way they should
be.

The fake platform completes its ops later from a timer, as a real platform
completes them from its own task, and reads `g->buf` only when a flash write
completes, like a write that is in flight elsewhere.  It flags any op queued
while another is in flight, or after `ABORT` or `FINALIZE`.

|case|what happens|what is checked|
|---|---|---|
|complete|the whole image is served|every byte reaches the platform with the right hash, `FINALIZE` and `reboot()`|
|cut|the server closes partway through the image|the platform op is aborted as soon as the buffered data runs out, not after the 45s drain timeout|
|stall-timeout|the server holds the connection partway through, and the stream times out while a flash write is in flight|the `lws_ota_t` outlives the write, then `ABORT` is queued and acknowledged|
|refuse-modal|user code refuses to enter `LWS_SYSTATE_MODAL_UPDATING` until `lws_ota` gives up|the platform is never started|
|noslot|the platform's START says it has nowhere to put an update (`LWSOTARET_NOSLOT`), eg, only one OTA partition|the platform op is aborted without any writes, and no more periodic update checks are scheduled|
|up-to-date|the manifest is for a firmware no newer than the one running|the platform is never started, and `LWSOTARET_UP_TO_DATE` is the only report|
|no-manifest|the server answers the manifest request with 404, but with a good, newer manifest as the body|nothing is taken from the NACKed transaction's body: the platform is never started, and `LWSOTARET_FAILED` is the only report|
|expired|the manifest is properly signed by both keys, but its `expires` has passed|the platform is never started, and `LWSOTARET_FAILED` is the only report, not up to date|
|one-sig|the manifest is signed by the ES512 key alone, not the ML-DSA-87 one as well|the platform is never started, and `LWSOTARET_FAILED` is the only report|
|context-destroy|the context is destroyed while a flash write is in flight|`ota_detach()` makes the platform let go before the `lws_ota_t` is freed|

After each of the first nine, the system state must be back at
`LWS_SYSTATE_OPERATIONAL`, the periodic update check scheduled (except after
noslot), and the platform holding nothing.  How each check and update ended
must have been reported to the platform's `ota_progress()` once:
`LWSOTARET_UPDATE_AVAILABLE` for each case but up-to-date and no-manifest, then
`LWSOTARET_COMPLETED` and progress for complete, and `LWSOTARET_FAILED` for
the cases that give up, and for complete too, since the fake `reboot()`
returns and `lws_ota` gives up waiting for it.

Except where the case says otherwise, each manifest is general JSON JWS signed
by both keys of `ota-test.private.jwks`, one ES512 and one ML-DSA-87, and
expires in an hour.  How the signatures themselves are checked is tested more
closely, case by case, by api-test-jose.

## Building

The test signs its update manifests at runtime with the keys in
`ota-test.private.jwks`, so `lws_ota` can only accept them if lws was built
to trust the public halves.  It is only built when lws is configured with

```
-DLWS_WITH_OTA=1 -DLWS_OTA_VARIANT=lws-api-test-ota \
-DLWS_OTA_PUBLIC_JWKS_FILE=<lws>/minimal-examples-lowlevel/api-tests/api-test-ota/ota-test.public.jwks
```

(any variant name works).  The keys are for this test only and are not
secret.  The test reads `ota-test.private.jwks` from the directory it runs in,
which ctest sets to this one.

The fake platform needs the layout of the private `struct lws_ota`, as the
platform implementations inside lws do, so the test only builds inside the lws
build tree.

## Switches

|Option|Meaning|
|---|---|
|-p <port>|Port for the in-process update server (default 7681)|
|--server <address>|Address the client connects to (default localhost)|
|--help|Show the options|

## Run

```
$ ctest -R api-test-ota
```
