# lws-api-test-oauth-preauth-ids

`lws-oauth-preauth` is the waiting room where devices that are not paired yet
show the admin their `user_code`, and the admin can ask one to identify itself,
eg, blink, before approving that code.

What a device says about itself, its name and serial, is only what it says: any
client can connect and announce the serial a real device announced.  So the
waiting room gives each device connection an `id`, and an identify goes to the
device with that `id`.

|step|what happens|what must be true|
|---|---|---|
|1|a real device announces serial `SN-0001`, code `REAL-0001`||
|2|an impostor announces `SN-0001` with code `ATTK-0001`, then again with `ATTK-0002`|a device announces once|
|3|an admin listener connects|it is told of both devices, with different ids, and not of `ATTK-0002`|
|4|the admin identifies the impostor's entry by its id|only the impostor is told to identify|
|5|the impostor leaves|the admin is told that id left|
|6|admins connect from a registered app's page, another page, and with a revoked session epoch|only the app's page is told of the waiting device|
|7|the feed revokes the admin's sessions|both listeners are closed|

A listener is shown every waiting device's `user_code`, so it must be an
admin's live session from a page that may listen.  The test serves the
waiting room an `lws-auth-feed` of its own, with the admin's session epoch and
one registered app, and the waiting room waits for its snapshot before step 1.

The plugin is built into the test, with a throwaway HS256 key standing in for
the auth server's, which the test also signs the admins' session cookies with.

## Switches

|switch|meaning|
|---|---|
|--server <address>|Address of the test server (default localhost)|
|--help|Show the switches|

## Build and run

Needs `LWS_WITH_JOSE`, `LWS_ROLE_WS`, `LWS_WITH_CLIENT` and `LWS_WITH_SERVER`.
The server listens on a port the kernel picks.

```
$ ctest -R api-test-oauth-preauth-ids
```

Exits 0 if every step passed.
