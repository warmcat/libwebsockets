# lws-api-test-system-vhost

Every context has a vhost of lws's own, `system`, for lws's own protocols, eg,
async dns and stdin.  It listens nowhere and no app can configure it.

In a build with protocol plugins every vhost lists every plugin protocol, but
one is only instantiated on a vhost that asks for it, by a pvo naming it or
with `LWS_SERVER_OPTION_VH_INSTANTIATE_ALL_PROTOCOLS`.  Nothing can ask
`system` for one, nor reach one there, so it must instantiate none.

It used to instantiate them all, in every context.  What a plugin does when it
is instantiated can be expensive: one prepares megabytes of test data, which
on a slow builder was seconds for each context a test made.

The probe is the plugin protocol `dumb-increment-protocol`, which allocates its
per-vhost storage when it is instantiated.

|vhost|expected|
|---|---|
|`probe`, ours, with a pvo naming the protocol|instantiated: the probe works|
|`system`|not instantiated|

It is built when lws has `LWS_WITH_PLUGINS_BUILTIN`, and passes without
checking anything if that plugin was left out of the build.

## Switches

|Option|Meaning|
|---|---|
|--help|Show the options|

## Run

```
$ ctest -R api-test-system-vhost
```
