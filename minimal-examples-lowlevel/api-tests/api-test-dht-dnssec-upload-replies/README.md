# lws-api-test-dht-dnssec-upload-replies

When the lws-dht-dnssec plugin publishes a zone to a node, the node's answers
(CAP_RSP, ACK, ERR) decide whether the publish goes ahead, is done or failed.
Nothing authenticates them, so only those from the node the upload goes to,
its address and port, may count.

The plugin is built into the test, and its handlers are driven directly with
answers from made-up senders, so no network is needed.

|Answer|From another host|From another port of the target's host|From the target|
|---|---|---|---|
|CAP_RSP|ignored|ignored|acted on|
|ACK of the last chunk|ignored|ignored|upload done|
|ERR|ignored|ignored|upload failed|

It also checks an RSP to our fetch declaring more than the plugin holds is
refused without failing the fetch, whoever sends it.

```
ctest -R api-test-dht-dnssec-upload-replies --output-on-failure
```
