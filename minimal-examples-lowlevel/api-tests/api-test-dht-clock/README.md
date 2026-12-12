# lws-api-test-dht-clock

A dht node decides by its service thread's time.  Once an embedder gives that
time with `lws_service_set_now()`, the node uses it, not the platform's clock.

The test shows this with a peer that is blacklisted for lying:

|Step|What happens|Expected|
|---|---|---|
|1|B, the node, chunks a message to P, the peer|queued|
|2|P acks B's nonce, for data B never sent|B blacklists P for 1s|
|3|a new message to P|refused|
|4|the test gives a time just short of the blacklist's end|P still refused|
|5|and a time just past it|P let back in|

Steps 1 to 3 run in lws' own loop, on the platform's clock.  Steps 4 and 5
take only a few ms of the platform's clock, so only the given time can let
P back in.

## Run

```
$ ctest -R api-test-dht-clock
```

Exits 0 on success.  The udp ports are leased at build time and passed on
the command line with `--port`, which takes the first of two.
