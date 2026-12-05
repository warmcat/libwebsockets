# lws-api-test-dht-attach

A vhost has one dht, but several protocols can run over it: one creates it with
`lws_dht_create()`, the others share it with `lws_dht_attach()`.  This checks
each of them gets the dht's events at its own callback, with its own closure.

|Step|What happens|Expected|
|---|---|---|
|0|attach to a vhost with no dht|NULL|
|1|dht B sends dht A a message with an unregistered verb|A's creator and the attached protocol each get the DATA event once|
|2|the attached protocol detaches, B sends again|only A's creator gets it|

Both dhts run on loopback, at two UDP ports allocated at build time.

```
ctest -R api-test-dht-attach --output-on-failure
```
