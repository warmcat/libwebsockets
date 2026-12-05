# lws api test quic-reset-key

A QUIC Stateless Reset ends with a token for the connection ID it answers,
and a client drops its connection on seeing its server's token for it.  Each
vhost keys its tokens with its own secret, so one vhost's listener can't be
asked for the tokens of another vhost's connections.

Two vhosts with QUIC listeners are probed with short header packets for CIDs
they never issued:

|probe|expected|
|---|---|
|a, the same CID twice|the same token|
|a, another CID|another token|
|b, a's CID|not a's token|

## build

Needs `LWS_ROLE_H3` and the server.

## usage

```
$ ./bin/lws-api-test-quic-reset-key -p 7800 \
	--cert ../minimal-examples-lowlevel/api-tests/api-test-ws-close/localhost-100y.cert \
	--key ../minimal-examples-lowlevel/api-tests/api-test-ws-close/localhost-100y.key
```

|option|meaning|
|---|---|
|-p <port>|the first of two free UDP ports, for vhosts a and b|
|--cert, --key|the vhosts' certificate and key|

ctest runs it with ports it allocates.
