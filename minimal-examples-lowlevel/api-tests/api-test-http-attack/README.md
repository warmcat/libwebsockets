# lws api test http attack

Hostile requests against an lws server, over each http transport the build
has, checking lws still turns them away the way it should.  It replaces
`scripts/attack.sh`, and adds the other request shapes a server is expected
to be proof against.

lws is both ends, in one process, so a crash or a memory error in the server
(eg, under ASan) fails the test as surely as a wrong answer does.  Every
attack case is followed by a plain request on a new connection, which must
still be served.

## the server

 - `/f` is a file mount on `./docroot`.  `./secret.txt` sits beside the
   docroot, one level above it: no response may ever contain it.  A request
   the mount has no file for gets a 404.

 - every other path reaches an echo handler, which answers 200 with
   `echo:` and the path and urlargs as lws hands them to user code (after its
   percent-decoding and `../` normalization), and ` ua=` with any
   `User-Agent`.  So for each hostile path, the test sees what a user
   callback would have been given to act on.

 - a POST to `/body-once` is answered the same way, but only 500ms after its
   body completed, and the server counts the body completions it is given
   for it: there must be exactly one, whatever the client sends after the
   body.

The client side is raw for h1 and h2 (cleartext, prior knowledge), so it can
send bytes no well-behaved client would.  For h3 it is the lws client, which
can only send what that client composes: paths starting `//` are skipped
there, since it takes one of the `/` off.

## what is covered

On every transport:

|request|expected|
|---|---|
|the paths and urlargs of attack.sh, and its ~200 mass `.`, `/`, `?`, `%` variations|the normalized path and args exactly, or refused|
|directory traversal out of the file mount, plain, %-encoded, mixed, with `\`, `;`, double-encoding, overlong utf-8|never the secret: normalized into the echo handler, or 404|
|a directory named like the default document (`./docroot/loop/index.html/`), so no regular file is ever found|403 (404 on windows, which can't open a directory as a file)|
|DOS device names (`con`, `nul`, `com1.html`, `lpt1.txt`, ...), which windows opens as the device in any directory|not served|
|bad %-encoding, and CR, LF, NUL and DEL smuggled in by %-encoding in the path or args|refused|
|120 urlargs, more than the ah has header fragments for|414 or 431, the stream's: no connection is failed over it|

Refused means a 403 on h1, a GOAWAY PROTOCOL_ERROR on h2 and the connection
closed on h3.

On h2 each path is asked for twice on one connection, the way an encoder that
indexes `:path` repeats a request: first as a literal the server adds to its
hpack dynamic table, then by its index there.  The second is judged as above,
and must also have been answered exactly as the first was.

h1, raw:

|request|expected|
|---|---|
|noise: `not GET`, 80 bytes and 640KiB of random|nothing served|
|malformed, missing and relative uri, repeated method, 8000-byte uri|nothing served|
|a 2000-byte header name, a header line with no colon, whitespace before a colon, obs-fold|nothing served|
|an unknown header named as the start of a known one (`Accept-Lang:`)|served, and the header after it still seen|
|an h2 pseudo-header (`:method: POST`), a header name starting with `:`|nothing served|
|a header named as lws' urlargs slot (`Uri-Args:`) or starting as a method (`Put-Id:`)|served, as an unknown header, with no urlargs and the header after it still seen|
|a header line starting with a bare CR (`\rX-A: b`)|nothing served|
|SP and HT before a header's value, and a repeated header's|served, the value without them (`a, b`)|
|a request followed by junk|the request served, the junk not|
|8 pipelined requests|all 9 served, in order|
|two different Content-Length, Content-Length with chunked, chunk size overflow, two Host|nothing served|
|a POST with a Content-Length or chunked body to a mount asked for without its `/`, an unknown `Upgrade:` with a body, then a request|the 301 or 403, then the request after the body|
|a POST with no body length to a mount asked for without its `/`, then a request|the 301, and nothing after it (the body runs to the close)|
|a websocket upgrade with a body|400|
|NUL or a bare CR in a header value, 1000 headers|nothing served|
|a request exactly filling the ah's `max_http_header_data`, and one a byte bigger|served, and 431|
|40 urlargs|served|
|120 urlargs, more than the ah has header fragments for|414|
|a bare LF ending the request line, a header, or a chunked body's trailer|nothing served|
|a LF as the request's second byte (`G\nET`)|400|
|headers never finished, or trickled in a byte at a time|dropped within the header timeout|

h2, raw frames:

|request|expected|
|---|---|
|bad preface|nothing served|
|CONTINUATION flood|GOAWAY ENHANCE_YOUR_CALM|
|PING, SETTINGS flood, rapid reset (1000 HEADERS + RST_STREAM)|served, or GOAWAY ENHANCE_YOUR_CALM|
|CONTINUATION on another stream, stream id going down, even stream id, WINDOW_UPDATE of 0, DATA on stream 0 or on an idle stream|GOAWAY PROTOCOL_ERROR|
|hpack index past both tables, huffman EOS|GOAWAY COMPRESSION_ERROR|
|hpack table size over the limit|clamped, served|
|hpack table shrunk below the number of entries lws holds, then its newest entry referred to|served|
|an hpack table size update after a field, or a third one in a header block|GOAWAY COMPRESSION_ERROR|
|hpack table emptied by a size update of 0, then an index into it|GOAWAY COMPRESSION_ERROR|
|hpack table emptied by a size update of 0 and given a size again, then an entry added and referred to|served|
|frame over SETTINGS_MAX_FRAME_SIZE|GOAWAY FRAME_SIZE_ERROR|
|WINDOW_UPDATE past 2^31 - 1|GOAWAY FLOW_CONTROL_ERROR|
|a `get ` field smuggling a path, an uppercase field name, a pseudo-header name running on past one lws knows (`:methodx`)|GOAWAY PROTOCOL_ERROR|
|a `uri-args` field adding urlargs, a `put` field giving an unaliased `:method` a URI|served, from `:path` alone|
|120 urlargs on stream 1, then a GET on stream 3|431, then the GET served|
|an unbracketed IPv6 literal `:authority` (`::1`, as older lws clients send) and no `Host`|served|
|a pseudo-header repeated with a literal name, or after one added to the dynamic table|GOAWAY PROTOCOL_ERROR|
|CR LF in a value, no or two `:path`, pseudo-header after a regular one, `connection`, `transfer-encoding`, 1500 fields|nothing served|
|a POST whose trailers refer to a dynamic table entry lws could not keep|served|
|a POST's trailers arriving after the server finished its stream, then a GET on another stream|the trailers dropped, the GET served|
|a POST to `/body-once` with a 10-byte body, sent once the request was dispatched, and a DATA of one byte more in the same write|GOAWAY PROTOCOL_ERROR, and one body completion|

Where the client sends more than the server reads before it gives up on it,
the server closes with that unread, the kernel resets the connection and what
the server still had to send, the GOAWAY included, is lost: there the
connection just ending with nothing served passes too.

h3, lws client, with one field of its own added:

|request|expected|
|---|---|
|a `get ` field smuggling a path|connection closed|
|a `uri-args` field adding urlargs|served, from `:path` alone|
|CR LF in a field value|connection closed|
|a NUL in a literal's name or value, not Huffman coded|connection closed|
|1100 field lines of one byte each|connection closed|
|the server's response carrying a `:method`, straight after its `:status`: the client must refuse it|connection closed|
|a POST's trailers holding a User-Agent the request did not have (the client's `h3_trailer_field` fault)|served, the request's fields as they were|
|a pseudo-header in a request's trailers (the client's `h3_trailer_pseudo` fault)|connection closed|
|a second QPACK encoder stream from the client (its `h3_second_qpack_enc` fault)|connection closed|
|a SETTINGS frame on the request stream before its HEADERS (the client's `h3_req_frame_settings` fault)|connection closed|
|a POST to `/body-once` with a 10-byte body, then once it completed, trailers, an empty DATA, trailers and an empty DATA again, framed by the test itself|connection closed, and one body completion|
|the request's stream arriving again after it closed, as a retransmission whose ack was lost does (the client's `quic_stream_replay` fault, with `LWS_WITH_SYS_FAULT_INJECTION`)|served once, the late frame ignored|

h1s, h1 over tls with a raw client: headers never finished, or trickled in a
byte at a time, are dropped within the header timeout, as on h1.  The tls
accept completes after the connection took its header table, and must leave
the table's deadline for the request head in place.

## running it

```
$ ./lws-api-test-http-attack --transport h2 --h2-port 7682
```

Run it with the test directory as the cwd, it serves `./docroot`.

Option|Meaning
---|---
-d <loglevel>|Debug verbosity in decimal, eg, -d15
--transport h1\|h2\|h3\|h1s|Only test this transport (default: all the build has)
-p <port>|Port for the h1 server vhost (default 7681)
--h2-port <port>|Port for the h2 prior-knowledge server vhost (default 7682)
--h3-port <port>|UDP port for the h3 server vhost (default 7683)
--h1s-port <port>|Port for the h1 over tls server vhost (default 7684)
--server <address>|Address the clients connect to (default 127.0.0.1)
--only <text>|Only run the cases whose name contains text
