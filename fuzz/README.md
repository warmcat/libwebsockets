# lws fuzzing

Coverage-guided fuzzing of lws' untrusted-input parsers, using clang's
libFuzzer + AddressSanitizer + UndefinedBehaviorSanitizer.  Everything runs
locally with no dependency on any external fuzzing infrastructure.

## Quick start

Requirements: `clang` and the libFuzzer runtime (Debian-ish:
`clang-19 libclang-rt-19-dev`), plus `libgnutls28-dev` if you want the
`qpack` target (it needs the h3 role, which needs a QUIC-capable TLS
provider; without gnutls that one target is silently skipped).

```sh
./fuzz/run.sh              # build + 60s per target against all targets
./fuzz/run.sh 3600         # an hour per target
./fuzz/run.sh 600 lejp qpack   # selected targets only
BUILD=~/fz ./fuzz/run.sh   # non-default build dir
CORPUS=~/fzc ./fuzz/run.sh # keep the corpora outside the build dir
```

Corpora accumulate per-target in `<build>/fuzz/corpus-<name>/` across runs
(so coverage keeps advancing between campaigns), seeded from the committed
inputs in `fuzz/fuzz-<name>/seeds/`.  Set `CORPUS` to keep them somewhere
persistent when the build dir is disposable, as in CI.  Anything the fuzzer
finds is written to `<build>/fuzz/crash-<sha1>` (or `leak-` / `timeout-` /
`oom-`); `run.sh` lists the absolute paths of everything found by the run at
the end and exits nonzero.  Re-run the target directly on the artifact file
to reproduce:

```sh
./build-fuzz/bin/fuzz-qpack build-fuzz/fuzz/crash-<sha1>   # repro under the sanitizers
```

`clang` is autodetected if there is no `clang` binary (eg `clang-19`).
Additional cmake options can be passed via `FUZZ_CMAKE_OPTS`.

## Guiding the fuzzer

A target with a `fuzz-<name>/<name>.dict` gets it as its libFuzzer
dictionary: whole tokens of its format (header names, keywords, frame
headers, magic values) the mutator can splice in, instead of having to hit
on them a byte at a time.  Some come from lws' own tables, the h1 lexer's
header names and the names lhp, svg and the hl drivers know, so regenerate
them with `python3 fuzz/gen-dicts.py` when those change.  `run.sh` also
turns on value profiling (`-use_value_profile=1`), so getting closer to the
operand of a comparison, a magic constant or a length check, counts as
progress the fuzzer keeps.

The connection targets (h1, h2, ws, ws-pmd, cli-*, srv-*) take a program of
what happens on a connection, and saying much takes room.  libFuzzer starts
each run with inputs no longer than the corpus' longest and only slowly lets
them grow, which a slice of a few minutes never gets far with, so `run.sh`
lets these targets use up to 16KiB at once (`-max_len`, `-len_control=0`).

## Reading the output

- `Done N runs in Ts` for a target means its time slice completed with no
  findings.  Corpus (`corp: N/MKb`) and coverage (`cov:`) growing between
  runs is the normal steady state, not a problem.
- Parser error logs during fuzzing are the *expected* face of malformed
  input being rejected, not findings — the harnesses silence them to keep
  throughput.  Set `LWS_FUZZ_VERBOSE=1` to replay a specific input with
  logs, e.g. `LWS_FUZZ_VERBOSE=1 ./build-fuzz/bin/fuzz-qpack <artifact>`.
- An actual finding is an ASan/UBSan report on stderr plus a
  `crash-<sha1>` artifact in `<build>/fuzz/`, and `run.sh` exits nonzero.
- A `slow-unit-<sha1>` is an input that took 10s or more.  libFuzzer goes by
  the clock, so it writes one for whatever input was running when the machine
  stalled, too.  `run.sh` runs each one again by itself: it is a finding only
  if it is slow again, otherwise the log says so and it is deleted.
- `Ctrl-C` mid-campaign is safe; corpora reached so far are kept, and each
  target also self-terminates at its `-max_total_time`.

## CI / ctest

The same build registers a fast smoke test per target (`-runs=0`, runs
each committed seed exactly once under ASan and UBSan):

```sh
CC=clang-19 cmake .. --fresh -DLWS_WITH_FUZZERS=ON -DLWS_WITH_CBOR=ON
cmake --build . --parallel
ctest -R fuzz-       # seconds, deterministic
```

`LWS_WITH_FUZZERS` implies whole-lib
`-fsanitize=fuzzer-no-link,address,undefined`
instrumentation, so it should stay OFF for normal builds and normal CI.
Longer campaigns belong on a dedicated runner via `./fuzz/run.sh`: the
`fuzz` configuration in `.sai.json` runs it on one Linux builder with a
persistent corpus, failing the job and listing the finding paths if
anything turns up.

`run.sh` turns on everything the targets need that it can find on the
host (gnutls for h3 / JOSE / COSE / DNSSEC, zlib for permessage-deflate);
a target whose option is off is skipped, not an error.

The same configuration also asks sai for idle tasks, which keep fuzzing the
latest completed push in time the builders would otherwise spend idle, if
their conf gives them a share of it (see sai's `READMEs/README-idle.md`).
sai tells an idle task how long its slice is in `SAI_IDLE_SECS`, and then
`run.sh` goes by that instead of the seconds argument: whatever time is left
after the build goes to as many targets as can each have at least two
minutes, taking turns in order across slices so every target is covered.
Whose turn it is is kept in `<corpus>/.idle-next`.  Each target's share is
worked out from the clock just before it starts, and it's interrupted if it
runs past it (eg, while it's still replaying a large corpus), so a slow target
only shortens the ones after it, and the slice isn't overrun.  Targets that
don't fit any more go first next slice.  The log says how long the build and
each target took, and how much of the slice was used.  An idle task also lets
an input run for at most a minute before libFuzzer calls it a hang.

The configuration also names a sai pool, `fuzz`, which sai keeps synced
between all the builders running it (see sai's `READMEs/README-pool.md`).
When sai provides it in `SAI_POOL_DIR`, `run.sh` keeps the corpora there
instead of in `CORPUS`, so every builder fuzzes from, and adds to, the same
corpora.  The first time, any corpora already in `CORPUS` are copied into
the pool.

## Keeping the corpora small

libFuzzer keeps every input that reached something new, and with value
profiling that is a great many of them, so a corpus left alone only grows.
Each run of a target starts by replaying its whole corpus, so a corpus of
100k inputs can use up a two minute idle share before any fuzzing happens.

So before a target fuzzes, `run.sh` minimizes its corpus with libFuzzer's
`-merge=1` if it has more than twice as many inputs as when this machine last
minimized it (or, the first time, at least 1000): only the inputs that add
coverage, with value profiling, are kept.  With a pool, the minimized corpus
replaces the shared one everywhere, through the pool's replace marker (sai's
`READMEs/README-pool.md`); inputs that arrived while it was being minimized
are kept.  A merge stopped at the end of the target's share leaves the corpus
as it was, but its progress is kept and the next try carries on from it, as
long as the fuzzer binary is the same.

`FUZZ_MINIMIZE=off` stops it.  `FUZZ_MINIMIZE=only` minimizes the named
targets' corpora (all of them by default), however big, without fuzzing: use
it by hand on a builder, as the user the builder runs as, to bring corpora that
have grown too big to minimize in an idle share back under control:

```sh
SAI_POOL_DIR=~/pools/<pool>/corpus FUZZ_MINIMIZE=only ./fuzz/run.sh
```

In a CI run under sai (not an idle task), `run.sh` first replays each target's
known bug reproducers from `SAI_POOL_KNOWN`, which sai-server keeps for every
bug found so far, and fails if any still crash.  So once something is found,
CI on that branch keeps failing until it's fixed.  What it finds, and the known
bugs that still crash, go to sai-server through `SAI_POOL_FINDINGS`, which
groups them into bugs and shows them to sai admins (see sai's
`READMEs/README-findings.md`).  Under sai, the sanitizer reports are not put in
the task log, which is public, since they may be unfixed security bugs; the log
just says what was found.  An idle task reports what it finds the same way, but
doesn't fail.

## Targets

| target | parser under test | notes |
|---|---|---|
| `fuzz-lejp` | lejp JSON parser (`lib/misc/lejp.c`) | policy, JOSE, RPC JSON; fed in two chunks to cover partial-input states |
| `fuzz-lecp` | lecp CBOR parser (`lib/misc/lecp.c`) | needs `-DLWS_WITH_CBOR=ON` |
| `fuzz-qpack` | native QPACK decoders (`lib/sansio/h3/qpack.c`) | first byte selects encoder-stream vs header-block decode; needs h3 (`LWS_WITH_HTTP3` + gnutls) |
| `fuzz-upng` | stateful PNG decoder (`lib/misc/upng.c`) | seeds from `test-apps/*.png` |
| `fuzz-lhp` | HTML5 + CSS parser (`lib/misc/lhp.c`) | builds a dlo document per input and destroys it; leaks and heap errors in teardown are caught |
| `fuzz-lhp-layout` | lhp driving the dlo layout (`lib/misc/lhp.c`, `lib/misc/dlo/dlo-lhp.c`) | as `fuzz-lhp`, but laid out by `lhp_displaylist_layout()` on a context with fonts registered, as a renderer does; no assets are fetched |
| `fuzz-h1` | h1 server header/body parser (`lib/sansio/http/`) | evil-peer target, see below |
| `fuzz-h2` | h2 framing + hpack (`lib/sansio/h2/`) | evil-peer: the fuzz input is h2 frames after a canned h2c upgrade + connection preface |
| `fuzz-ws` | ws server frame parser (`lib/sansio/ws/`) | evil-peer: the fuzz input is client frames after a canned upgrade handshake |
| `fuzz-ws-pmd` | ws rx through permessage-deflate (`lib/sansio/ws/ext/`) | evil-peer: as `fuzz-ws` but the canned handshake negotiates the extension, so RSV1 frames reach the inflater; needs zlib (`LWS_WITHOUT_EXTENSIONS=OFF`) |
| `fuzz-jpeg` | stateful JPEG decoder (`lib/misc/jpeg.c`) | same shape as `fuzz-upng`; needs `LWS_WITH_JPEG` |
| `fuzz-svg` | svg scene parser + linewise rasterizer (`lib/misc/svg.c`, `svg-raster.c`) | parses into the retained vector scene then renders every line to a sink; first byte selects hold-at-metadata, the chunk stride, antialiasing and the raster size; needs `LWS_WITH_SVG` |
| `fuzz-gif` | stateful GIF decoder (`lib/misc/gif.c`) | same shape as `fuzz-jpeg`, then a second pass after `lws_gif_restart()` like the dlo interlace flow; needs `LWS_WITH_GIF` |
| `fuzz-hl` | streaming syntax highlighting tokenizer (`lib/misc/hl*.c`) | each language driver (C, diff) runs a one-fragment reference pass and a fragmented + sink-deferring stress pass over the same input; the token bytes must round-trip the input exactly with identical per-byte classes, and at most one decision byte may be held back; then the html sink and escaper run over it; needs `LWS_WITH_HL` |
| `fuzz-md` | streaming markdown renderer + html sink (`lib/misc/md*.c`) | reference vs fragmented + deferring passes of both the raw event stream (with BEGIN/END nesting checked) and the stock html sink output (with the lws-hl fence bridge) must be identical; needs `LWS_WITH_MD` |
| `fuzz-tokenize` | `lws_tokenize` + core string helpers (`lib/core/libwebsockets.c`, `lib/misc/base64-decode.c`) | first byte selects the helper (tokenize / b64 / b32 / hex / urldecode / dumb-json / strexp / wildcard / iso8601 / uri / humanize / purify), next two are the tokenize flags; small output buffers so bounding bugs overflow |
| `fuzz-jose` | JWK / JWS / JWE layer above lejp (`lib/jose/`) | first byte selects import / compact / flattened / JOSE-header / JWE decrypt, second selects the fixed oct / RSA / EC / 128-bit oct key; needs `LWS_WITH_JOSE`.  Its JWE seeds are lws' own AES key wrap and ECDH-ES encryptions to those keys, so decryption is reached: `LWS_FUZZ_JOSE_SEEDS=<dir> fuzz-jose` makes new ones |
| `fuzz-cose` | cose_key import + signature validator (`lib/cose/`) | first byte selects import vs validate against a fixed key set, second the sigtype; needs `LWS_WITH_COSE` |
| `fuzz-struct` | `lws_struct` JSON to C structs and back (`lib/misc/lws-struct-lejp.c`) | JSON for one of two schemas with every kind of member, in two chunks; what it parses is serialized, parsed again and serialized again, and must come back the same (see below); needs `LWS_WITH_STRUCT_JSON` |
| `fuzz-dht-msg` | DHT RPC-over-data datagram parser (`lws_dht_msg_parse()` in `lib/misc/dht/dht.c`) | the input is the datagram, unterminated as `dht_deliver()` passes it; a parsed hash must be lowercase hex, the payload must lie inside the datagram, the fields must round-trip through `lws_dht_msg_gen()`, and a payload `lws_dht_valid_domain_name()` accepts must have the shape it documents; needs `LWS_WITH_DHT` |
| `fuzz-ss-policy` | the Secure Streams JSON policy parser (`lib/secure-streams/policy-json.c`), which a device takes from the network | a policy in two chunks, only from a `{`, as a trusted parse takes anything else for a file's path; what a complete one built is walked for ASan, then abandoned |
| `fuzz-adns` | async-dns response parser + dnssec (`lib/system/async-dns/`) | each input is delivered as the response to a real pending query, tid patched in; the only nameserver is a UDP sink the harness binds itself, so nothing leaves the process; first byte selects query type and DNSSEC mode |
| `fuzz-srv-h1` | an h1 server connection and its application (`lib/sansio/http/`, `lib/roles/http/server/`) | sansIO: the input is a program of what the peer and the network do (see below); the server answers POSTs through `lws_spa`, streams, redirects, serves a file mount with ranges and gzip, and upgrades to ws with pmd |
| `fuzz-srv-h2` | the same application over h2 (`lib/sansio/h2/`) | sansIO, h2 prior knowledge; the program's own op builds h2 frames with their lengths right ([sansio-h2.h](sansio-h2.h)) |
| `fuzz-srv-xproto` | whether h1 and h2 mean the same thing by a request (`lib/sansio/http/`, `lib/sansio/h2/`) | the input describes one request, which is sent as h1, as h2, and on one h2 connection twice, adding its fields to the dynamic table and then referring to them there: what the application is told of each, and what it is answered, must agree (see below) |
| `fuzz-cli-h1` | an h1 client connection reading a malicious server's response | sansIO; the first byte picks GET / HEAD / POST, whether the client pulls the body at once or later, whether the request has credentials (digest auth), and whether the client keeps cookies, in a jar emptied for each input |
| `fuzz-cli-ws` | a ws client: its upgrade response, then server frames | sansIO; the harness answers the client's key with the right accept, so the frames get parsed |
| `fuzz-cli-h2` | an h2 client connection against a malicious server | sansIO, h2 prior knowledge, the server's SETTINGS sent first, then h2 frames built as for `fuzz-srv-h2`, whose answers can be redirects and 401 / 407 challenges; the first byte as for `fuzz-cli-h1` |
| `fuzz-quic` | a QUIC server's connections, from datagrams to h3 and WebTransport (`lib/sansio/quic/`, `h3/`, `wt/`) | the fuzzer is four clients, the network and the clock on the udp listener's datagram transport: raw datagrams, packets protected as a client's are at Initial, Handshake and 1-RTT, key updates, CRYPTO ops carrying a ClientHello in pieces and the client's Finished, STREAM ops with the offsets right, path changes, a network that takes nothing, and time; seeds from `fuzz-quic/gen-seeds.py`; needs h3 (`LWS_WITH_HTTP3` + gnutls) |

The `fuzz-h1`, `fuzz-h2` and `fuzz-ws` targets use the shared evil-peer
helper in [peer.h](peer.h): one real, adopted server-side connection per
input over a socketpair, fed the fuzz bytes as if received from the peer,
serviced deterministically via `lws_service_fd()`, then hung up on so the
close paths run too.  This exercises the production wsi state machines,
not just the parsing functions in isolation.  The same pattern will work
for any other adoptable server-side parser (eg, mqtt).

When a crash is found: reproduce on the artifact, minimize it, fix, then
commit a minimized seed under the target's `seeds/` and add the same input
as a case to the corresponding api-test where one exists, so it stays
covered in normal CI.

## sansIO connections

`fuzz-h1`, `fuzz-h2` and `fuzz-ws` give lws its bytes in two halves, with
the clock running on its own and every write taken whole.  The `srv-` and
`cli-` targets instead put one connection per input on lws' sansIO
transport ([sansio-peer.h](sansio-peer.h), `lws_set_transport()`), so the
fuzzer is also the network and the clock: each input is a little program
of the peer sending the next n bytes, a bulk send big enough to spend a
flow control window, the time moving on so timeouts and validity pings
fall due, the transport taking only part of a write or none of it, FIN or
reset, and events the application acts on of its own accord.  Every input
is a valid program, so mutation reshapes it rather than throwing it away.

The server side is a real application ([sansio-srv-app.h](sansio-srv-app.h))
and the client side reads its answers at its own pace
([sansio-cli-app.h](sansio-cli-app.h)), so the paths that only run when an
application is there to answer, defer, or close are reached too.  The
client targets are lws connecting out to a malicious server.

`fuzz-quic` is the same idea for datagrams: every datagram of a QUIC
server's connections goes through its udp listener, so a datagram
transport under the listener is the whole network.  Initials are protected
with keys anyone can derive (`lws_quic_seal_client_initial()`).  The
Handshake and 1-RTT keys come from a TLS handshake the harness doesn't do:
instead, the fuzzing build of lws tells it the secrets each connection
installs and the handshake bytes it sends (`lws_quic_set_taps()`,
only in builds that are never deployed).  With the ClientHello it sent, that is
the transcript its Finished is made from, and the secrets are what it
protects its packets with (`lws_quic_seal_packet()`).  So the fuzzer's
frames reach the established connection: streams and flow control, key
updates, path validation, h3 requests and qpack, and WebTransport sessions,
their streams and datagrams, to a protocol that answers on them.

## Checking what lws promises, not just that it survives

ASan and UBSan only see bugs that corrupt memory.  The worst server bugs
don't: a path that walks out of a file mount, or a header value that brings a
CR LF into what the application builds, are lws doing the wrong thing
perfectly safely.  So the server application of the `srv-` targets
([sansio-srv-app.h](sansio-srv-app.h)) checks what lws tells it and does, and
aborts with `LWS FUZZ ORACLE: <what>`, which libFuzzer reports like any
crash, when lws breaks a promise:

 - every request's path, as `LWS_CALLBACK_FILTER_HTTP_CONNECTION` gives it,
   mounted or not, is decoded and normalised: no control bytes, no empty,
   `.` or `..` segments, and as long as it says it is; its args have no
   control bytes either
 - no header value the application can read, known or custom, has a NUL,
   CR or LF in it
 - no file is opened to be served from outside the mount's dir: the
   application's file ops have the fuzz dir as their path signature, so
   every open under it goes by them, to be checked with `realpath()`, before
   the platform's ops open it
 - two secrets sit next to the mount's dir (`www/`), one in the fuzz dir and
   one in `www-private/`, whose name a check that forgets the `/` after the
   dir would take as inside it; everything lws sends is scanned for them
 - three mounts are behind a gate: `/locked/` wants basic auth checked
   against a login file, `/vlocked/` basic auth the application checks
   (`LWSAUTHM_BASIC_AUTH_CALLBACK`), and `/gated/` an interceptor's say-so,
   from a cookie `pass=letmein`.  The application reads the credentials and
   the cookie itself as each request is dispatched, and a file behind a gate
   opened for a request that didn't come through it is a broken promise;
   what they serve is also scanned for in everything sent, in a session
   where no request came through.  Their dirs are next to `www/`, not in
   it: only where the filesystem folds names does lws refuse to serve one
   mount's files through another whose dir holds them

Each of the three traversal checks was confirmed to catch a traversal on its
own, with the sanitiser's `..` handling and `lws_http_serve()`'s `..` refusal
both disabled, and each gate check to catch a request let through it, with
the application's own reading of its credentials or cookie disabled.

### What lws_struct parses, it can give back

`fuzz-struct` checks that JSON lws_struct took into structs serializes, that
the serialization parses back as the same schema, and that serializing that
gives the same JSON again, aborting with `LWS FUZZ ORACLE: <what>` if not.
A string longer than its char array is cut short the first time, so only
the round trip from lws' own JSON is compared; a number its member can't
hold is refused.

### The same request, sent different ways

Those checks need to know what is wrong.  A request smuggled past a check, or
a header that one protocol keeps and another loses, is only wrong compared
with what lws makes of the same request otherwise, so `fuzz-srv-xproto`
makes the comparison.  Its input is not a connection but a request: a method,
a path, up to six headers, known to lws or not, and a body, and how to send
each part, in name case, OWS and h1 chunking, and in which hpack
representation for each field.  It sends it

 - as h1,
 - as h2, the fields as their bytes said,
 - and on one h2 connection, once with every field added to the dynamic
   table, then again with every field referred to there.

For each it records what the application is told (the method, path, args and
authority, every header lws knows and every custom one, the body), which file
was opened to serve it, and the status sent back, and aborts with
`LWS FUZZ ORACLE: the same request meant different things` showing both
views when two differ.  A request every way refuses is the same request.  And
when the application isn't given all of a body, because it answered first or
gave up on what it couldn't decode, how much it was given by then depends on
how the body was cut up, so only the start of it is compared.

A request refused as too big (413, 414 or 431) is not compared: h2's
pseudo-headers take room in the ah that h1's request line doesn't, so a
request at the edge fits one and not the other.

It found, in its first seconds, that h1 kept the OWS after a header's value
and h2 couldn't, and that a custom header referred to in the dynamic table
was dropped; then that a request with more urlargs than the ah could hold
failed the whole h2 connection, where h1 answers it 414.
`LWS_FUZZ_VERBOSE=1` shows all four views of an input.

### The client's credentials

The `cli-` targets' application ([sansio-cli-app.h](sansio-cli-app.h)) checks
the same way that when `lws_client_redirect_info()` tells it the request's
credentials may go where a redirect takes it, the Location, read without
lws' help, is https to the host asked for or a subdomain of it.  It was
confirmed to catch lws allowing it, with the application's own reading of
the Location made to refuse everything.  The redirected request's own
connection isn't made, so what lws itself sends there isn't seen.

## Survey: what to harness next

The wsi-bound h1, h2/hpack and ws parsers are covered via `peer.h` and,
server and client side, `sansio-peer.h`, and
the standalone decoders (lejp, lecp, qpack, upng, jpeg, lhp and its
layout, tokenize + helpers, JOSE, COSE, async-dns, the DHT RPC-over-data
messages) directly.  The remaining untrusted-input
surfaces, easiest first:

 - the other parsers that take bytes from a malicious *server*: mqtt rx
   (`lib/sansio/mqtt/mqtt.c`) and Set-Cookie (`lib/sansio/http/cookie.c`),
   as more clients on `sansio-peer.h` like the `cli-` targets
 - Secure Streams serialized proxy / client deserializers
   (`lib/secure-streams/serialized/`): byte state machines over a local
   unix socket, evil-peer shape against the proxy's listener
 - dht bencode KRPC (`lib/misc/dht/dht-bencode.c`): needs a dht ctx with a
   UDP wsi
 - auth-dns zone parser (`lib/system/auth-dns/`), jrpc (`lib/misc/jrpc/`),
   sshd userauth / bipacket
 - a QUIC *client* playing against `fuzz-quic`'s idea of a server: the
   taps tell the server's side too, so the harness can be the server

Fault injection (`lws_fi`) can additionally be used from inside harnesses
to fail the Nth allocation during parsing, which is where most parser
lifetime bugs hide.
