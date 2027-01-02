# CI matrix and platform splits

## Sai configuration semantics

Sai (`.sai.json`) is the CI.  The rules for a config's `platforms`:

 - no `platforms` → all default platforms;
 - a list without `none` is **added** to the defaults;
 - `not X` removes X;
 - `none, X` → only X.

A platform with `"default": false` is in no config unless a config's
`platforms` names it.  riscv64 is like that: it only runs the configs
that list it (the heavy-test ones), so a new dimension that should run
there has to add it.

Some platforms build but never run ctest (scan-build / clang, coverity,
fuzz, quic-interop).  Sai substitutes only `${prep}`, `${cmake}` and
`${cpack}` into fixed per-platform steps, so a config that needs ctest on
a platform with no ctest step carries build + ctest inside its `cmake`
string (the `coverage` config does this).

Only one Sai platform builds the tree for a 32-bit target with QUIC on:
`linux-debian-trixie/aarch32/gcc`, a single-core armv7 that is not a
default platform and runs only the configs that list it (`sys-extras`).
The esp32 builds have h3 / QUIC off.  So a `uint64_t` or `lws_filepos_t`
to `size_t` narrowing is a `-Werror=conversion` failure CI sees only in
what `sys-extras` compiles; anywhere else it is first seen by distro
32-bit builders (v5.1.0 failed on Debian i386 / armhf this way, in five
places across the default build, the examples and two default-off
options).  Check new varint / offset / file position arithmetic against
a 32-bit build: [build-and-ctest.md](build-and-ctest.md) has a recipe.

Before assuming CI exercised a feature, check that its option is on in a
config that actually runs ctest.  Many options are on in no ctest config,
and several are never turned off in any.  `distro_recommended` is the only
ctest config covering a long list of options (MQTT, HTTP proxy, ranges,
SOCKS5, compression, ...).  When adding a Sai dimension, verify it locally
with `-DLWS_WITH_MINIMAL_EXAMPLES=1` **and** ctest: examples have broken
the link on a new dimension that built fine without them.

## Reading Sai results and fleet logs

lws is built by the Sai at **https://libwebsockets.org/sai/**.  The Sai at
warmcat.com is a different instance that only builds sai and gitohashi:
nothing about an lws build is there, including its fleet logs.

What the web UI shows, events, tasks, their logs and problems, is public.
`https://libwebsockets.org/sai/rss.json?project=libwebsockets&branch=main-dev`
lists the latest events as JSON.

Start looking into a red or flaky event from its problems: sai reads every
try's log for compiler, linker and cmake diagnostics and failed tests,
including tests that failed and passed when ctest ran them again, and groups
them across the event's builds.  The web UI shows them in the problems pane;
sai's `scripts/sai-problems.py` gets the same from the command line, with no
account (see sai's `READMEs/README-problems.md`):

```
$ sai-problems.py libwebsockets.org problems latest:libwebsockets:main-dev
$ sai-problems.py libwebsockets.org excerpts <event uuid> 1,2,3
$ sai-problems.py libwebsockets.org log <task uuid> > task.log
```

`problems` gives each group's builds, failure rate and history in earlier
events, and for each occurrence its `uid`, task uuid, try and log line.  An
excerpt is only the start of the stanza (24 lines or 2KiB), so a fixture's
log is usually cut off: get the whole task log for the rest, and to see
what else was running at the time.  Several flakes in one task that failed
together, at the same moment, are usually one cause.

`log` ends after 5s with nothing arriving, but while the event is still
building, other tasks' updates keep the connection busy and it never ends.
Run it under `timeout 20 python3 -u ...`: the whole log of a finished task
arrives in a few seconds, so a longer timeout only waits longer.  Get the
`problems` and `excerpts` first, they return at once.

What a fuzz task finds is in neither an event's problems nor its log.  It
goes to sai-server as a finding only admins can see (sai's
`READMEs/README-findings.md`), and most come from idle tasks, which are in no
event.  So a sanitizer report arrives pasted.  Its `file:line` says which
branch was fuzzed: look at that line in each branch before anything else,
since a stable branch can lack a fix main has had for weeks.  Reproduce it
with the fuzz target built from that branch (`fuzz/README.md`), and leave the
input in `fuzz/fuzz-<name>/seeds/`, which the `fuzz-<name>-smoke` test
replays under the sanitizers.

A finding sai calls "unknown" can be a `slow-unit-<sha1>`: there is no
sanitizer report, only an input that took seconds, given in the log as
`Base64:`.  Decode it and time the target on it.  `LWS_FUZZ_VERBOSE=1` shows
what lws was doing: a log line repeated thousands of times is the loop.  It
is the peer's bytes buying that much of our cpu, so treat it as a defect in
the library, not in the fuzzer.

The fleet logs are what the Sai daemons themselves logged on every host
(sai-server, sai-builder, sai-virt, sai-power), tagged with the build they
were about.  They show what happened around a build that its task log
can't, eg, a VM being started or reaped, a git fetch failing, or a builder
restarting.  They're at `https://libwebsockets.org/sai/logs/`, and need an
account holding the fleet log grant: ask the person you're working with
for one.  The query is documented in sai's `READMEs/README-logs.md`.  A
build's 8-hex hash is the last 8 hex of its 64-hex task uuid, which is also
its job dir name: a log path like `/home/sai/jobs/A177EBC2/src/...` is build
`a177ebc2`.  Sai older than "builder: name the job dir from the last 8 of
the task uuid" used the first 4 and last 4 instead; the first 4 are the
event uuid's, so two tasks of an event could share a job dir, and the first
to finish deleted it under the other.  That shows as one task's tests all
failing or Not Run from some point on, with `getcwd` or "No such file"
errors about its own job dir.  Lines logged by older sai keep the old
hash.

sai's `scripts/sai-logs.py` makes the queries from the command line,
logging in with the account's credentials file and keeping its session
cookie, so you don't log in again on every query:

```
$ sai-logs.py --creds <file> libwebsockets.org 'hash=a177ebc2'
$ sai-logs.py libwebsockets.org 'hash=a177ebc2&lvl=warn&src=sai-virt'
$ sai-logs.py libwebsockets.org 'grep=reap&from=2026-10-14T08:00:00Z&to=2026-10-14T09:00:00Z'
```

`hash` gives the build's window with a minute either side, by default;
without it you get the last 10 minutes.  Lines are kept for 14 days.

Each line keeps the timestamp its source's clock gave it.  A VM that
logged before its clock was corrected has those lines filed at the wrong
time, eg, a fedora VM's first lines came an hour early, so a time window
can miss a VM's lines entirely.  If a source you expect is missing, ask
for its host (`src=sai-vm-fedora44-*`) over a wider window and look at
where its lines landed.

A test that fails on one branch's event and passes on another's, on the
same builder, with the same code in both, is usually the builder being
busier for one of them.  Compare how long the same tests took in the two
task logs before looking for a regression: with wolfSSL on the rk3588
builder, every tls client test took 2 - 3 times longer in one event than
in the other run at the same time, which put two tests with a 5s budget
over it in one branch only.

## Windows

 - **Wrap every POSIX io length** (`read`, `write`, `send`, `recv`,
   `sendto`...) in `LWS_POSIX_LENGTH_CAST()`.  A bare `size_t` (including
   `sizeof(buf) - n`) compiles everywhere except MSVC, where C4267 is an
   error.  Local gcc never shows it, so it must be a habit at write time.
 - A Windows ctest "timeout" with no failure text is usually an assert or
   crash, not a hang (historically a Debug CRT modal dialog; now routed to
   stderr).  The Sai log of a timed-out test is cut at an arbitrary point,
   so its tail says nothing about where it stopped.
 - **A FIN is POLLHUP, not POLLIN.**  WSAPoll reports the peer's FIN as
   POLLHUP, which is all of `LWS_POLLHUP` on Windows, so `service.c`
   takes it as a full hangup, not a "bare" one; only a POLLERR alongside
   says it was a reset.  Linux reports a FIN as POLLIN, so code that waits
   for the zero-length read before closing behaves differently there,
   most visibly on a wsi whose reading was held behind a partial send.
   [debug-recipes.md](debug-recipes.md) has a way to reproduce it on Linux.
 - Exit code 3 is `abort()` (a Debug CRT assert).  Exit code 252 is
   `lws_spawn_piped_kill_child_process()` killing a child: expected at
   teardown.
 - `lws_spawn` on Windows reads the child pipe itself and delivers data in
   the `RAW_RX_FILE` callback's `in`/`len`; on unix the callback reads the
   fd itself.  Callbacks must handle both.
 - The MSVC builders can have vcpkg MSBuild integration linking every
   installed library into `try_compile`, so feature probes for one TLS
   backend can come back "found" in a build of another.  Gate probes to
   the backend they belong to.  Static mbedtls on Windows needs `ws2_32`
   and `bcrypt` on its library list, or every probe fails to link and the
   build silently loses ALPN / SNI.
 - The MSVC builder links vcpkg's OpenSSL (3.5), but Strawberry Perl's
   OpenSSL 3.2.4 is first on PATH, with dlls of the same names
   (libcrypto-3-x64.dll).  The ctests only get the right OpenSSL because
   lib/CMakeLists.txt copies the dlls from beside the import libs into
   bin/<config>.  If a test fails there with an OpenSSL feature configure
   found (eg, ML-KEM groups), check the `OpenSSL x.y.z` that
   lws_create_context logs: it's the version actually loaded.
 - Mingw cross builds: `cmake .. --fresh
   -DCMAKE_TOOLCHAIN_FILE=../contrib/cross-w64.cmake` (Fedora mingw64 gcc,
   no extra target packages; schannel is the default TLS) builds the whole
   default tree, library, examples and test apps, -Werror clean since
   2026-11.  The toolchain file's `-Wno-error` loses to lws's later
   `-Werror`, so fix gcc's warnings rather than suppress them: gcc sees
   plenty MSVC doesn't (sign-compare, unused, K&R definitions), and still
   misses MSVC-only ones and vcpkg probes.  No wine on the dev box, so
   nothing can be run: sai's Windows builders are the runtime check.
   `lws_filefd_type` is a HANDLE on every windows build, mingw included.
 - Cross building, `WIN32` / `APPLE` / `UNIX` describe the target.  CMake
   doing things on the build host (temp dirs, port lease counter, netstat,
   /proc) must key on `CMAKE_HOST_WIN32` / `CMAKE_HOST_SYSTEM_NAME`.
 - Schannel: `DecryptMessage()` returns `SEC_I_RENEGOTIATE` for any TLS 1.3
   post-handshake message (NewSessionTicket, KeyUpdate), which must be fed
   back through Initialize/AcceptSecurityContext.  `CERT_CHAIN_POLICY_SSL`
   takes ignore bits from `SSL_EXTRA_CERT_CHAIN_POLICY_PARA::fdwChecks` as
   well as `dwFlags`.  Schannel needs `lws_set_blocking_send()` or
   Windows fakes POLLOUT every turn.  Before blaming the TLS client path
   for a schannel-only failure, check whether the test is even built on
   the OpenSSL Windows dimension (it runs with HTTP3 off).

## macOS

 - **poll() is kqueue-backed and differs from Linux.**  An fd whose events
   ask for neither POLLIN nor POLLOUT reports nothing, not even POLLHUP.
   EOF on a read reports POLLIN|POLLHUP every time, even when the pipe is
   drained.  Mac-only spins and hangs are often this.  See
   [debug-recipes.md](debug-recipes.md) for an LD_PRELOAD shim that gives
   Linux these semantics.
 - **Received peer address family is the platform's choice.**  For an
   AF_INET6 socket bound to a v4-mapped address, macOS reports an IPv4
   peer as plain `sockaddr_in`; Linux uses the v4-mapped form.  And macOS
   refuses `sendto()` of an AF_INET sockaddr on an AF_INET6 socket
   (EINVAL); Linux accepts it.  Normalise a received address to the family
   of the socket you will answer on.  `AF_INET6` is 30 on Darwin, 10 on
   Linux: "af 30" in a log is a mac.
 - Darwin kqueue fds refuse O_NONBLOCK; adopting them needs
   `LWS_ADOPT_FLAG_NO_NONBLOCK`.
 - **The first dlopen() of a newly built dylib can take seconds.**  On the
   Sai M1, each protocol plugin took 1 - 6s to load the first time while the
   process used almost no CPU, and well under 1ms once another process had
   loaded it.  Every context on a plugins build loads every plugin on
   `LD_LIBRARY_PATH`, so fixture servers started together by `ctest -j8`
   ran past `ctest-background.sh`'s wait for their port ("Timed out waiting
   for port", the fixture's log ending in `lws_plugins_init` "trying ...").
   `api-test-plugins` registers a ctest pre-test that loads them all once
   before any test starts (`LWS_CTEST_PRE_TEST` in the top `CMakeLists.txt`).
 - Linux loopback buffering hides bugs where a close with unread rx loses
   tx (the kernel aborts the connection and drops unsent data).  macOS
   shows them.  Clamp the receiver's `SO_RCVBUF` in tests to see them on
   Linux.

## FreeBSD and macOS sockets

 - **A sockaddr length must be exactly the family's.**  `sendto()` /
   `connect()` with eg `sizeof(struct sockaddr_storage)` for an AF_INET
   address is EINVAL there; Linux and Winsock accept it.  Pass
   `sizeof(struct sockaddr_in)` / `sizeof(struct sockaddr_in6)`.
 - **`connect()` of a udp socket to 255.255.255.255 succeeds** without
   SO_BROADCAST (it becomes the primary interface's broadcast address);
   only the send is refused.  On Linux the connect fails (EACCES).
 - **FreeBSD's `/etc/hosts` lists `::1 localhost` before `127.0.0.1`.**  An
   lws async dns `LWS_ADNS_RECORD_A` query answers both families, and the
   hosts file scan returns AAAA lines for it in file order, so "localhost"
   comes back `::1` first there.  BSD has no netlink, so no route sort
   reorders it.
 - **FreeBSD gives out ephemeral ports from 10000-65535**
   (`net.inet.ip.portrange.first` / `.last`; Linux 32768-60999, macOS
   49152-65535), so any socket there that asks for any port can be given
   one a test listens on, if that is above 10000.  ctest's leases move
   under it by themselves (`_lws_port_lease_range()` in
   cmake/LwsCheckRequirements.cmake); a port a test fixes for itself must
   be under 10000 too.  What a test whose port was given away shows
   depends on the other socket (by reading `in_pcbbind_avail()` and
   `in_pcblookup_wild_locked()` in FreeBSD's sys/netinet/in_pcb.c):
    - udp bound to every address, eg, an unconnected client's: our bind
      fails, EADDRINUSE (errno 48 there).
    - udp bound to one address, eg, the raw nodes the dht search tests
      bind to 127.0.0.1 for a minute: our SO_REUSEADDR bind to 0.0.0.0
      succeeds, and the other socket gets every datagram sent to that
      address, as the closer match.  Nothing is logged: a QUIC client of
      our listener just times out, for as long as the other socket lives.
   The same can be had on Linux in `unshare -rn` with
   `echo "10000 65535" > /proc/sys/net/ipv4/ip_local_port_range`, which
   is per network namespace.
 - Both socket behaviours can be reproduced on Linux with an LD_PRELOAD
   shim on `sendto()` / `connect()`; a hosts file can be swapped without
   root by `unshare -rm sh -c 'mount --bind <hosts> /etc/hosts && <cmd>'`.

## libc printf

 - glibc prints an invalid conversion like `%"` literally; Apple libc and
   MSVC drop it.  A test failing only on mac and Windows in integer-only
   code: grep for a bare `%` in strings used as formats.
 - glibc prints `(null)` for a NULL `%s`; QNX libc faults, and other
   platforms may too.  Guard with the tree's inline `x ? x : "(null)"`
   idiom.
 - The context-less default log level must include `LLL_USER`; a Sai log
   with only `N:` lines and no `U:` banner means user output was lost.

## Release builds and log levels

Log calls compile out per level.  A variable only read by an
`lwsl_info()` must have its declaration, updates and the log call wrapped
in `#if (_LWS_ENABLED_LOGS & LLL_INFO)` (or the matching bit).  Do not add
`(void)var;`.  Local gcc may not warn where the Sai builders' compilers
do, so check a Release tree as well as a debug one.

## TLS backend splits

Sai builds many TLS backends and versions.  A failure on "the same N of M
platforms" of one backend's dimension is usually a version split.

 - **mbedtls**: some Sai platforms have 2.x (no TLS 1.3 at all), others
   3.6, plus a 4.x dimension.  Gate TLS 1.3 code on
   `MBEDTLS_SSL_PROTO_TLS1_3`.  mbedtls 4 has no `mbedtls_pk_setup()`, no
   `rsa_gen_key`/`ecp_gen_key`, and no rng args on `pk_parse_key` or
   `x509write_crt_der`; follow `lws_x509_mbedtls_gen_key()`.  mbedtls 4's
   RSA private op is roughly 4x slower than 3.6, so bursts of accepts
   against RSA-4096 keys can exceed TLS timeouts on small boards.  A
   QUIC-capable mbedtls needs the lws-patched tree; lws cmake refuses QUIC
   on stock mbedtls.
 - **GCM via `lws_genaes`**: mbedtls and schannel treat the *first* GCM
   call as the AAD pass regardless of `out`; openssl, gnutls, bearssl and
   openHiTLS key off `out == NULL`.  Every GCM caller must make an
   explicit AAD pass first (`in` NULL, len 0, `out` NULL if there is no
   AAD) and process the payload from the second call.  "Works on
   openssl/gnutls, fails on mbedtls/schannel" with GCM is this.
 - **GnuTLS**: versions before 3.8.4 crash a QUIC server that accepts
   0-RTT (upstream bug), so lws doesn't accept server 0-RTT there.  GnuTLS
   clients send 0-RTT on any resumed TLS 1.3 ticket.  Ubuntu 24.04 boards
   have 3.8.3.  Check the board's gnutls version first for gnutls-only
   QUIC / 0-RTT failures.  GnuTLS verifies the peer only in
   `lws_tls_client_confirm_peer_cert()`, after the handshake.
 - **GnuTLS priority strings fail whole**: naming one group the build
   doesn't have (eg `+GROUP-X25519-MLKEM768` on Debian 13's 3.8.9, built
   without leancrypto) makes `gnutls_priority_init()` refuse the entire
   string, and the vhost then fails to create.  `NORMAL` has no ML-KEM
   groups even where gnutls does; `lws_gnutls_prio_pq_first()` adds them
   only where `gnutls_group_get_id()` knows them, and falls back.  Only
   a board with a leancrypto gnutls runs
   `api-test-tls-conn-info-pq-default` rather than skipping it.
 - **openHiTLS and bearssl** need a non-NULL context for
   `lws_x509_create_cert()` (EAL init / entropy); openssl and mbedtls
   accept NULL.  Only openssl emits SKI/AKI in generated certs.
 - The openssl-family QUIC-API backends (aws-lc, boringssl, libressl,
   wolfssl) and openHiTLS behave differently from GnuTLS in fd ownership
   at TLS close; never assume the fd a TLS object was created with is
   still the wsi's socket.
 - **wolfSSL's names and version**: where an OpenSSL function starts
   with `SSL_`, wolfSSL usually has it as `wolfSSL_x`, not
   `wolfSSL_SSL_x`.  Probe those with `lws_check_ssl_function()` in
   `lib/tls/CMakeLists.txt`, which tries both; a plain
   `CHECK_FUNCTION_EXISTS(${VARIA}SSL_x ...)` misses most of them.  With
   `OPENSSL_ALL` it claims OpenSSL 1.0.1, so `OPENSSL_VERSION_NUMBER`
   gates leave it out whatever it has.
 - **What a wolfSSL build decides for lws** (read from 5.8.0, 5.8.2 and
   5.9.6 and seen in the tests):
   - without `--enable-aesgcm-stream` its EVP GCM returns nothing from
     Update and writes everything at Final, so `lws_genaes` refuses GCM
     (JWE GCM goes with it).  QUIC needs that, AES-ECB through EVP
     (`HAVE_AES_ECB`) and cert generation: cmake stops a
     `LWS_ROLE_QUIC` build on a wolfSSL lacking any of them;
   - `wolfSSL_set_quic_method()` refuses a ctx that could negotiate less
     than TLS 1.3, whatever the connection's own floor.  So on wolfSSL a
     vhost that does QUIC (`lws_vhost_alpn_has_quic()`) has TLS 1.3 only
     ctxs, for tcp too (`lws_tls_wolfssl_quic_floor()`,
     `api-test-tls-quic-floor`);
   - `OPENSSL_COMPATIBLE_DEFAULTS` (`--enable-all`, nginx, haproxy and
     others) starts every ctx at `SSL_VERIFY_NONE`, and decides what the
     verify callback is told: OpenSSL's `X509_V_ERR_` with it, wolfSSL's
     own negative errors without.  Never lean on its default verify
     mode, and test a verify change on a build of each kind;
   - its verify callback is not OpenSSL's: one problem per cert, an
     untrusted self-signed cert is "no issuer", the leaf is only shown
     when it has a problem (unless `WOLFSSL_ALWAYS_VERIFY_CB`), and
     `SSL_get_verify_result()` keeps a problem the callback overrode
     unless the callback clears it;
   - its structs are in its headers, but filling them in by hand is not
     its api: an RSA whose members were assigned verifies nothing, it
     takes `RSA_set0_key()`;
   - `wolfSSL_set_SSL_CTX()` moves the certs and little else: anything
     that must follow the SNI vhost is carried over by hand in
     `lws_ssl_server_name_cb()`;
   - a resumed client connection has a peer cert only with
     `--enable-sessioncerts`, and then 5.8.2 can show the cert of an
     earlier handshake (5.9.6 did not): tests that judge the cert served
     now must not resume;
   - with `WOLFSSL_SYS_CA_CERTS` a client ctx's first connection blocks
     while the OS trust store loads: ~20ms on 5.8.x, 0.4 - 1.1s on 5.9.x,
     and 1.7 - 5s on the rk3588 builder depending how busy it is.  The
     connection loads it as it starts, before its dns lookup and connect
     (`lws_tls_client_vhost_os_trust()`), so no server is timing its
     handshake meanwhile; a Secure Streams trust store's vhost never
     loads it.  A test that gives a client a fixed few seconds still
     loses them: tests that time a connection turn the OS trust off, and
     the client's h3 grace period does not count the session setup
     (`lws_tls_quic_session()`);
   - 5.9.6's `wolfSSL_check_domain_name()` takes only a fully-qualified
     name or `localhost`: an address goes to `wolfSSL_check_ip_address()`,
     which older wolfSSL lacks, and a single-label name is refused;
   - before 5.8.2 there is no RSA-PSS on an `EVP_PKEY_CTX`: lws builds,
     and its PSS sign and verify fail;
   - `lws_x509_create_cert()` is not implemented on it;
   - an api being there and returning success does not mean it did
     anything: `EVP_PKEY_CTX_set_rsa_oaep_md()` is accepted and its
     `EVP_PKEY_encrypt()` / `decrypt()` do SHA-1 OAEP regardless, and a
     private key operation on an RSA with a zero d "works".  Only a
     known answer made by another library shows it: a round trip passes;
   - what the EVP layer lacks is often in wolfCrypt under its own name:
     RFC3394 key wrap is `wc_AesKeyWrap()` (`--enable-aeskeywrap`), there
     is no `EVP_aes_128_wrap()`; EdDSA is `wc_ed25519_*` / `wc_ed448_*`
     (its EVP has none before 5.9); OAEP with a chosen hash is
     `wc_RsaPublicEncrypt_ex()` / `wc_RsaPrivateDecrypt_ex()` on the
     `RsaKey` at `rsa->internal`.  That key's blinding rng is only there
     once wolfSSL's own RSA apis needed it (5.9.6; 5.8 sets it at
     `RSA_new()`): without one a private operation fails with -236;
   - giving a GCM ctx its key and iv puts its tag length back to 16, so
     the tag to check goes in after them; and tags under
     `WOLFSSL_MIN_AUTH_TAG_SZ` (12) can be made but never checked;
   - a point set straight into an `EC_KEY`'s `pub_key` member does not
     reach the wolfCrypt key behind it: a public-only key made that way
     can't become an `EVP_PKEY`.  `EC_KEY_set_public_key()` does it;
   - before 5.9, with `WC_RNG_SEED_CB` (`--enable-all`) no rng can be
     seeded until `wolfSSL_Init()`: key generation and `RSA_new()` fail.
     An lws context always does that init on wolfSSL now; tests that
     passed only where `LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT` was set, or
     on 5.9.6, were showing this.  Sai's wolfSSL is such a build, so check
     wolfSSL changes on 5.8.0 with its options, not only on a newer one;
   - its own `--enable-libwebsockets` defines `OPENSSL_NO_EC`: lws then
     leaves out the server's ECDH curve setup and the ACME ECDSA CSR, but
     not `lws_genec`, which works on it.
 - **A wolfSSL api can arrive before it does what lws wants**, and a
   cmake probe for the function can't tell.
   `EVP_PKEY_new_raw_private_key()` is in 5.9.2 and 5.9.4, taking
   Ed25519 / Ed448 / X25519 / X448 keys only: `EVP_PKEY_HMAC` is refused
   until 5.9.6.  `lws_genhmac` used it wherever it was found, so on those
   every HMAC failed at init, and HKDF, the QUIC Initial keys, and the
   JOSE and COSE HMACs with it.  wolfSSL stays on `HMAC_CTX`.  Before
   using a newly found OpenSSL-compat api on wolfSSL, read what the
   oldest wolfSSL that has it does with it.
 - **Sai's wolfSSL is not the release its version says** (2027-01): it
   reports 5.9.1 and has apis the 5.9.1 release lacks
   (`wolfSSL_EVP_PKEY_new_raw_private_key`, `wolfSSL_BN_bn2binpad`), ie,
   it is wolfSSL git from between 5.9.1 and 5.9.2.  Compare the
   `Looking for` lines of a Sai wolfSSL task's cmake step with your own
   before trusting a local reproduction: the 5.9.1 tarball passes what
   fails there.
 - **JOSE / COSE / GENCRYPTO on wolfSSL** are only in the Sai config
   `wolfssl-jose-cose`; `default-wolfssl` says nothing about them.
   `api-test-gencrypto` was not built on wolfSSL at all until 2026-12.
 - **A wolfSSL without a mode** (no `--enable-aeskeywrap`, or no
   `--enable-aesgcm-stream`): `lws_genaes_create()` returns -2 for it,
   `lws_jwe_encrypt()` / `lws_jwe_auth_and_decrypt()` pass the -2 on, and
   `api-test-jose` skips the case instead of failing.  Sai's wolfSSL has
   every mode, so only a lean wolfSSL built for it shows this; it needs
   `-DLWS_ROLE_QUIC=0 -DLWS_WITH_HTTP3=0`, cmake stops a QUIC build on it.
   A test that goes on from a skipped step must stop there: the key wrap
   round trip used to decrypt the buffer the skipped encrypt never wrote.
 - **Reproducing Sai's wolfSSL build**: it is configured as
   `READMEs/README.quic.md` says, and runs the tests.  Where there are
   no autotools, wolfSSL's cmake build with `-DWOLFSSL_USER_SETTINGS=yes
   -DWOLFSSL_QUIC=yes` and a `user_settings.h` holding the defines of
   the autoconf build's `wolfssl/options.h` (less the asm ones of
   another arch) is close; install the same list as `wolfssl/options.h`.
   5.8.0 also needs `-DWOLFSSL_EXPERIMENTAL=yes -DWOLFSSL_MLKEM=yes` to
   compile its ML-KEM, and the `user_settings.h` include path in
   `CMAKE_ASM_FLAGS` as well as `CMAKE_C_FLAGS`.
   A set of defines is a wolfSSL version's: one from a newer wolfSSL
   doesn't build an older one.
   After 5.9.1 the cmake build also needs `WOLFSSL_WC_MLKEM` among the
   defines and `-DWOLFSSL_MLKEM=yes` (else it compiles the liboqs
   ML-KEM), and, with `WC_RNG_BANK_SUPPORT` among them,
   `wolfcrypt/src/rng_bank.c` added to the sources in
   `cmake/functions.cmake`: without it the library links with undefined
   symbols, and every lws function probe then fails with "requires a
   wolfSSL that also has...".  `make install` puts cmake's own
   `wolfssl/options.h` back each time.

## FreeRTOS / ESP32

Several callers on `LWS_PLAT_FREERTOS` pass a bare stack `struct lws_a`
cast to `struct lws *` for callbacks with no connection (protocol init,
broadcasts, cert load).  Anything past `wsi->a`, including `wsi->io`,
is off the end of it.  Internal protocol callbacks must switch on reason
before touching the wsi beyond `wsi->a`.  These crashes are only seen on
Sai hardware: suspect this when an esp32 crash follows "init
<vhost>.<protocol>" or a cancel.

On esp-idf, CMake try-compile probes can never link: IDF links component
libraries (mbedtls among them) into the firmware itself, outside the
probe.  A `CHECK_C_SOURCE_COMPILES` that references a function always
fails there unless `CMAKE_TRY_COMPILE_TARGET_TYPE` is `STATIC_LIBRARY`,
so the feature silently looks absent.  This is how h3 was quietly off on
every esp32 build until the mbedtls probes in `lib/tls/CMakeLists.txt`
were made compile-only.

On esp-idf v6 (gcc 15, xtensa), `uint32_t` is `unsigned long`: `%u` /
`%X` of a `uint32_t` is a `-Werror=format` failure there and nowhere on
the host matrix.  Cast to `(unsigned int)`.

ESP CI builds pass `-DLWS_WITH_HTTP3=0 -DLWS_ROLE_QUIC=0`; with h3 on,
mbedtls must carry the lws QUIC patches (see
`minimal-examples/embedded/lhp/README.md`) or configure stops.

`portYIELD_FROM_ISR()` can't be used in lws on esp-idf v6: it expands to
`traceISR_EXIT_TO_SCHEDULER()`, which FreeRTOS.h only defaults under
`ESP_PLATFORM`, not defined for lws's own sources, so it is an implicit
declaration error.  `LWS_PLAT_TIMER_START_FROM_ISR()` passes NULL for the
woken flag instead and the timer task runs at the next tick.

`LWS_WITH_DRIVERS` needs `LWS_WITH_SYS_SMD` (netdev uses SMD types
unguarded), and until `lws_settings_plat_get/set()` stopped being called
directly from netdev it could not link anywhere but esp32.  No Linux Sai
config enables it, so api-test-i2c / api-test-touch only run where someone
configures `-DLWS_WITH_DRIVERS=1`.
