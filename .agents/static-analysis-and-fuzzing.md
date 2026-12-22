# Static analysis and fuzzing

The maintainer keeps the Coverity, CodeQL and SonarCloud dashboards clean,
fixing even test-side false positives in code where that is reasonable.
One commit per issue, with the checker's id in the message (eg
"Coverity CID n").  Dispositions are: fix it, mark it false-positive with
a reason (not for Coverity, see below), or a documented rule ignore.
Never a silent accept.

## Coverity

 - Don't settle for marking a Coverity false positive: users run lws
   through Coverity too, and a triage mark only exists in the
   maintainer's project, so they still see it as a real defect.  Change
   the code so it isn't flagged, or hide what Coverity misreads behind
   `#if defined(__COVERITY__)` (there's precedent in `lib/`), keeping the
   Coverity-only form equal in meaning so the rest still gets analysed.
 - **Taint follows arithmetic.**  After
   `if (o > len) fail; len -= o; memmove(buf, buf + o, len)` the length is
   still flagged, because `len -= o` re-taints it.  What passes: compute
   `rest = len - o`, bound `rest` itself (`if (rest > BUF_MAX - o) fail`),
   memmove `rest`, store it back.
 - A library return built from an unbounded int sum stays "might have
   overflowed" in callers even after the caller's range check, and
   bounding the sum inside the library didn't clear it.  What cleared it
   was not indexing by the return at all (eg `strlen()` the NUL-terminated
   copy).
 - Bitwise-ORing narrow unsigned fields together (`!(a[0] | a[1] | a[2])`)
   trips the "byte_swapping" heuristic: Coverity takes them as assembled
   wire bytes and TAINTED_SCALAR follows them everywhere after.  Test them
   with `!a[0] && !a[1] ...` instead.
 - Casting a `void *` to a struct pointer is a taint source by itself
   ("tainted_data_downcast").  When the `void *` came from an allocator
   Coverity sees returning an offset into a header it keeps
   ("identity_transfer", eg `lwsac_use()`), the taint goes back to the
   header, and the allocator's next use of its offset is flagged.
   Growable tables written from parsed data are better on the heap with
   `lws_realloc()` than in an lwsac.
 - The top level of a trail doesn't show where the taint starts when it
   starts in a callee: expand the callee's "[show details]" step before
   guessing at the source.
 - `lws_snprintf()` returns the whole size on truncation, so `p + m` can
   be one past the end; check `m >= size - 1` before using it.
 - An `if (ptr)` guard on a pointer that cannot be NULL makes FORWARD_NULL
   flag every later unguarded use.  Refuse NULL up front instead.
 - INTEGER_OVERFLOW fires when a known-constant seed is shifted or
   multiplied past 32 bits; mask off what a left shift would discard
   (`(r & 0x7ffff) << 13`).
 - `n = f(); (void)n;` satisfies gcc's `warn_unused_result` but not
   Coverity's CHECKED_RETURN, which wants the value to reach control flow:
   `if (f()) lwsl_info(...);`.  `(void)f()` does not suppress
   `warn_unused_result` in gcc at all.
 - Fixes made without the numbered event trail miss CIDs.  Get the trail
   before fixing.
 - One CID can cover several copies of the same code ("(#3 of 3)" in the
   trail), and the report shows only one.  Grep for the pattern's clones
   and fix them all together, or the CID stays open.

## CodeQL

It can be run locally with the CodeQL CLI bundle:

 - The C database must be built by tracing a clean build matching
   `.github/workflows/codeql.yml` (plain default cmake), then analysed
   with `cpp-security-and-quality.qls`.  The CLI does not read the action
   config: apply the `query-filters` excludes from `.github/codeql.yml`
   yourself when summarising.
 - In-source `lgtm[...]` suppressions only show if you run
   `AlertSuppression.ql` alongside.
 - JavaScript scans need no node as long as build directories (and any
   in-source `**/CMakeFiles/**` from a stray in-source configure) are in
   `paths-ignore`; otherwise CMake's `compiler_depend.ts` files trigger the
   TypeScript extractor.
 - For `js/xss` and client-side redirect alerts, the sanitizers CodeQL
   recognises are an inline `startsWith` / `indexOf(...) === 0` guard
   dominating the sink, or concatenating after `window.location.origin`.
   A helper returning the validated string is invisible to it.
 - `cpp/inconsistent-null-check` is cleared by making a never-NULL helper
   return void, not by adding checks.  Dropping a NULL guard before
   `free()` can produce `cpp/use-after-free` on free-then-reassign.
 - Re-run the suite after a batch of fixes rather than guessing what its
   heuristics accept.

## SonarCloud

 - Autoscan analyses the GitHub mirror, which can lag the canonical tree.
   Before triaging, compare the analysed revision with the fix commits:
   reported issues may already be fixed.
 - Automatic analysis does **not** read `sonar-project.properties`; that
   file is the versioned record, pushed into the project settings by
   `scripts/sonar-push-settings.py`.
 - Analyses have reopened issues against unchanged source, quoting
   pre-fix code, and evaluated the preprocessor differently between runs.
   Check the issue changelog (CLOSED → OPEN with no source change) before
   re-fixing anything.
 - Its C findings can be reproduced locally with clang, to check a fix
   before the next analysis.  S3519 is the clang analyzer's
   `security.ArrayBound` (same path notes): `clang-21 --analyze -Xclang
   -analyzer-output=text -Xclang -analyzer-checker=security.ArrayBound`
   with the file's flags from a build's `compile_commands.json`.  S5281 is
   `-Wformat-nonliteral`; a printf-like wrapper is cleared by `LWS_FORMAT(n)`
   on its prototype.
 - S3519 "tainted index" (read()/recv() counts used as an index) only
   reproduces with `-analyzer-checker=optin.taint.GenericTaint` added.
   Bounding each `n` against the space asked for, or refusing a zero
   `len`, did not clear `buf[got] = '\0'` after a read loop; zeroing the
   buffer up front and reading into `len - 1` of it, so nothing is ever
   indexed by the count, did.  clang 22 here does not reproduce S5281 on a
   format picked from a `static const char * const` table; literal formats
   per case clear it.
 - S3519 "negative offset" on `container_of(&x->member)` round trips is
   fixed by a helper that takes the containing struct.  S2612 on test
   files: create with owner-only modes.  The api-test `mkdtemp` convention
   is marked `// NOSONAR`.

## Fuzzing

Harnesses live in `fuzz/fuzz-<name>/` and run via `fuzz/run.sh`.
Committed regression inputs live in `fuzz/fuzz-<name>/seeds/` and run as
ctests (`ctest -R fuzz-`); a crash artifact becomes a regression test by
copying it there as `regress-*`.

 - Replay one input with `LWS_FUZZ_VERBOSE=1 ./bin/fuzz-x <file>`.
 - Rule out harness bugs (wrong buffer sizes) first: symbolize the ASan
   offsets (`addr2line -f -C -e bin/fuzz-x` if there is no
   llvm-symbolizer) and confirm the mechanism by reading.
 - clang 21's UBSan no longer reports `NULL + 0` (or `NULL - 0`) in C,
   but the sai fuzz builders' clang does ("applying zero offset to null
   pointer").  Such a finding won't replay on a clang 21 build: confirm it
   by reading.  `lws_container_of()` on an empty list's NULL head is the
   usual source, whenever the member is first in its struct.
 - LSan leaks seen mid-campaign but not on single-file replay are usually
   state carried between inputs: replay the whole corpus dir with
   `-runs=0` (all seeds run in one process).
 - The evil-peer vhost is named "fuzz" to match the preludes'
   `Host: fuzz`.
 - The `srv-`/`cli-` targets (`fuzz/sansio-peer.h`) own the transport and
   the clock, which is what reaches lifetime bugs: the first 17s of
   `fuzz-cli-h2` found a UAF, a peer frame refused at its header after a
   GOAWAY was still parsed with `h2n->swsi` as the network wsi.  Their
   seeds must be real exchanges (check with `LWS_FUZZ_VERBOSE=1`, which
   also hexdumps lws' tx); one rejected at its first frame is coverage
   wasted.  The h2 seeds' frames come from the harness op (`sansio-h2.h`),
   so their stream ids are always odd: a raw RX op is how to send an even
   one.
 - `fuzz-quic` drives a QUIC server through a transport on its udp
   listener, made per input with `lws_create_adopt_udp(..., "quic", ...)`:
   every child connection's datagrams go through the listener
   (`lws_wsi_socket_owner()`).  Its client Initials are sealed with the
   keys of the client's *first* DCID even once they go to the server's
   SCID (RFC 9001 5.2); getting that wrong shows as "GCM tag check
   failed" in a verbose replay.  Its ClientHello seeds come from
   `fuzz/fuzz-quic/gen-seeds.py`, and the vhost uses a P-256 cert so a
   handshake per input stays cheap.  Past Initial it gets the secrets and
   the server's handshake bytes from `lws_quic_set_taps()`
   (fuzzing and fault injection builds only) and makes the client Finished itself.
   gnutls installs the server's client-1-RTT read key only once it has
   the Finished, so no valid 1-RTT can come before it.  Key updates move
   the AEAD key and iv, never the hp key: `lws_quic_seal_packet()` takes
   the handshake's secret and a key-update count for that reason.  A WT
   CONNECT needs `wt-available-protocols` naming a protocol whose pvo says
   "webtransport", unless the vhost's default protocol does.
 - libFuzzer times units by the clock: a process stopped for 12s wrote a
   `slow-unit-*` for an input that replays in 46ms.  `run.sh` replays each
   one by itself and keeps only those slow again.  A target whose executed
   units equal its corpus size, with no new units, spent its whole time
   replaying the corpus: the slow unit came from the shared pool, not from
   mutation.
 - A crash seed must not go in `seeds/` until it's fixed: the
   `fuzz-*-smoke` ctests run every seed.
 - Each target added to `run.sh` thins the others' share of a timed
   campaign; weigh that before adding one.
 - Unminimized corpora silently starve the campaign: each run replays the
   whole corpus first, and the pool reached 128k inputs for one target
   with nothing ever found.  `run.sh` now minimizes on growth; check the
   corpus sizes in the pool before concluding the targets are exhausted.
 - libFuzzer `-merge=1 -merge_control_file=f` stopped while copying out
   what it keeps leaves `f` saying it's complete: rerunning prints
   "MERGE-OUTER: nothing to do", copies nothing and exits 0.  Never take a
   merge's exit code as meaning its output dir is the corpus to keep.
 - The hl / md harnesses compare a one-shot reference pass with a
   fragmented, sink-deferring stress pass; `LWS_FUZZ_VERBOSE=1` prints the
   first divergence, `LWS_FUZZ_TRACE=1` dumps the stress pass.  Both
   parsers' OK return can leave input unconsumed (a held decision byte):
   callers loop while progress is made.  Any new hl content state must
   keep the restartability model (content runs emitted only between
   units, state snapshotted and restored on deferral) or the oracle flags
   it.

## Known external noise under ASan

 - Plugin-enabled contexts dlopen every protocol plugin in the plugin
   dirs; a plugin pulling in libgomp (eg via libavcodec) leaves a small
   "unknown module" leak per context that is not lws.  Identify such
   leaks with `LD_DEBUG=files` and match the PC against the link map.
 - libuv event-lib plugins can trip ASan's ODR check in fixture ctests;
   `ASAN_OPTIONS=detect_odr_violation=0`.
