# lws-api-test-sshd-userauth

Fences the F-056 security fixes in the sshd plugin's USERAUTH handling,
the G-284 / G-285 fixes in its pre-auth transport parser, G-286: the
services run only on the transport the key exchange sets up, and that each
message is parsed from exactly one packet.

Both the public key blob and the signature blob sent with a
`SSH_MSG_USERAUTH_REQUEST` are walked with attacker-chosen inner lengths;
the walks must be bounded against, and exactly consume, the outer blob, or
the RSA verify is handed pointers past the blob allocations (pre-auth
remote heap OOB read).

An sshd vhost (with runtime-generated ops) and a raw client run in one
process.  The client does a real `curve25519-sha256@libssh.org` key
exchange with the plugin's own primitives (or, in the key exchange
scenarios, the one they choose), checks the server's ed25519
signature over the exchange hash, and drives the USERAUTH states over
`chacha20-poly1305@openssh.com`:

1. with ops that accept any blob structure (a consumer without the demo's
   whole-blob byte-compare fence), a pubkey blob with a huge inner length,
   and one with an mpint length one byte too large, must each be rejected
   with `USERAUTH_FAILURE`,
2. the genuine authorized pubkey blob (so `is_pubkey_authorized` passes)
   with signature blobs that are malformed in three ways (huge inner algo
   name length; signature length one past the end of the blob; trailing
   junk so the blob is not exactly consumed) must likewise be rejected
   with `USERAUTH_FAILURE`,
3. a genuinely signed request (signed with a runtime-generated keypair
   over the plaintext the server reconstructs, which starts with the
   session id from the key exchange) must still authenticate, open a
   session channel, and have
   a 1-byte `exec` command refused with `CHANNEL_FAILURE` without reading
   past the command allocation looking for an `"scp "` prefix.  Before the
   channel is opened, two more genuinely signed requests are sent after
   the success: they are silently ignored (RFC4252 5.1), and must not leak
   their signature allocations (G-303, LSan reports them otherwise).
   The session channel is opened together with a second one in the same
   write, and each `CHANNEL_OPEN_CONFIRMATION` must carry its own
   channel's numbers.
4. finally, an encrypted `CHANNEL_OPEN` in a packet with no padding that
   ends right after the channel type, followed by the three `uint32`s that
   complete the message, unencrypted: the server must close the connection
   at the end of that packet, rather than open a channel from bytes no MAC
   covers.

Three further scenarios, each on a fresh connection, fence the pre-auth
transport parser:

5. a second `KEXINIT` while the first key exchange is in progress: the
   server must close the connection, rather than orphan its copy of the
   first one (RFC4253 7.1); that a single `KEXINIT` is accepted is shown by
   the scenarios that complete a key exchange,
6. a `DISCONNECT` with a 1000-byte description and language tag `"en"`,
   followed by an `IGNORE` in the same write: the `disconnect_reason` op
   must be called exactly once with both strings intact, and the server
   must close the connection without acting on the packet that follows,
7. after the key exchange, a `SERVICE_REQUEST` for an empty service name
   must be accepted (an empty string completes, rather than swallowing the
   following bytes), then a `DISCONNECT` with empty description and
   language tag must reach the op once and close the connection.

And three more fence G-286, each of which must close the connection
without any reply:

8. a `SERVICE_REQUEST` for `ssh-userauth` before any key exchange,
9. a `USERAUTH_REQUEST` before any key exchange (it used to be judged in
   plaintext, its signature made over an all-zero session id),
10. after the key exchange, a `USERAUTH_REQUEST` following an accepted
   `SERVICE_REQUEST` for a service other than `ssh-userauth`.

And one more checks messages with nothing to act on are skipped whole:

11. after the key exchange, `IGNORE`, `DEBUG` and `UNIMPLEMENTED`, then a
    `SERVICE_REQUEST`, all in one write: the `SERVICE_ACCEPT` must come
    back (their payloads used to be read as further message ids).

And six check the key exchange choice, each on a fresh connection:

12. `mlkem768x25519-sha256` (ML-KEM-768 + X25519), listed before
    `curve25519-sha256`, must be the one used, and the client,
    decapsulating the server's ciphertext, must reach the same keys (it
    gets a `SERVICE_ACCEPT` it can decrypt),
13. `curve25519-sha256` (RFC8731's name) must work too,
14. a client listing `curve25519-sha256@libssh.org` before
    `mlkem768x25519-sha256` must get the first: the client's order
    decides (RFC4253 7.1), not the server's preference,
15. a hybrid kex whose `KEX_ECDH_INIT` carries only a 32-byte curve25519
    key must close the connection,
16. a hybrid `C_INIT` whose ML-KEM-768 encapsulation key has a
    coefficient >= q must close the connection (FIPS 203 7.2), rather
    than be encapsulated to,
17. a client with no kex in common must be closed on its
    `KEX_ECDH_INIT`.

The test exits 0 if all the expectations held.

## Build

Requires lws built with `LWS_WITH_TLS` and `LWS_WITH_GENCRYPTO` (not
mbedTLS), client and server support.

```
cmake .. -DLWS_WITH_MINIMAL_EXAMPLES=1 && make && ctest -R sshd-userauth
```

## Usage

Commandline option|Meaning
---|---
`-p <port>`|Port to run the server-side vhost on (chosen uniquely by ctest)
`-d <level>`|Debug verbosity in decimal, eg, `-d1039`
