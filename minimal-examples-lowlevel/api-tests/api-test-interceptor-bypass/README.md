# lws-api-test-interceptor-bypass

The `bypass-paths` option of the `lws_captcha_ratelimit` and `lws-login`
interceptors: paths the interceptor lets through for anybody, without asking
them anything.  Both plugins are built into the test.

And the captcha's `bypass-cidrs` option: nets whose peers it lets through
unasked, whatever the path.

A path is matched against the request path after the gated mount's
mountpoint, where a path element starts.  Each interceptor has its own list,
so a path one excuses still meets the next interceptor in the mount's chain.

| Mount | Gated by | That excuses |
|---|---|---|
| `/cap` | the captcha | `snapshot/`, `/pub/` |
| `/login` | lws-login | `open/` |
| `/both` | the captcha, then lws-login | as above |

All three are served on two listeners, whose captchas differ only in their
nets:

| Listener | Captcha `bypass-cidrs` | Captcha `whitelist` |
|---|---|---|
| `-p` | `10.199.0.0/16`, not us | `127.0.0.0/8`, which is lws-login's option, not the captcha's |
| `--port-lan` | `127.0.0.0/8`, `::1/128`, where we connect from | - |

A third vhost, not listening, gives its captcha `2001:db8:1:2/62`, an IPv6
net without its `::`.  The captcha must refuse to start, and leave nothing of
its own behind for the steps' timers to walk into: an ASan or valgrind run
catches one that does.

Every step is one anonymous GET that also sends `x-lws-login-*` headers of
its own, claiming to be an admin.

| Step | Path | Expected |
|---|---|---|
| cap-snapshot | `/cap/repo/snapshot/repo-main.tar.gz` | the app |
| cap-first-element | `/cap/snapshot/x` | the app |
| cap-leading-slash | `/cap/pub/x` | the app |
| cap-unlisted | `/cap/repo/tree/x` | the challenge page |
| cap-mid-element | `/cap/repo/mysnapshot/x` | the challenge page |
| cap-no-slash | `/cap/repo/snapshot` | the challenge page |
| cap-urlarg | `/cap/repo/log?h=snapshot/x` | the challenge page |
| cap-mountpoint | `/cap/x` | the challenge page |
| login-open | `/login/repo/open/x` | the app, told the visitor is anonymous, without the client's claims |
| login-snapshot | `/login/repo/snapshot/x` | lws-login's redirect to log in |
| login-unlisted | `/login/repo/tree/x` | lws-login's redirect to log in |
| both-snapshot | `/both/repo/snapshot/x` | lws-login's redirect: the captcha excused it, lws-login did not |
| both-open | `/both/repo/open/x` | the challenge page |
| lan-cap | `/cap/repo/tree/x`, to `--port-lan` | the app |
| lan-login | `/login/repo/tree/x`, to `--port-lan` | lws-login's redirect: its nets are its own |
| lan-both | `/both/repo/tree/x`, to `--port-lan` | lws-login's redirect: the captcha excused it, lws-login did not |
| lan-both-open | `/both/repo/open/x`, to `--port-lan` | the app, told the visitor is anonymous: both excused it |

## build

```
 $ cmake . && make
```

## usage

```
$ ./lws-api-test-interceptor-bypass -p 7681 --port-lan 7682 --assets ../plugins/protocol_lws_captcha_ratelimit/captcha-assets
...
[2026/12/08 09:16:08:5857] U: Completed: OK
```
