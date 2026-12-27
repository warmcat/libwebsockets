/*
 * libwebsockets ACME client protocol plugin
 *
 * Copyright (C) 2010 - 2022 Andy Green <andy@warmcat.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 *
 *  This implementation follows draft 7 of the IETF standard, and falls back
 *  to whatever differences exist for Boulder's tls-sni-01 challenge.
 *  tls-sni-02 is also supported.
 */

/*
 * Private to the ACME client plugin, and to api-test-acme-json, which
 * checks its parsing of the ACME server's JSON (see acme-json.c) against
 * canned responses, and api-test-acme-renew, which checks the per-cert
 * renewal decisions and backoff (see acme-renew.c)
 */

#if !defined(__LWS_PRIVATE_ACME_CLIENT_H__)
#define __LWS_PRIVATE_ACME_CLIENT_H__

#include "lws-acme-client.h"

typedef enum {
	ACME_STATE_DIRECTORY,	/* get the directory JSON using GET + parse */
	ACME_STATE_NEW_NONCE,	/* get the replay nonce */
	ACME_STATE_NEW_ACCOUNT,	/* register a new RSA key + email combo */
	ACME_STATE_NEW_ORDER,	/* start the process to request a cert */
	ACME_STATE_AUTHZ,	/* */
	ACME_STATE_START_CHALL, /* notify server ready for one challenge */
	ACME_STATE_POLLING,	/* he should be trying our challenge */
	ACME_STATE_POLLING_CSR, /* sent CSR, checking result */
	ACME_STATE_DOWNLOAD_CERT,
	ACME_STATE_CHALL_REASON, /* challenge failed, fetching the CA's reason */

	ACME_STATE_FINISHED
} lws_acme_state;

/*
 * The root daemon answers each request on the IPC stream with one JSON line,
 * {"req":"<the request's name>","status":"ok"|"error",...}\n, but a read can
 * carry several lines or part of one, and it also sends every client lines
 * that answer nothing we asked (eg, "cert_status").  A refusal before it
 * knew what we asked for (eg, authentication failed) has no "req".
 */

typedef enum {
	ACME_IPC_LINE_UNRELATED,	/* not an answer to a request of ours */
	ACME_IPC_LINE_SAVE,		/* answers one of our save-type requests */
	ACME_IPC_LINE_VALIDITY,		/* answers get_cert_validity */
	ACME_IPC_LINE_AUTH_KEY,		/* answers get_auth_key */
	ACME_IPC_LINE_CSR,		/* answers get_csr */
	ACME_IPC_LINE_REFUSED,		/* refuses a request of ours, unknown which */
} acme_ipc_line_t;

struct acme_ipc_reply {
	acme_ipc_line_t		type;
	int			days_left;	/* VALIDITY */
	int			total_days;	/* VALIDITY */
	unsigned int		ok:1;		/* "status":"ok" */
	unsigned int		stores_cert:1;	/* SAVE the acquisition needs */
	/*
	 * VALIDITY, of a cert whose key its client holds: a CSR from the
	 * client is waiting to be issued, and somebody asked for the cert to
	 * be reissued, which the client is told when it next asks
	 */
	unsigned int		csr_waiting:1;
	unsigned int		renew:1;
	/*
	 * SAVE, of csr_issued: the cert is stored, but the CSR waiting by
	 * then was another one, which stays waiting
	 */
	unsigned int		superseded:1;
};

/*
 * reassembles the daemon's lines across reads: room for the longest we take,
 * get_auth_key's answer carrying an RSA-4096 account key's private JWK
 */
struct acme_ipc_rx {
	char			buf[8192];
	size_t			len;	/* sizeof(buf): overlong line, dropped */
};

typedef int (*acme_ipc_line_cb_t)(void *opaque, const char *line, size_t len);

/*
 * The issued cert the CA answers the certificate url with is the leaf
 * followed by the chain up to the root it wants presented, several KiB of
 * PEM that arrives in as many http reads as it likes.  It is collected on the
 * heap as it comes, since no fixed buffer in the connection is a sensible
 * size for it (a 4KiB one silently truncated Let's Encrypt's chains), and it
 * is bounded so a hostile CA cannot drive the allocation.  The bound also
 * keeps the fullchain, after JSON escaping, inside one line of the root
 * daemon's IPC (MONITOR_IPC_BUF_SIZE, 64KiB); no real chain comes near it.
 */
#define ACME_CERT_CHAIN_MAX (32 * 1024)

struct acme_cert_rx {
	char			*pem;	/* NUL-terminated after every append */
	size_t			len;
	size_t			alloc;
};

struct acme_connection {
	char buf[4096];
	char replay_nonce[64];
	char chall_token[64];
	char chall_type[16];	/* the challenge authz picked, eg, "dns-01" */
	char challenge_uri[256];
	char detail[256];
	char status[16];
	char key_auth[256];
	char urls[6][256]; /* directory contents */
	char active_url[256];
	char authz_url[256];
	char order_url[256];
	char finalize_url[256];
	char cert_url[256];
	char acct_id[256];
	char *kid;
	lws_acme_state state;
	struct lws_client_connect_info i;
	struct lejp_ctx jctx;
	struct lws_vhost *vhost;

	struct lws *cwsi;

	const char *real_vh_name;
	const char *real_vh_iface;

	char *alloc_privkey_pem;

	/*
	 * A cert whose key its client holds: the client's CSR, base64url, which
	 * the finalize sends as it is.  There is no key of ours then.
	 */
	char *csr;

	struct acme_cert_rx crx;	/* the issued cert + chain, as PEM */

	char *dest;
	int pos;
	int len;
	int resp;

	int real_vh_port;
	int goes_around;

	size_t len_privkey_pem;

	unsigned int yes;
	unsigned int use:1;
	unsigned int is_sni_02:1;
	unsigned int saves_awaited:1;	/* cert fetched, waiting on IPC saves */
	time_t not_after;		/* of the cert the CA issued, or 0 */
	unsigned int save_refused:1;	/* the daemon refused to store cert / key */
	unsigned int csr_marked:1;	/* the daemon was told the CSR is issued */
	unsigned int csr_superseded:1;	/* ...and another was waiting by then */
};

struct per_vhost_data__lws_acme_client {
	struct lws_context *context;
	struct lws_vhost *vhost;
	const struct lws_protocols *protocol;
	const struct lws_acme_challenge_ops *ops;
	void *challenge_priv;

	/*
	 * the vhd is allocated for every vhost using the plugin.
	 * But ac is only allocated when we are doing the server auth.
	 */
	struct acme_connection *ac;

	struct lws_jwk jwk;
	char *dns_base_dir;

	/*
	 * State owned by the temporary http-01 challenge vhost.
	 *
	 * lws_vhost_destroy() is asynchronous while wsi are still bound, so the
	 * temp vhost (and the mount matching that walks its mount list) can
	 * outlive the acquisition that created it.  Everything the temp vhost
	 * points at must therefore live here in the vhd, which lasts as long as
	 * the parent vhost, and not in the ac we free at the end of each
	 * attempt
	 */
	struct lws_context_creation_info chall_ci;
	struct lws_http_mount chall_mount;
	char chall_mountpoint[256];
	char chall_key_auth[256];

	lws_dll2_owner_t cert_configs;
    struct lws_acme_cert_config *active_cert;
    lws_sorted_usec_list_t sul_aging;
    lws_sorted_usec_list_t sul_acquisition;
    lws_sorted_usec_list_t sul_watchdog;

	int count_live_pss;
	char *dest;
	int pos;
	int len;
	#if !defined(LWS_WITH_ESP32)
	/* removed persistent fd_updated_cert/key handles since they are opened dynamically per cert */
	/* we allocate memory here because we drop root too early */
#endif
	const char *uds_path;
	const char *ipc_uds_path;	/* what vhd->ipc connects to */
	struct lws_async_ipc *ipc;
	struct acme_ipc_rx ipc_rx;
	/* reply timeout, and the deferred handling of an IPC failure */
	lws_sorted_usec_list_t sul_ipc;
	/*
	 * Save-type requests on the current IPC connection still waiting for
	 * their answer line.  An aging validity request is outstanding while
	 * aging_current_cert is set, and the acquisition's get_auth_key while
	 * ipc_key_pending is, or its get_csr while ipc_csr_pending is.  All go
	 * when the connection does.
	 */
	int ipc_pending_saves;
	char ipc_key_pending;
	char ipc_csr_pending;
	char ipc_failing;

	struct lws_dll2 *aging_current_cert;
	int aging_is_production;
	char aging_global_email[128];
	char aging_global_profile[128];
	struct lws_acme_cert_aging_args aging_caa;
#if defined(LWS_WITH_SYS_SMD)
	struct lws_smd_peer *smd_peer;
	/* forced reissues waiting for the next evaluation to start */
	lws_dll2_owner_t forced;
#endif
};

/*
 * Parsers for the ACME server's JSON responses, see acme-json.c.  The
 * directory and authz parsers take the vhd as their lejp user, the order
 * and challenge ones the acme_connection
 */

/* indexes into acme_jdir_tok[], and so into acme_connection.urls[] */
enum enum_jdir_tok {
	JAD_KEY_CHANGE_URL,
	JAD_TOS_URL,
	JAD_NEW_ACCOUNT_URL,
	JAD_NEW_NONCE_URL,
	JAD_NEW_ORDER_URL,
	JAD_REVOKE_CERT_URL,
};

extern const char * const acme_jdir_tok[6];
extern const char * const acme_jorder_tok[7];
extern const char * const acme_jauthz_tok[9];
extern const char * const acme_jchac_tok[5];

signed char
acme_cb_dir(struct lejp_ctx *ctx, char reason);
signed char
acme_cb_order(struct lejp_ctx *ctx, char reason);
signed char
acme_cb_authz(struct lejp_ctx *ctx, char reason);
signed char
acme_cb_chac(struct lejp_ctx *ctx, char reason);

/*
 * Feed bytes read from the root daemon's IPC stream: cb is called with each
 * complete line, NUL-terminated, without its '\n'.  Stops and returns 1 if
 * cb returns nonzero, else returns 0.
 */
int
acme_ipc_rx(struct acme_ipc_rx *rx, const char *in, size_t len,
	    acme_ipc_line_cb_t cb, void *opaque);

void
acme_ipc_classify(const char *line, size_t len, struct acme_ipc_reply *r);

/*
 * The account key from the daemon's ok answer to get_auth_key, whose "jwk" is
 * the base64url of its private JWK, into jwk.  Returns 0 if it was imported.
 */
#define ACME_IPC_AUTH_KEY_B64_MAX	7168

int
acme_ipc_auth_key_import(const char *line, size_t len, struct lws_jwk *jwk);

/*
 * A CSR from the client that holds a cert's key reaches us as the base64url
 * of its DER, which is how the CA's finalize takes it.  The most we carry is
 * what still fits in the finalize's JWS with the largest keys the CA issues
 * for (an RSA-4096 CSR is about 1600 chars); the cert distribution server and
 * the root daemon refuse anything bigger before it gets here.
 */
#define ACME_CSR_B64_MAX		2048

/* nonzero if the len chars at csr can be a CSR as base64url */
int
acme_csr_valid(const char *csr, size_t len);

/*
 * The waiting CSR from the daemon's ok answer to get_csr, as a NUL-terminated
 * heap copy the caller frees, or NULL if the answer doesn't hold a usable one.
 */
char *
acme_ipc_csr_dup(const char *line, size_t len);

/*
 * A cert whose key its client holds can only be reissued early, ie, with
 * more than a quarter of its life left and without anybody forcing it, once
 * it is this old.  A client that lost its key needs a new cert straight away,
 * but one that kept asking would use up the CA's allowance of identical certs
 * (Let's Encrypt: 5 in 7 days), which the renewals come out of too.
 */
#define ACME_CLIENT_KEY_EARLY_MIN_AGE_DAYS	2

/*
 * Append len bytes of the cert body as it arrives.  Returns 1 if the body
 * would exceed ACME_CERT_CHAIN_MAX, or on OOM; what was collected before is
 * kept intact either way.
 */
int
acme_cert_rx_append(struct acme_cert_rx *crx, const void *in, size_t len);

/*
 * The length of the first PEM cert in the collected body, the leaf, including
 * its END line; 0 if there is no complete cert in it.
 */
size_t
acme_cert_leaf_len(const struct acme_cert_rx *crx);

void
acme_cert_rx_free(struct acme_cert_rx *crx);

/*
 * Whether a cert is renewed on this evaluation, from the root daemon's answer
 * about its validity, and keeping its backoff after failures, see
 * acme-renew.c
 */

typedef enum {
	ACME_RENEW_NOT_DUE,	/* enough of its life is left */
	ACME_RENEW_BACKOFF,	/* due, but an acquisition for it failed recently */
	ACME_RENEW_DUE,
} acme_renew_t;

acme_renew_t
acme_renew_verdict(const struct lws_acme_cert_config *cfg,
		   const struct acme_ipc_reply *r, lws_usec_t now);

/* an acquisition for cfg failed: returns how long it now backs off */
lws_usec_t
acme_renew_failed(struct lws_acme_cert_config *cfg, lws_usec_t now);

/* an acquisition for cfg succeeded: its backoff is over */
void
acme_renew_succeeded(struct lws_acme_cert_config *cfg);

/*
 * The certs we manage, from the conf.d files the dnssec monitor keeps, see
 * acme-configs.c
 */

/* the zone whose domains/<zone> directory the cert's config was found in */
const char *
acme_cert_zone(const struct lws_acme_cert_config *cfg);

/* nonzero if p is a plausible hostname, or a wildcard one */
int
acme_valid_hostname(const char *p);

/*
 * Point the cert and key paths at where the root daemon keeps them for the
 * env_dir, "production" or "staging".  Returns 1 if they couldn't be set.
 */
int
acme_cert_set_paths(const char *base_dir, struct lws_acme_cert_config *cfg,
		    const char *env_dir);

/*
 * The -latest-fullchain.crt next to the leaf -latest.crt cert_path, which is
 * the one vhosts serve, since it carries the intermediates.  Returns 1 if
 * cert_path is not a -latest.crt, or the result doesn't fit in len.
 */
int
acme_cert_fullchain_path(const char *cert_path, char *buf, size_t len);

struct acme_sync {
	lws_dll2_owner_t	*owner;		/* of lws_acme_cert_config */
	const char		*base_dir;	/* has domains/<zone>/conf.d */
	const char		*zone;		/* only this zone, or NULL: all */

	/*
	 * Nonzero if nothing is holding a pointer to any of them, so ones
	 * that went or changed may be freed.  Otherwise new ones are added,
	 * and the rest wait for a sync that may free them.
	 */
	char			may_free;

	/* results */
	int			added;		/* new or reloaded */
	int			removed;
	char			listed;		/* we could see what's there */
};

/*
 * Bring the configs in s->owner up to date with the conf.d files.  A config
 * that is still there keeps its state, even if its file changed.
 */
void
acme_configs_sync(struct acme_sync *s);

/* the config for the cert cn in zone, or NULL */
struct lws_acme_cert_config *
acme_configs_find(lws_dll2_owner_t *owner, const char *zone, const char *cn);

/* unlist and free one */
void
acme_config_free(struct lws_acme_cert_config *cfg);

void
acme_configs_free_all(lws_dll2_owner_t *owner);

/*
 * dns-01: the name the challenge for a cert called cn is about, into name,
 * see acme-dns-name.c.  That's cn without any leading "*." or trailing ".",
 * and it must be zone, the zone whose directory holds the cert, or in it.
 * Returns 0 if so and it fitted in len.
 */
int
acme_dns01_name(const char *zone, const char *cn, char *name, size_t len);

#if defined(LWS_WITH_SYS_ASYNC_DNS) && defined(LWS_WITH_AUTHORITATIVE_DNS)

/*
 * dns-01: waiting for the authoritative servers to serve the challenge, see
 * acme-dns-wait.c
 */

#define ACME_DNS_MAX_NS			8
#define ACME_DNS_WAIT_MAX_SERVERS	(ACME_DNS_MAX_NS * 4)

/* a name server of the zone, with any addresses the zone gives it */
struct acme_dns_ns {
	char			host[256];
	lws_sockaddr46		glue[4];
	int			glue_count;
};

/* one address of a name server */
struct acme_dns_server {
	char			ns[256];
	lws_sockaddr46		sa46;
};

/*
 * The apex NS records of the zone text, into at most max entries of ns, with
 * any A / AAAA the zone has for them.  Returns how many, or -1 if the zone
 * doesn't parse.
 */
int
acme_dns_zone_ns(const char *zone, size_t len, const char *domain,
		 struct acme_dns_ns *ns, int max);

/* is value one of the strings in this TXT RDATA? */
int
acme_dns_txt_has(const uint8_t *rdata, size_t len, const char *value);

/*
 * ok is 1 if every name server serves the TXT, else 0 with why naming the
 * ones that didn't.  The wait is freed after this returns, so the handle
 * must be forgotten here.
 */
typedef void (*acme_dns_wait_cb_t)(void *opaque, int ok, const char *why);

struct acme_dns_wait;

/*
 * Ask every server directly, every interval, for TXT qname until each name
 * server serves value, or timeout passes, then call back.  NULL if it could
 * not start, when cb is not called.
 */
struct acme_dns_wait *
acme_dns_wait_start(struct lws_context *cx, const char *qname,
		    const char *value, const struct acme_dns_server *servers,
		    int count, lws_usec_t timeout, lws_usec_t interval,
		    acme_dns_wait_cb_t cb, void *opaque);

/* stop waiting without calling back */
void
acme_dns_wait_destroy(struct acme_dns_wait **pw);

#endif

#endif
