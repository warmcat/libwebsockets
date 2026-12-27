#include <libwebsockets.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>

struct vhd_cert_dist_server {
	struct lws_context                  *cx;
	struct lws_vhost                    *vh;
	const struct lws_protocols          *protocol;
	char                                pki_root[256];
	struct lws_dll2_owner               connections;
#if defined(LWS_WITH_DIR)
	struct lws_dll2_owner               watches; /* struct cds_watch */
#endif

	char                                vh_name[128];

	char                                secret[129];
	struct lws_stub_manager             *stub_mgr;
};

/*
 * Stub child only: what the plugin init (cert_dist_server_init()) was handed
 * by the parent on stdin, the secret and our pki_root.  Requests arrive on
 * the UDS listener vhost, where no vhost instantiates us, so they find their
 * config through this.
 */
static struct vhd_cert_dist_server *cds_stub;

/*
 * The parent hands its stub {"pki_root":"..."} as the stub extra payload.
 * Room for the field JSON-escaped at the worst case of 6 chars per input
 * char, and the rest of the object
 */
#define CDS_PAYLOAD_MAX \
	(sizeof(((struct vhd_cert_dist_server *)0)->pki_root) * 6 + 32)

static const char * const cds_payload_paths[] = {
	"pki_root",
};

struct cds_payload_parse {
	struct vhd_cert_dist_server	*v;
	size_t				len; /* of the string being collected */
};

static signed char
cds_payload_cb(struct lejp_ctx *ctx, char reason)
{
	struct cds_payload_parse *pp = (struct cds_payload_parse *)ctx->user;

	if (!ctx->path_match)
		return 0;

	switch (reason) {
	case LEJPCB_VAL_STR_START:
		pp->len = 0;
		pp->v->pki_root[0] = '\0';
		return 0;

	case LEJPCB_VAL_STR_CHUNK:
	case LEJPCB_VAL_STR_END:
		/* a value we cannot hold whole is refused, not truncated */
		if (pp->len + ctx->npos >= sizeof(pp->v->pki_root))
			return -1;
		memcpy(pp->v->pki_root + pp->len, ctx->buf, ctx->npos);
		pp->len += ctx->npos;
		pp->v->pki_root[pp->len] = '\0';
		return 0;

	default:
		/* anything but a string there is not from our parent */
		if (reason & LEJP_FLAG_CB_IS_VALUE)
			return -1;
		return 0;
	}
}

struct pss_cert_dist_server {
	struct lws_dll2                     list;
	struct lws                          *wsi;
	char                                subdomain[128];
	char                                domain[128];
	int                                 established;
	int                                 needs_cert_update;

	lws_stub_req_h                      stub_req;
	char                                *uds_tx;
	int                                 uds_tx_len;
	int                                 uds_tx_pos;

	char                                *uds_rx;
	int                                 uds_rx_len;
	int                                 uds_rx_pos;
	char                                hash[65];

	char                                *peer; /* client cert DER, hex */

	/*
	 * A client that holds its cert's private key sends its CSR: the last
	 * one it sent on this link, and whether the ACME client was told that
	 * it is waiting
	 */
	char                                *csr;
	char                                csr_told;
	/* the start of the stub's answer, for what it says about the CSR */
	char                                head[256];
	size_t                              head_len;
};

/* a client cert bigger than this is not one we issued */
#define CDS_DER_MAX 4096

/*
 * The client cert CN ends up as a path component under the pki root, and
 * inside the JSON we hand to the privileged stub.  Only accept something
 * that can be a hostname, so it can neither escape the pki root nor break
 * out of its JSON string.
 */

static int
cert_dist_valid_name(const char *s, size_t max)
{
	size_t n = strlen(s);
	const char *p;

	if (!n || n >= max)
		return 0;

	if (*s == '.' || *s == '-' || s[n - 1] == '.' || s[n - 1] == '-')
		return 0;

	for (p = s; *p; p++) {
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		      (*p >= '0' && *p <= '9') || *p == '.' || *p == '-'))
			return 0;
		if (*p == '.' && p[1] == '.')
			return 0;
	}

	return 1;
}

/*
 * A distribution client is provisioned for one name, and is only ever given
 * the cert and key for that name.  The name is a hostname, or a domain's
 * wildcard, spelled the way the acme client files it, "_.<domain>".  The
 * wildcard's key is good for every name one label under <domain>, so it only
 * goes to a client that was provisioned for the wildcard itself, never to
 * one provisioned for a single name that happens to have no cert of its own.
 */

static int
cert_dist_is_wildcard(const char *s)
{
	return s[0] == '_' && s[1] == '.';
}

static int
cert_dist_valid_dist_name(const char *s, size_t max)
{
	if (cert_dist_is_wildcard(s)) {
		if (max <= 2)
			return 0;
		/* what follows the "_." is the domain, a plain hostname */
		s += 2;
		max -= 2;
	}

	return cert_dist_valid_name(s, max);
}

/*
 * The cert hash is a SHA-1 in hex: anything else cannot match and has no
 * business being interpolated into the stub request JSON
 */

static int
cert_dist_valid_hash(const char *s, size_t len)
{
	size_t n;

	if (!len || len > 40)
		return 0;

	for (n = 0; n < len; n++)
		if (!((s[n] >= '0' && s[n] <= '9') ||
		      (s[n] >= 'a' && s[n] <= 'f') ||
		      (s[n] >= 'A' && s[n] <= 'F')))
			return 0;

	return 1;
}

/*
 * A client that holds its cert's private key sends us its CSR, as the
 * base64url of its DER, the way it goes on to the CA.  It is carried in JSON
 * and filed under the pki root as it is, so it is only ever those characters,
 * and no more of them than the ACME client can send on (its
 * ACME_CSR_B64_MAX): enough for an RSA 4096 or EC key.
 */
#define CDS_CSR_MAX 2048

static int
cert_dist_valid_csr(const char *s, size_t len)
{
	size_t n;

	if (!len || len > CDS_CSR_MAX)
		return 0;

	for (n = 0; n < len; n++)
		if (!((s[n] >= 'A' && s[n] <= 'Z') ||
		      (s[n] >= 'a' && s[n] <= 'z') ||
		      (s[n] >= '0' && s[n] <= '9') ||
		      s[n] == '-' || s[n] == '_'))
			return 0;

	return 1;
}

/* --- STUB SERVER IMPLEMENTATION --- */

/* a cert chain or key bigger than this is not one we issued */
#define CDS_PEM_MAX (64 * 1024)

static char *
read_pem_file(const char *path)
{
	struct stat st;
	char *buf = NULL;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return NULL;

	if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 &&
	    st.st_size <= CDS_PEM_MAX) {
		buf = malloc((size_t)st.st_size + 1);
		if (buf) {
			if (read(fd, buf, (size_t)st.st_size) == (ssize_t)st.st_size)
				buf[st.st_size] = '\0';
			else {
				free(buf);
				buf = NULL;
			}
		}
	}
	close(fd);

	return buf;
}

#if defined(LWS_WITH_JOSE)
/*
 * 0 if key is the private key of the first cert in the chain.  The acme
 * client renews by moving the cert and key symlinks one after the other, so
 * for a moment the pair can be the new key with the old cert: a client given
 * that could not use it.
 */

static int
cds_pair_matches(struct lws_context *cx, const char *chain, const char *key)
{
	struct lws_x509_cert *x = NULL;
	size_t kl = strlen(key) + 1;
	struct lws_jwk jwk;
	char *k;
	int ret = 1;

	memset(&jwk, 0, sizeof(jwk));

	/* the key copy is zeroed by lws_x509_jwk_privkey_pem() */
	k = malloc(kl);
	if (!k)
		return 1;
	memcpy(k, key, kl);

	if (lws_x509_create(&x))
		goto bail;

	if (!lws_x509_parse_from_pem(x, chain, strlen(chain) + 1) &&
	    !lws_x509_public_to_jwk(&jwk, x, "P-256,P-384,P-521", 2048) &&
	    !lws_x509_jwk_privkey_pem(cx, &jwk, k, kl, NULL))
		ret = 0;

	lws_jwk_destroy(&jwk);
	lws_x509_destroy(&x);

bail:
	lws_explicit_bzero(k, kl);
	free(k);

	return ret;
}
#endif

/*
 * The cert we distribute to the client for <subdomain> is the one the acme
 * client keeps current for that name, by moving a symlink onto each renewal:
 *
 *   <pki_root>/domains/<domain>/certs/production/crt/<name>-latest-fullchain.crt
 *   <pki_root>/domains/<domain>/certs/production/key/<name>-latest.key
 *
 * The dirs also hold the timestamped files those point to, the leaf-only
 * certs, and the outgoing pair linked as -previous, so nothing else there can
 * be picked by its name.  <name> is <subdomain> itself and nothing else.
 *
 * Never any other name in the domain: the client for auth.example.com must
 * not be handed example.com's key, or www.example.com's, nor the wildcard's,
 * "_.example.com", whose key is good for www.example.com too.  A name with no
 * cert of its own gets nothing.  Only a client provisioned for the wildcard
 * itself, whose name is then "_.<domain>", gets the wildcard, and a client
 * whose name is the domain itself gets the domain's cert.
 *
 * On success *cert and *key are allocated and must be freed.
 */

static int
cds_read_domain_cert(struct lws_context *cx, const char *pki_root,
		     const char *domain, const char *subdomain, char **cert,
		     char **key)
{
	char path[512];

	lws_snprintf(path, sizeof(path), "%s/domains/%s/certs/production/crt/"
		     "%s-latest-fullchain.crt", pki_root, domain, subdomain);
	*cert = read_pem_file(path);
	if (!*cert)
		return 1;

	lws_snprintf(path, sizeof(path), "%s/domains/%s/certs/production/key/"
		     "%s-latest.key", pki_root, domain, subdomain);
	*key = read_pem_file(path);
	if (!*key) {
		/* never offer a cert without its key */
		lwsl_notice("%s: %s has a cert but no key yet\n", __func__,
			    subdomain);
		goto bail;
	}

#if defined(LWS_WITH_JOSE)
	if (cds_pair_matches(cx, *cert, *key)) {
		/* the next change will settle it */
		lwsl_notice("%s: %s cert and key don't match (yet)\n",
			    __func__, subdomain);
		lws_explicit_bzero(*key, strlen(*key));
		free(*key);
		*key = NULL;
		goto bail;
	}
#else
	(void)cx;
#endif

	lwsl_notice("%s: distributing %s\n", __func__, subdomain);

	return 0;

bail:
	free(*cert);
	*cert = NULL;

	return 1;
}

/*
 * The DER of the cert in a PEM file, in hex, into hex (at least
 * 2 * CDS_DER_MAX + 1 bytes).  Returns 0 if OK.
 */

static int
cds_pem_file_der_hex(const char *path, char *hex, size_t hex_len)
{
	uint8_t big[sizeof(union lws_tls_cert_info_results) + CDS_DER_MAX];
	union lws_tls_cert_info_results *ir =
				(union lws_tls_cert_info_results *)big;
	struct lws_x509_cert *x = NULL;
	char *pem = read_pem_file(path);
	int ret = 1;

	if (!pem)
		return 1;

	if (lws_x509_create(&x))
		goto bail;

	if (!lws_x509_parse_from_pem(x, pem, strlen(pem) + 1) &&
	    !lws_x509_info(x, LWS_TLS_CERT_INFO_DER_RAW, ir,
			   sizeof(big) - sizeof(*ir) + sizeof(ir->ns.name)) &&
	    ir->ns.len > 0 && ir->ns.len <= CDS_DER_MAX &&
	    hex_len > (size_t)ir->ns.len * 2) {
		lws_hex_from_byte_array((const uint8_t *)ir->ns.name,
					(size_t)ir->ns.len, hex, hex_len);
		ret = 0;
	}

	lws_x509_destroy(&x);

bail:
	free(pem);

	return ret;
}

static const char * const stub_req_paths[] = {
	"secret",
	"subdomain",
	"domain",
	"hash",
	"peer",
	"csr",
};

enum stub_req_paths_enum {
	STUB_SECRET,
	STUB_SUBDOMAIN,
	STUB_DOMAIN,
	STUB_HASH,
	STUB_PEER,
	STUB_CSR,
};

struct stub_req_args {
	struct vhd_cert_dist_server         *vhd;
	struct lws                          *wsi;
	char                                complete; /* all of it arrived */
	char                                secret[129];
	char                                subdomain[128];
	char                                domain[128];
	char                                hash[65];
	/* the DER of the client cert presented, in hex */
	char                                peer[(2 * CDS_DER_MAX) + 1];
	size_t                              peer_len;
	char                                peer_overflow;
	/* the CSR the client sent, if it sent one */
	char                                csr[CDS_CSR_MAX + 1];
	size_t                              csr_len;
	char                                csr_overflow;
};

/*
 * 0 if this server was provisioned to distribute to the client for
 * a->subdomain, and the client cert it presented is the very one we issued
 * it, ie, <pki_root>/domains/<domain>/dist-client/
 * distribution-client-<subdomain>.crt.  Comparing the whole cert, rather
 * than only checking the file exists, means a cert the CA signed for the same
 * name earlier, or for another purpose, does not get a key; nor does one
 * whose provisioning was reset, since that issues a new cert.
 */

static int
cds_peer_is_provisioned(struct lws_context *cx,
			struct vhd_cert_dist_server *vhd,
			struct stub_req_args *a)
{
	char auth_path[512], issued[(2 * CDS_DER_MAX) + 1];
	size_t n;

	(void)cx;

	lws_snprintf(auth_path, sizeof(auth_path), "%s/domains/%s/dist-client/"
		     "distribution-client-%s.crt", vhd->pki_root, a->domain,
		     a->subdomain);

	if (cds_pem_file_der_hex(auth_path, issued, sizeof(issued))) {
		lwsl_err("%s: '%s' not authorized for '%s' (no usable %s)\n",
			 __func__, a->subdomain, a->domain, auth_path);
		return 1;
	}

	n = strlen(issued);
	if (a->peer_overflow || a->peer_len != n ||
	    lws_timingsafe_bcmp(issued, a->peer, (uint32_t)n)) {
		lwsl_err("%s: the client cert '%s' presented is not the one "
			 "issued to it (%s)\n", __func__, a->subdomain,
			 auth_path);
		return 1;
	}

	return 0;
}

static signed char
stub_req_cb(struct lejp_ctx *ctx, char reason)
{
	struct stub_req_args *a = (struct stub_req_args *)ctx->user;

	/* the client cert is bigger than one string chunk */
	if ((reason == LEJPCB_VAL_STR_CHUNK || reason == LEJPCB_VAL_STR_END) &&
	    ctx->path_match - 1 == STUB_PEER) {
		if (a->peer_len + ctx->npos >= sizeof(a->peer)) {
			a->peer_overflow = 1;
			return 0;
		}
		memcpy(a->peer + a->peer_len, ctx->buf, ctx->npos);
		a->peer_len += ctx->npos;
		a->peer[a->peer_len] = '\0';
		return 0;
	}

	/* and so is a CSR */
	if ((reason == LEJPCB_VAL_STR_CHUNK || reason == LEJPCB_VAL_STR_END) &&
	    ctx->path_match - 1 == STUB_CSR) {
		if (a->csr_len + ctx->npos >= sizeof(a->csr)) {
			a->csr_overflow = 1;
			return 0;
		}
		memcpy(a->csr + a->csr_len, ctx->buf, ctx->npos);
		a->csr_len += ctx->npos;
		a->csr[a->csr_len] = '\0';
		return 0;
	}

	if (reason == LEJPCB_VAL_STR_END) {
		switch (ctx->path_match - 1) {
		case STUB_SECRET:
			lws_strncpy(a->secret, ctx->buf, sizeof(a->secret));
			break;
		case STUB_SUBDOMAIN:
			lws_strncpy(a->subdomain, ctx->buf, sizeof(a->subdomain));
			break;
		case STUB_DOMAIN:
			lws_strncpy(a->domain, ctx->buf, sizeof(a->domain));
			break;
		case STUB_HASH:
			lws_strncpy(a->hash, ctx->buf, sizeof(a->hash));
			break;
		}
	}

	if (reason == LEJPCB_OBJECT_END) {
		a->complete = 1;
		lws_callback_on_writable(a->wsi);
	}

	return 0;
}

struct pss_stub_server {
	struct lejp_ctx                 jctx;
	struct stub_req_args            args;
	int                               parser_valid;
	char                            *response;
	int                             response_len;
	int                             response_pos;
};

/*
 * Forget one request, so the connection is ready for the next: the parent
 * sends the next one on the same connection once it has had our answer
 */
static void
cds_stub_req_release(struct pss_stub_server *pss)
{
	if (pss->parser_valid)
		lejp_destruct(&pss->jctx);
	pss->parser_valid = 0;

	if (pss->response) {
		/* it may be holding a private key */
		lws_explicit_bzero(pss->response + LWS_PRE,
				   (size_t)pss->response_len);
		free(pss->response);
		pss->response = NULL;
	}

	lws_explicit_bzero(&pss->args, sizeof(pss->args));
}

/* PEM as the content of a JSON string.  Returns where it got to. */

static char *
cds_stub_reply_pem(char *p, char *end, const char *src)
{
	while (src && *src && p < end - 4) {
		if (*src == '\n') { *p++ = '\\'; *p++ = 'n'; }
		else if (*src == '\r') { *p++ = '\\'; *p++ = 'r'; }
		else if (*src == '"') { *p++ = '\\'; *p++ = '"'; }
		else *p++ = *src;
		src++;
	}

	return p;
}

/*
 * Answer a request: {"subdomain":"<name>",<extra>"fullchain":"<chain>",
 * "privkey":"<key>"}.  chain and key may be NULL, for none.  extra is any
 * members that go before them, each followed by a comma, or "": the parent
 * looks for "csr" among them in the start of the answer.
 */

static int
cds_stub_reply(struct pss_stub_server *pss, const char *extra,
	       const char *chain, const char *key)
{
	size_t jlen = (chain ? strlen(chain) * 2 : 0) +
		      (key ? strlen(key) * 2 : 0) + strlen(extra) + 512;
	char *p, *end;

	pss->response = malloc(LWS_PRE + jlen);
	if (!pss->response)
		return -1;

	p = pss->response + LWS_PRE;
	end = p + jlen;
	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p),
			  "{\"subdomain\":\"%s\",%s\"fullchain\":\"",
			  pss->args.subdomain, extra);
	p = cds_stub_reply_pem(p, end, chain);
	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "\",\"privkey\":\"");
	p = cds_stub_reply_pem(p, end, key);
	p += lws_snprintf(p, lws_ptr_diff_size_t(end, p), "\"}");

	pss->response_len = (int)(p - (pss->response + LWS_PRE));
	pss->response_pos = 0;

	/*
	 * We are inside the writeable that generated it: ask for another one
	 * to actually send it, or the requester never hears back
	 */
	lws_callback_on_writable(pss->args.wsi);

	return 0;
}

/*
 * Answer a request with nothing: the same reply as for an unchanged cert,
 * which the client already treats as nothing to install.
 *
 * A refusal has to be an answer rather than a dropped connection.  When the
 * connection goes, the parent retires the request it had in flight and
 * reconnects with backoff, and every request queued behind it waits for
 * that; so refusing by disconnecting let any peer that is authenticated but
 * not provisioned stall the distribution to everyone else, for as long as it
 * cared to keep asking.  Disconnecting is kept for a request that cannot be
 * from our parent at all, ie, a bad secret or unvalidated names.
 */
static int
cds_stub_reply_nothing(struct pss_stub_server *pss)
{
	return cds_stub_reply(pss, "", NULL, NULL);
}

/* 1 if the client already has this chain, going by the hash it sent */

static int
cds_hash_is_of(const char *hash, const char *chain)
{
	unsigned char digest[20];
	char current[41];

	if (!hash[0])
		return 0;

	/*
	 * The client hashes the fullchain.pem it installed from us, so it is
	 * the same chain we hash here
	 */
	lws_SHA1((unsigned char *)chain, strlen(chain), digest);
	lws_hex_from_byte_array(digest, 20, current, sizeof(current));

	return strlen(current) == strlen(hash) &&
	       !lws_timingsafe_bcmp(current, hash, (uint32_t)strlen(current));
}

/*
 * Certs whose private key their client holds
 *
 * The host a cert is for can keep the cert's private key to itself: it makes
 * the key and a CSR for it, sends us the CSR, and is sent the cert chain once
 * the ACME client has had it issued.  There is then no key of the cert's here
 * to send, and we never look for one.
 *
 * The admin says so per cert, in the dnssec monitor, which notes it with
 *
 *   <pki_root>/domains/<domain>/conf.d/<name>.client-key
 *
 * and keeps what is going on with such a cert in files next to its certs
 * (see plugins/protocol_lws_dht_dnssec_monitor/monitor-csr.c):
 *
 *   <pki_root>/domains/<domain>/certs/production/csr/<name>.csr
 *	the CSR waiting to be issued, which is the client's latest: we file
 *	it there
 *   .../csr/<name>.issued
 *	the CSR the cert was issued for.  The chain goes only to a client that
 *	sent that CSR, so it is the cert for the key it holds.
 *   .../csr/<name>.renew
 *	the admin wants the cert reissued: only the client can start that,
 *	with a new CSR, so we tell it
 *
 * A wildcard's key is good for every host in the domain: it is never one
 * host's own, and stays ours.
 */

/* 1 if name's client holds its key, 0 if we do, -1 if we can't tell */

static int
cds_client_holds_key(const char *pki_root, const char *domain,
		     const char *name)
{
	char path[512];
	struct stat st;

	if (cert_dist_is_wildcard(name))
		return 0;

	if ((size_t)lws_snprintf(path, sizeof(path), "%s/domains/%s/conf.d/"
				 "%s.client-key", pki_root, domain, name) >=
							sizeof(path) - 1)
		return -1;

	if (!stat(path, &st))
		return 1;

	/* only "it isn't there" says the key is ours */
	return errno == ENOENT ? 0 : -1;
}

/* the path of name's file of that kind.  Nonzero if it doesn't fit. */

static int
cds_csr_path(const struct vhd_cert_dist_server *vhd,
	     const struct stub_req_args *a, const char *kind, char *path,
	     size_t len)
{
	return (size_t)lws_snprintf(path, len, "%s/domains/%s/certs/production/"
				    "csr/%s.%s", vhd->pki_root, a->domain,
				    a->subdomain, kind) >= len - 1;
}

/* 1 if the file of that kind holds exactly the CSR the client sent */

static int
cds_csr_filed_as(const struct vhd_cert_dist_server *vhd,
		 const struct stub_req_args *a, const char *kind)
{
	char path[512], buf[CDS_CSR_MAX + 1];
	ssize_t n;
	int fd;

	if (cds_csr_path(vhd, a, kind, path, sizeof(path)))
		return 0;

	fd = open(path, O_RDONLY | O_NOFOLLOW);
	if (fd < 0)
		return 0;

	n = read(fd, buf, sizeof(buf));
	close(fd);

	return n > 0 && (size_t)n == a->csr_len && !memcmp(buf, a->csr, a->csr_len);
}

static int
cds_csr_exists(const struct vhd_cert_dist_server *vhd,
	       const struct stub_req_args *a, const char *kind)
{
	char path[512];
	struct stat st;

	return !cds_csr_path(vhd, a, kind, path, sizeof(path)) &&
	       !lstat(path, &st);
}

/*
 * File the CSR the client sent as the one waiting, in place of any that was.
 * It goes into a sibling made O_EXCL | O_NOFOLLOW and renamed over the
 * target, so nobody reads half of one, and a symlink at either path can't
 * send the write elsewhere.  The dnssec monitor made the dir when the admin
 * gave the key to the client.
 */

static int
cds_csr_file(const struct vhd_cert_dist_server *vhd,
	     const struct stub_req_args *a)
{
	char path[512], tmp[512];
	ssize_t n;
	int fd;

	if (cds_csr_path(vhd, a, "csr", path, sizeof(path)) ||
	    cds_csr_path(vhd, a, "csr.new", tmp, sizeof(tmp)))
		return 1;

	/* one left by a write that didn't finish */
	unlink(tmp);

	fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0644);
	if (fd < 0) {
		lwsl_err("%s: unable to create %s: errno %d\n", __func__, tmp,
			 errno);
		return 1;
	}

	n = write(fd, a->csr, a->csr_len);
	if (close(fd) || n != (ssize_t)a->csr_len || rename(tmp, path)) {
		lwsl_err("%s: unable to file %s: errno %d\n", __func__, path,
			 errno);
		unlink(tmp);
		return 1;
	}

	return 0;
}

/*
 * 1 if the cert that leads the chain is in the last quarter of its validity,
 * which is when the ACME client renews the certs whose keys are ours (see
 * plugins/protocol_lws_acme_client/acme-renew.c), or we can't tell
 */

static int
cds_chain_is_aging(const char *chain)
{
	union lws_tls_cert_info_results from, to;
	struct lws_x509_cert *x = NULL;
	int ret = 1;

	if (lws_x509_create(&x))
		return 1;

	if (!lws_x509_parse_from_pem(x, chain, strlen(chain) + 1) &&
	    !lws_x509_info(x, LWS_TLS_CERT_INFO_VALIDITY_FROM, &from, 0) &&
	    !lws_x509_info(x, LWS_TLS_CERT_INFO_VALIDITY_TO, &to, 0)) {
		int left = (int)((to.time - time(NULL)) / (24 * 3600)),
		    total = (int)((to.time - from.time) / (24 * 3600));

		ret = total && left <= total / 4;
	}

	lws_x509_destroy(&x);

	return ret;
}

/*
 * Answer the client of a cert whose key it holds.  It says, each a member
 * before the chain:
 *
 *   "csr"	if the client sent a CSR, what became of it: "issued", the
 *		cert we have is for it, and the chain follows unless the
 *		client has it; "waiting", it is filed for the ACME client; or
 *		"refused", we couldn't file it
 *   "key"	"client"
 *   "renew"	true if the client should make a new key and send its CSR now:
 *		there is no cert, or it is aging, or the admin wants it
 *		reissued, and no CSR is waiting already
 *
 * and "privkey" is always empty.  A client that sent no CSR gets no chain: it
 * may be one that doesn't know the key is its own to make, and would have
 * nothing to use the cert with.
 */

static int
cds_stub_reply_client_key(struct vhd_cert_dist_server *vhd,
			  struct pss_stub_server *pss)
{
	struct stub_req_args *a = &pss->args;
	const char *status = NULL;
	char path[512], extra[96];
	int renew, send = 0, ret;
	char *chain;

	lws_snprintf(path, sizeof(path), "%s/domains/%s/certs/production/crt/"
		     "%s-latest-fullchain.crt", vhd->pki_root, a->domain,
		     a->subdomain);
	chain = read_pem_file(path);

	if (a->csr_len) {
		if (chain && cds_csr_filed_as(vhd, a, "issued")) {
			status = "issued";
			send = !cds_hash_is_of(a->hash, chain);
		} else if (cds_csr_filed_as(vhd, a, "csr"))
			status = "waiting";
		else if (!cds_csr_file(vhd, a)) {
			lwsl_notice("%s: filed the CSR from %s\n", __func__,
				    a->subdomain);
			status = "waiting";
		} else
			status = "refused";
	}

	renew = !cds_csr_exists(vhd, a, "csr") &&
		(!chain || cds_chain_is_aging(chain) ||
		 cds_csr_exists(vhd, a, "renew"));

	lws_snprintf(extra, sizeof(extra), "%s%s%s\"key\":\"client\","
		     "\"renew\":%s,", status ? "\"csr\":\"" : "",
		     status ? status : "", status ? "\"," : "",
		     renew ? "true" : "false");

	if (send)
		lwsl_notice("%s: distributing %s, for the key it holds\n",
			    __func__, a->subdomain);

	ret = cds_stub_reply(pss, extra, send ? chain : NULL, NULL);
	free(chain);

	return ret;
}

static int
callback_cert_dist_server_stub(struct lws *wsi, enum lws_callback_reasons reason,
			       void *user, void *in, size_t len)
{
	struct vhd_cert_dist_server *vhd = cds_stub;
	struct pss_stub_server *pss = (struct pss_stub_server *)user;

	if (!vhd) return -1;

	switch (reason) {
	case LWS_CALLBACK_RAW_ADOPT:
		lwsl_notice("%s: Stub accepted new UDS connection\n", __func__);
		break;

	case LWS_CALLBACK_RAW_RX:
		lwsl_notice("%s: Stub received %d bytes\n", __func__, (int)len);
		if (pss->args.complete) {
			/*
			 * The parent waits for our answer before it sends
			 * anything else
			 */
			lwsl_err("%s: request while one is being answered\n",
				 __func__);
			return -1;
		}
		if (!pss->parser_valid) {
			memset(&pss->args, 0, sizeof(pss->args));
			pss->args.vhd = vhd;
			pss->args.wsi = wsi;
			lejp_construct(&pss->jctx, stub_req_cb, &pss->args, stub_req_paths, LWS_ARRAY_SIZE(stub_req_paths));
			pss->parser_valid = 1;
		}
		{
			int m = lejp_parse(&pss->jctx, (uint8_t *)in, (int)len);
			if (m < 0 && m != LEJP_CONTINUE) {
				lwsl_err("%s: lejp parse failed\n", __func__);
				return -1;
			}
		}
		break;

	case LWS_CALLBACK_RAW_WRITEABLE:
		if (pss->response) {
			lwsl_notice("%s: Stub writing %d bytes to proxy\n", __func__, pss->response_len - pss->response_pos);
			int m = lws_write(wsi, (unsigned char *)pss->response + LWS_PRE + pss->response_pos, (size_t)(pss->response_len - pss->response_pos), LWS_WRITE_RAW);
			if (m < 0) return -1;
			pss->response_pos += m;
			if (pss->response_pos < pss->response_len)
				lws_callback_on_writable(wsi);
			else
				/* answered, ready for the next */
				cds_stub_req_release(pss);
			break;
		}

		/* We need to generate the response */
		if (!pss->parser_valid || !pss->args.complete)
			break;

		if (strlen(pss->args.secret) != strlen(vhd->secret) || lws_timingsafe_bcmp(pss->args.secret, vhd->secret, (uint32_t)strlen(vhd->secret))) {
			lwsl_err("%s: Secret mismatch (received secret len %d, expected len %d)\n", __func__, (int)strlen(pss->args.secret), (int)strlen(vhd->secret));
			return -1;
		}

		if (!cert_dist_valid_dist_name(pss->args.subdomain,
					       sizeof(pss->args.subdomain)) ||
		    !cert_dist_valid_name(pss->args.domain,
					  sizeof(pss->args.domain))) {
			lwsl_err("%s: Bad subdomain or domain\n", __func__);
			return -1;
		}

		/* our parent checked it before it sent it on, like the names */
		if (pss->args.csr_overflow ||
		    (pss->args.csr_len &&
		     !cert_dist_valid_csr(pss->args.csr, pss->args.csr_len))) {
			lwsl_err("%s: Bad CSR\n", __func__);
			return -1;
		}

		/*
		 * Authorisation: the peer authenticated with a cert its CN
		 * says is for <subdomain>, but that alone must not be enough
		 * to hand out a private key.  We require that this server
		 * was explicitly provisioned to distribute to <subdomain>, by
		 * the distribution client cert we issued for it being in
		 * place, and that the cert presented is that very one, not
		 * merely another the CA signed for the same name.  Fail
		 * closed.
		 */
		if (cds_peer_is_provisioned(lws_get_context(wsi), vhd,
					    &pss->args))
			return cds_stub_reply_nothing(pss);

		/*
		 * Whose the cert's private key is.  If we can't tell, it gets
		 * nothing: not a key that may no longer be the cert's, nor a
		 * CSR filed for a cert the ACME client makes the key for.
		 */
		switch (cds_client_holds_key(vhd->pki_root, pss->args.domain,
					     pss->args.subdomain)) {
		case 0:
			break;
		case 1:
			return cds_stub_reply_client_key(vhd, pss);
		default:
			lwsl_err("%s: unable to tell who holds the key of %s: "
				 "errno %d\n", __func__, pss->args.subdomain,
				 errno);
			return cds_stub_reply_nothing(pss);
		}

		if (pss->args.csr_len) {
			/*
			 * The client thinks it holds the key, and we were told
			 * that we do: it must not be sent ours, nor is its CSR
			 * anything the ACME client would use
			 */
			lwsl_notice("%s: %s sent a CSR, but the key of its "
				    "cert is ours\n", __func__,
				    pss->args.subdomain);
			return cds_stub_reply(pss, "\"csr\":\"refused\","
					      "\"key\":\"server\",", NULL, NULL);
		}

		{
			char *cert_buf = NULL, *key_buf = NULL;
			int ret;

			if (cds_read_domain_cert(lws_get_context(wsi),
						 vhd->pki_root, pss->args.domain,
						 pss->args.subdomain,
						 &cert_buf, &key_buf)) {
				lwsl_notice("%s: no cert and key for %s yet\n",
					    __func__, pss->args.subdomain);
				return cds_stub_reply_nothing(pss);
			}

			if (cds_hash_is_of(pss->args.hash, cert_buf)) {
				lwsl_notice("%s: Hash matches %s, returning unchanged\n", __func__, pss->args.hash);
				ret = cds_stub_reply_nothing(pss);
			} else {
				ret = cds_stub_reply(pss, "", cert_buf, key_buf);
				if (!ret)
					lwsl_notice("%s: Stub JSON response built (%d bytes), requesting write\n", __func__, pss->response_len);
			}

			lws_explicit_bzero(key_buf, strlen(key_buf));
			free(key_buf);
			free(cert_buf);

			if (ret)
				return -1;
		}
		break;

	case LWS_CALLBACK_RAW_CLOSE:
	case LWS_CALLBACK_CLOSED:
		if (pss)
			cds_stub_req_release(pss);
		break;

	default:
		break;
	}
	return 0;
}

static const struct lws_protocols stub_protocols[] = {
	{
		.name			= "lws-cert-dist-server-stub",
		.callback		= callback_cert_dist_server_stub,
		.per_session_data_size	= sizeof(struct pss_stub_server),
		.rx_buffer_size		= 4096,
	},
	LWS_PROTOCOL_LIST_TERM
};



/*
 * How often a link whose client's CSR is waiting asks our stub again whether
 * it is issued.  The cert appearing has us ask too, see cds_watch, but the
 * CSR is only noted as issued a moment after that, and the cert's dir can be
 * one that wasn't there to watch when we started.
 */
#define CDS_CSR_WAITING_US	(15 * LWS_US_PER_SEC)

/*
 * The stub has answered a request for a link.  If its client sent a CSR and
 * the answer is that it is waiting, the ACME client is who it waits for: tell
 * it, once for each CSR on the link, on the SMD class it takes its other
 * requests on.  That reaches it when it runs in this process, as it does
 * under lwsws; otherwise it finds the CSR at its next look at its certs,
 * which is hourly.  And while it waits, ask the stub again now and then.
 */

static void
cds_csr_answered(struct pss_cert_dist_server *pss)
{
	size_t alen = 0;
	const char *v = pss->head_len ?
		lws_json_simple_find(pss->head, pss->head_len, "\"csr\":",
				     &alen) : NULL;

	if (!pss->csr || !v || alen != 7 || strncmp(v, "waiting", 7))
		return;

#if defined(LWS_WITH_SYS_SMD)
	if (!pss->csr_told &&
	    !lws_smd_msg_printf(lws_get_context(pss->wsi), LWSSMDCL_CERTS,
				"{\"acme\":\"csr-waiting\",\"domain\":\"%s\","
				"\"common-name\":\"%s\"}", pss->domain,
				pss->subdomain))
		pss->csr_told = 1;
#endif

	lws_set_timer_usecs(pss->wsi, CDS_CSR_WAITING_US);
}

/*
 * We take the stub reply verbatim and forward it to the ws client that asked
 * for it.  All we look at in it is what it says about a CSR, at its start.
 *
 * The stub layer calls us with NULL / 0 exactly once when the request is
 * over, however it ended, which is where our handle for it dies.  The pss
 * cancels the request if it goes away first, so we can only be called while
 * it is alive.
 */

static void
cert_dist_server_raw_cb(const char *in, size_t len, void *user)
{
	struct pss_cert_dist_server *pss =
			(struct pss_cert_dist_server *)user;

	if (!in) {
		pss->stub_req = 0;
		cds_csr_answered(pss);
		/* the cert changed again while we were asking */
		if (pss->needs_cert_update)
			lws_callback_on_writable(pss->wsi);
		return;
	}

	if (pss->head_len < sizeof(pss->head)) {
		size_t n = sizeof(pss->head) - pss->head_len;

		if (n > len)
			n = len;
		memcpy(pss->head + pss->head_len, in, n);
		pss->head_len += n;
	}

	if (!pss->uds_rx) {
		pss->uds_rx = malloc(LWS_PRE + 65536);
		if (!pss->uds_rx)
			return;
		pss->uds_rx_len = 0;
		pss->uds_rx_pos = 0;
	}
	if ((size_t)pss->uds_rx_len + len < 65536) {
		memcpy(pss->uds_rx + LWS_PRE + pss->uds_rx_len, in, len);
		pss->uds_rx_len += (int)len;
		lws_callback_on_writable(pss->wsi);
	}
}

/* --- MAIN SERVER IMPLEMENTATION --- */

#if defined(LWS_WITH_DIR)
/*
 * We push a renewed cert and key to the links for its domain as soon as they
 * change on disk.  Directory monitors are not recursive and only name the
 * entry that changed, so each provisioned domain gets one on each of the two
 * dirs the stub reads its cert and key from.
 */

struct cds_watch {
	struct lws_dll2			list;	/* vhd->watches */
	lws_sorted_usec_list_t		sul;	/* debounce */
	struct vhd_cert_dist_server	*vhd;
	struct lws_dir_notify		*dn_crt;
	struct lws_dir_notify		*dn_key;
	char				domain[128];
};

/*
 * A renewal arrives as a new cert and a new key: let it finish landing before
 * we push, so a link is not handed the new cert with the old key
 */
#define CDS_WATCH_SETTLE_US	(500 * LWS_US_PER_MS)

static void
cds_watch_settled(lws_sorted_usec_list_t *sul)
{
	struct cds_watch *w = lws_container_of(sul, struct cds_watch, sul);

	lws_start_foreach_dll(struct lws_dll2 *, d,
			      lws_dll2_get_head(&w->vhd->connections)) {
		struct pss_cert_dist_server *pss = lws_container_of(d,
					struct pss_cert_dist_server, list);

		if (!strcmp(pss->domain, w->domain)) {
			lwsl_notice("%s: %s changed, updating %s\n", __func__,
				    w->domain, pss->subdomain);
			pss->needs_cert_update = 1;
			lws_callback_on_writable(pss->wsi);
		}
	} lws_end_foreach_dll(d);
}

static int
cds_suffix(const char *name, const char *suffix)
{
	size_t n = strlen(name), sl = strlen(suffix);

	return n > sl && !strcmp(name + n - sl, suffix);
}

/*
 * The monitors give us the name of the entry that changed in their dir, or
 * where the platform cannot say (kqueue), an empty name for "something in it"
 */

static void
cds_watch_changed(struct cds_watch *w, const char *name, int is_file,
		  const char *suffix)
{
	/* the stub only ever reads *<suffix> from there */
	if (!name[0] || (is_file && cds_suffix(name, suffix)))
		lws_sul_schedule(w->vhd->cx, 0, &w->sul, cds_watch_settled,
				 CDS_WATCH_SETTLE_US);
}

static void
cds_watch_crt_cb(const char *name, int is_file, void *user)
{
	cds_watch_changed((struct cds_watch *)user, name, is_file, ".crt");
}

static void
cds_watch_key_cb(const char *name, int is_file, void *user)
{
	cds_watch_changed((struct cds_watch *)user, name, is_file, ".key");
}

static void
cds_watch_destroy(struct cds_watch *w)
{
	lws_sul_cancel(&w->sul);
	/*
	 * The monitors are adopted on the system vhost, not ours, so they
	 * outlive the vhd they point at unless we take them down here
	 */
	if (w->dn_crt)
		lws_dir_notify_destroy(&w->dn_crt);
	if (w->dn_key)
		lws_dir_notify_destroy(&w->dn_key);
	lws_dll2_remove(&w->list);
	free(w);
}

/*
 * lws_dir() callback over <pki_root>/domains: watch each domain that is
 * provisioned to be distributed, ie, that has a dist-client dir
 */

static int
cds_watch_domain(const char *dirpath, void *user, struct lws_dir_entry *lde)
{
	struct vhd_cert_dist_server *vhd = (struct vhd_cert_dist_server *)user;
	char path[512];
	struct cds_watch *w;
	struct stat s;

	if (lde->type != LDOT_DIR ||
	    !cert_dist_valid_name(lde->name, sizeof(w->domain)))
		return 0; /* includes . and .. */

	lws_snprintf(path, sizeof(path), "%s/%s/dist-client", dirpath,
		     lde->name);
	if (stat(path, &s) || !S_ISDIR(s.st_mode))
		return 0; /* nobody gets this one */

	w = calloc(1, sizeof(*w));
	if (!w)
		return 1;

	w->vhd = vhd;
	lws_strncpy(w->domain, lde->name, sizeof(w->domain));
	lws_dll2_add_tail(&w->list, &vhd->watches);

	lws_snprintf(path, sizeof(path), "%s/%s/certs/production/crt",
		     dirpath, lde->name);
	w->dn_crt = lws_dir_notify_create(vhd->cx, path, cds_watch_crt_cb, w);
	lws_snprintf(path, sizeof(path), "%s/%s/certs/production/key",
		     dirpath, lde->name);
	w->dn_key = lws_dir_notify_create(vhd->cx, path, cds_watch_key_cb, w);

	if (!w->dn_crt || !w->dn_key)
		lwsl_vhost_warn(vhd->vh, "%s: unable to watch %s, its "
				"renewals will only reach links made after "
				"them\n", __func__, lde->name);

	return 0;
}
#endif

/*
 * The DER of the client cert the peer presented, in hex, for our stub to
 * compare with the one we issued it
 */

static int
cds_peer_der_hex(struct lws *wsi, struct pss_cert_dist_server *pss)
{
	uint8_t big[sizeof(union lws_tls_cert_info_results) + CDS_DER_MAX];
	union lws_tls_cert_info_results *ir =
				(union lws_tls_cert_info_results *)big;
	size_t hl;

	if (lws_tls_peer_cert_info(wsi, LWS_TLS_CERT_INFO_DER_RAW, ir,
				   sizeof(big) - sizeof(*ir) +
				   sizeof(ir->ns.name)) ||
	    ir->ns.len <= 0 || ir->ns.len > CDS_DER_MAX)
		return 1;

	hl = ((size_t)ir->ns.len * 2) + 1;
	free(pss->peer);
	pss->peer = malloc(hl);
	if (!pss->peer)
		return 1;

	lws_hex_from_byte_array((const uint8_t *)ir->ns.name,
				(size_t)ir->ns.len, pss->peer, hl);

	return 0;
}

static int
callback_cert_dist_server(struct lws *wsi, enum lws_callback_reasons reason,
			 void *user, void *in, size_t len)
{
	struct vhd_cert_dist_server *vhd = (struct vhd_cert_dist_server *)
			lws_protocol_vh_priv_get(lws_get_vhost(wsi),
						 lws_get_protocol(wsi));
	struct pss_cert_dist_server *pss = (struct pss_cert_dist_server *)user;

	switch (reason) {

	case LWS_CALLBACK_PROTOCOL_INIT: {
		const char *stub = lws_cmdline_option_cx(lws_get_context(wsi), "--lws-stub");
		const char *vh_name = lws_get_vhost_name(lws_get_vhost(wsi));

		/*
		 * A stub process, ours or anybody's, never takes the server
		 * role: our own stub's side is set up once by the plugin init
		 */
		if (stub)
			return 0;

		/* Only initialize unprivileged side if the plugin is explicitly enabled on this vhost */
		if (!in)
			return 0;

		vhd = lws_protocol_vh_priv_zalloc(lws_get_vhost(wsi),
						  lws_get_protocol(wsi),
						  sizeof(struct vhd_cert_dist_server));
		if (!vhd) return -1;
		vhd->cx = lws_get_context(wsi);
		vhd->vh = lws_get_vhost(wsi);
		vhd->protocol = lws_get_protocol(wsi);
		lws_strncpy(vhd->vh_name, vh_name, sizeof(vhd->vh_name));

		lws_strncpy(vhd->pki_root, "/var/dnssec", sizeof(vhd->pki_root));
		const char *stub_dir = "/var/run";
		const struct lws_protocol_vhost_options *pvo = (const struct lws_protocol_vhost_options *)in;
		while (pvo) {
			if (!strcmp(pvo->name, "pki-root"))
				lws_strncpy(vhd->pki_root, pvo->value, sizeof(vhd->pki_root));
			if (!strcmp(pvo->name, "stub-dir"))
				stub_dir = pvo->value;
			pvo = pvo->next;
		}

		/*
		 * The stub child listens wherever we say, lws_stub_spawn()
		 * tells it on its cmdline
		 */
		char uds_path[256];
		if (lws_snprintf(uds_path, sizeof(uds_path),
				 "%s/lws-cert-dist-server-stub-%s.sock",
				 stub_dir, vh_name) >= (int)sizeof(uds_path) - 1) {
			lwsl_vhost_err(lws_get_vhost(wsi), "%s: stub-dir too long\n",
				       __func__);
			return -1;
		}

		char stub_name[256];
		lws_snprintf(stub_name, sizeof(stub_name), "certdistsrv-%s", vh_name);

		/*
		 * Each vhd spawns and owns its own stub.  A same-named vhost
		 * created while an earlier one is still winding down must not
		 * take over the old one's manager: the stub's stdio wsi are
		 * bound to the old vhost, so its dieback is already killing
		 * that child, and the library destroys the manager with the
		 * vhost it was spawned on.  The old vhd's stub goes with its
		 * vhost at PROTOCOL_DESTROY.
		 */
		{
			struct lws_stub_config sc;
			memset(&sc, 0, sizeof(sc));
			sc.cx = vhd->cx;
			sc.vh = vhd->vh;
			sc.stub_name = stub_name;
			sc.uds_path = uds_path;
			sc.protocols = stub_protocols;
			sc.parent_protocol_name = "lws-cert-dist-server";

			/* hand the stub child our pki_root via the extra payload */
			char ep[CDS_PAYLOAD_MAX], epr[sizeof(vhd->pki_root) * 6];

			lws_json_purify(epr, vhd->pki_root, (int)sizeof(epr),
					NULL);
			sc.extra_payload = ep;
			sc.extra_payload_len = (size_t)lws_snprintf(ep, sizeof(ep),
					"{\"pki_root\":\"%s\"}", epr) + 1;

			vhd->stub_mgr = lws_stub_spawn(&sc);
			if (!vhd->stub_mgr)
				return -1;
		}

#if defined(LWS_WITH_DIR)
		{
			/*
			 * Under lwsws we are still privileged here, and the
			 * monitors keep working after privileges are dropped
			 */
			char scan_path[512];

			lws_snprintf(scan_path, sizeof(scan_path), "%s/domains",
				     vhd->pki_root);
			lws_dir(scan_path, vhd, cds_watch_domain);
		}
#endif
		break;
	}

	case LWS_CALLBACK_PROTOCOL_DESTROY:
		if (vhd) {
#if defined(LWS_WITH_DIR)
			lws_start_foreach_dll_safe(struct lws_dll2 *, d, d1,
					lws_dll2_get_head(&vhd->watches)) {
				cds_watch_destroy(lws_container_of(d,
						struct cds_watch, list));
			} lws_end_foreach_dll_safe(d, d1);
#endif
			/*
			 * Every ws connection is gone by now, so it already
			 * cancelled any stub request of its own; this retires
			 * whatever else is still queued
			 */
			if (vhd->stub_mgr)
				lws_stub_destroy(&vhd->stub_mgr);
		}
		break;

	case LWS_CALLBACK_ESTABLISHED: {
		uint8_t buf[256];
		union lws_tls_cert_info_results *ir = (union lws_tls_cert_info_results *)buf;
		char *p;

		if (!vhd)
			return -1;

		/*
		 * The len argument is the space available for ir->ns.name[]
		 * alone, not the size of the array backing the union
		 * (see lws-x509.h)
		 */
		if (lws_tls_peer_cert_info(wsi, LWS_TLS_CERT_INFO_COMMON_NAME,
					   ir, sizeof(buf) - sizeof(*ir) +
					       sizeof(ir->ns.name))) {
			lws_close_reason(wsi, LWS_CLOSE_STATUS_POLICY_VIOLATION, (unsigned char *)"No CN in client cert", 20);
			return -1;
		}

		if (!cert_dist_valid_dist_name(ir->ns.name,
					       sizeof(pss->subdomain))) {
			lwsl_wsi_warn(wsi, "%s: client cert CN is not a "
					   "hostname\n", __func__);
			lws_close_reason(wsi, LWS_CLOSE_STATUS_POLICY_VIOLATION,
					 (unsigned char *)"Bad CN in client cert", 21);
			return -1;
		}

		lws_strncpy(pss->subdomain, ir->ns.name, sizeof(pss->subdomain));
		pss->wsi = wsi;

		/*
		 * Our stub checks the whole cert presented is the one we
		 * issued this client, so it needs to see it
		 */
		if (cds_peer_der_hex(wsi, pss)) {
			lwsl_wsi_warn(wsi, "%s: unable to read the client "
					   "cert\n", __func__);
			lws_close_reason(wsi, LWS_CLOSE_STATUS_POLICY_VIOLATION,
					 (unsigned char *)"Bad client cert", 15);
			return -1;
		}

		/*
		 * The wildcard's domain is the one it is the wildcard for.
		 * Otherwise the domain is the name less its first label, or
		 * the name itself if it has no more than two labels
		 */
		if (cert_dist_is_wildcard(pss->subdomain))
			lws_strncpy(pss->domain, pss->subdomain + 2,
				    sizeof(pss->domain));
		else {
			int dots = 0;
			char *q;
			for (q = pss->subdomain; *q; q++) if (*q == '.') dots++;
			if (dots > 1) {
				p = (char *)strchr(pss->subdomain, '.');
				lws_strncpy(pss->domain, p + 1, sizeof(pss->domain));
			} else {
				lws_strncpy(pss->domain, pss->subdomain, sizeof(pss->domain));
			}
		}

		lws_dll2_add_tail(&pss->list, &vhd->connections);
		pss->established = 1;
		pss->needs_cert_update = 0;
		/* Give the client 2 seconds to send its hash */
		lws_set_timer_usecs(wsi, 2 * LWS_USEC_PER_SEC);
		break;
	}

	case LWS_CALLBACK_TIMER:
		if (vhd && pss->established && !pss->stub_req && !pss->needs_cert_update) {
			/*
			 * The client didn't send its hash in time: fetch
			 * anyway.  Or its CSR is waiting: see if it is issued.
			 */
			pss->needs_cert_update = 1;
			lws_callback_on_writable(wsi);
		}
		break;

	case LWS_CALLBACK_RECEIVE:
		if (vhd && pss->established) {
			/*
			 * Expecting {"hash":"..."}, and from a client that
			 * holds its cert's private key, also "csr":"...".
			 * lws only NUL-terminates the ws rx buffer if the
			 * frame had a payload, so the parse must be bounded
			 * by len; and we must not write into the rx buffer
			 * either.
			 *
			 * A client may send more than once on a link, eg, the
			 * CSR for a new key once it hears the cert wants
			 * renewing: what it sent last is what we ask our stub
			 * about from then on.
			 */
			size_t alen = 0;
			const char *h = in && len ?
				lws_json_simple_find((const char *)in, len,
						     "\"hash\":", &alen) : NULL;

			if (h && cert_dist_valid_hash(h, alen)) {
				lws_strnncpy(pss->hash, h, alen,
					     sizeof(pss->hash));
				lwsl_notice("%s: Received hash from client: %s\n", __func__, pss->hash);
			}

			h = in && len ?
				lws_json_simple_find((const char *)in, len,
						     "\"csr\":", &alen) : NULL;
			if (h) {
				char *csr;

				/*
				 * Not something to drop and answer as if it
				 * had sent none: it would wait for a cert
				 * nobody is getting it.  Nor is the start of
				 * one, from a message that came in pieces.
				 */
				if (!cert_dist_valid_csr(h, alen) ||
				    h + alen >= (const char *)in + len ||
				    h[alen] != '"') {
					lwsl_wsi_warn(wsi, "%s: bad CSR from "
						      "%s\n", __func__,
						      pss->subdomain);
					lws_close_reason(wsi,
						LWS_CLOSE_STATUS_POLICY_VIOLATION,
						(unsigned char *)"Bad CSR", 7);
					return -1;
				}

				csr = malloc(alen + 1);
				if (!csr)
					return -1;
				memcpy(csr, h, alen);
				csr[alen] = '\0';
				free(pss->csr);
				pss->csr = csr;
				pss->csr_told = 0;
			}

			/* Cancel timer and fetch */
			lws_set_timer_usecs(wsi, LWS_SET_TIMER_USEC_CANCEL);
			pss->needs_cert_update = 1;
			lws_callback_on_writable(wsi);
		}
		break;

	case LWS_CALLBACK_CLOSED:
		if (pss) {
			free(pss->peer);
			pss->peer = NULL;
			free(pss->csr);
			pss->csr = NULL;
		}
		if (vhd && pss && pss->established) {
			lws_dll2_remove(&pss->list);
			if (pss->uds_tx) free(pss->uds_tx);
			if (pss->uds_rx) {
				/* it may hold the private key */
				lws_explicit_bzero(pss->uds_rx + LWS_PRE,
						   (size_t)pss->uds_rx_len);
				free(pss->uds_rx);
			}

			/*
			 * lws is about to free the pss: a stub request we
			 * queued may still be waiting or in flight and
			 * pointing at it.  Cancel it, so nothing can reach
			 * the pss through it and any reply is discarded.
			 */
			lws_stub_request_cancel(vhd->stub_mgr, pss->stub_req);
			pss->stub_req = 0;
		}
		break;

	case LWS_CALLBACK_SERVER_WRITEABLE:
		if (!vhd)
                        break;
		if (!pss || !pss->established)
                        return -1;

		/* If we have the payload from the UDS, write it to WSS */
		if (pss->uds_rx && pss->uds_rx_len > 0) {
			int m = lws_write(wsi, (unsigned char *)pss->uds_rx + LWS_PRE + pss->uds_rx_pos, (size_t)(pss->uds_rx_len - pss->uds_rx_pos), LWS_WRITE_TEXT);
			if (m < 0) return -1;
			pss->uds_rx_pos += m;
			if (pss->uds_rx_pos < pss->uds_rx_len)
				lws_callback_on_writable(wsi);
			else {
				lwsl_notice("%s: Sent complete cert update to WSS client for %s\n", __func__, pss->domain);
				/* it holds the private key */
				lws_explicit_bzero(pss->uds_rx + LWS_PRE,
						   (size_t)pss->uds_rx_len);
				free(pss->uds_rx);
				pss->uds_rx = NULL;
				/* Keep connection open for future updates */
				if (pss->needs_cert_update && !pss->stub_req)
					/* it changed again meanwhile */
					lws_callback_on_writable(wsi);
			}
			break;
		}

		/* If we haven't asked UDS yet, ask UDS */
		if (!pss->stub_req && pss->needs_cert_update) {
			pss->needs_cert_update = 0;

			if (!vhd->stub_mgr) {
				lwsl_err("%s: No stub manager present on vhost '%s', cannot request certs!\n",
					__func__, lws_get_vhost_name(lws_get_vhost(wsi)));
				return -1;
			}

			const char *sec = lws_stub_get_secret(vhd->stub_mgr);
			size_t txl = 512 + strlen(pss->peer) +
				     (pss->csr ? strlen(pss->csr) + 16 : 0);
			char *tx = malloc(txl);

			if (!tx)
				return -1;

			/*
			 * subdomain and domain came from the client cert CN
			 * and passed cert_dist_valid_name(), hash passed
			 * cert_dist_valid_hash(), csr cert_dist_valid_csr(),
			 * and peer is our own hex, so none of them can
			 * contain anything needing JSON escaping here
			 */
			lwsl_notice("%s: Requesting cert for %s from server UDS stub\n", __func__, pss->subdomain);
			lws_snprintf(tx, txl,
				"{\"secret\":\"%s\",\"subdomain\":\"%s\","
				"\"domain\":\"%s\",\"peer\":\"%s\"%s%s%s%s%s%s}",
				sec ? sec : "", pss->subdomain, pss->domain,
				pss->peer, pss->hash[0] ? ",\"hash\":\"" : "",
				pss->hash, pss->hash[0] ? "\"" : "",
				pss->csr ? ",\"csr\":\"" : "",
				pss->csr ? pss->csr : "", pss->csr ? "\"" : "");
			pss->head_len = 0;

			pss->stub_req = lws_stub_request_h(vhd->stub_mgr, tx,
							   NULL, 0, NULL,
							   cert_dist_server_raw_cb,
							   pss);
			lws_explicit_bzero(tx, txl);
			free(tx);
			if (!pss->stub_req) {
				lwsl_err("%s: lws_stub_request failed\n", __func__);
				pss->needs_cert_update = 1;
				lws_set_timer_usecs(wsi, 1 * LWS_USEC_PER_SEC);
			}
		}
		break;

	case LWS_CALLBACK_RAW_RX_FILE: {
		char buf[512];
		ssize_t n;
		int fd = (int)lws_get_socket_fd(wsi);

		if (fd < 0)
			return -1;

		n = read(fd, buf, sizeof(buf) - 1);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return 0;
			return -1;
		}
		if (n == 0)
			return -1;

		buf[n] = '\0';
		lwsl_notice("[DIST-SERVER-STUB] %s", buf);
		break;
	}

	case LWS_CALLBACK_RAW_CLOSE_FILE:
		/*
		 * As the protocol named by the stub's parent_protocol_name,
		 * we must keep the stub's spawn object informed about its
		 * stdwsi closing, so it can track and clean up after the
		 * child process
		 */
		if (vhd && vhd->stub_mgr && lws_stub_get_lsp(vhd->stub_mgr))
			lws_spawn_stdwsi_closed(
				lws_stub_get_lsp(vhd->stub_mgr), wsi);
		break;

	default:
		break;
	}

	return 0;
}

static const struct lws_protocols protocols[] = {
    {
        .name                   = "lws-cert-dist-server",
        .callback               = callback_cert_dist_server,
        .per_session_data_size  = sizeof(struct pss_cert_dist_server),
        .rx_buffer_size         = 65536,
    }
};

/*
 * Once per context, however many vhosts instantiate us.  Only our own stub
 * child has anything to do here: read the secret and our pki_root the parent
 * hands it on stdin, and listen on the UDS the parent will connect to.
 */
static int
cert_dist_server_init(struct lws_context *cx)
{
	const char *stub = lws_cmdline_option_cx(cx, "--lws-stub");
	char payload[CDS_PAYLOAD_MAX + 1];
	struct cds_payload_parse pp;
	struct lws_stub_config sc;
	struct lejp_ctx jctx;
	const char *orig_vh;
	int m;

	/*
	 * Only claim our own stub children.  The prefix must not be a prefix
	 * of any other plugin's stub name, or we consume its stdin secret and
	 * break its UDS listener
	 */
	if (!stub || strncmp(stub, "certdistsrv-", 12))
		return 0;

	orig_vh = stub + 12;

	cds_stub = calloc(1, sizeof(*cds_stub));
	if (!cds_stub)
		return 1;

	cds_stub->cx = cx;
	lws_strncpy(cds_stub->vh_name, orig_vh, sizeof(cds_stub->vh_name));
	lws_strncpy(cds_stub->pki_root, "/var/dnssec",
		    sizeof(cds_stub->pki_root));

	/* sc.uds_path NULL: listen where the parent told us on our cmdline */
	memset(&sc, 0, sizeof(sc));
	sc.cx		= cx;
	sc.stub_name	= stub;
	sc.protocols	= stub_protocols;

	/*
	 * The parent packs {"pki_root":...} into the extra payload at spawn
	 * time, since the stub child cannot see PVOs
	 */
	memset(payload, 0, sizeof(payload));
	if (lws_stub_server_init(&sc, cds_stub->secret, payload,
				 sizeof(payload) - 1))
		goto bail;

	if (!payload[0])
		return 0; /* nothing from the parent, keep the default */

	memset(&pp, 0, sizeof(pp));
	pp.v = cds_stub;
	lejp_construct(&jctx, cds_payload_cb, &pp, cds_payload_paths,
		       LWS_ARRAY_SIZE(cds_payload_paths));
	m = lejp_parse(&jctx, (uint8_t *)payload, (int)strlen(payload));
	lejp_destruct(&jctx);
	if (m) {
		/* incomplete (LEJP_CONTINUE) is as bad as malformed */
		lwsl_err("%s: stub '%s': bad payload from parent (%d)\n",
			 __func__, stub, m);
		goto bail;
	}

	return 0;

bail:
	lws_explicit_bzero(cds_stub->secret, sizeof(cds_stub->secret));
	free(cds_stub);
	cds_stub = NULL;

	return 1;
}

static void
cert_dist_server_deinit(struct lws_context *cx)
{
	(void)cx;

	if (!cds_stub)
		return;

	lws_explicit_bzero(cds_stub->secret, sizeof(cds_stub->secret));
	free(cds_stub);
	cds_stub = NULL;
}

/*
 * An application composing us into itself (LWS_PLUGIN_STATIC) gets the same
 * export, private to it, to list in its context creation info->plugins
 */
#if defined(LWS_PLUGIN_STATIC)
#define LWS_CDS_EXPORT static
#else
#define LWS_CDS_EXPORT LWS_VISIBLE
#endif

LWS_CDS_EXPORT const lws_plugin_protocol_t lws_cert_dist_server = {
	.hdr = {
		.name = "cert dist server",
		._class = "lws_protocol_plugin",
		.lws_build_hash = LWS_BUILD_HASH,
		.api_magic = LWS_PLUGIN_API_MAGIC,
	},
	.protocols = protocols,
	.count_protocols = LWS_ARRAY_SIZE(protocols),
	.init = cert_dist_server_init,
	.deinit = cert_dist_server_deinit,
};
